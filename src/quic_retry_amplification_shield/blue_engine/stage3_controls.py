"""Stage 3 Blue Engine controls: key-updating stateless Retry tokens & amplification-aware rate limiting."""

from __future__ import annotations

import hashlib
import ipaddress
import os
import struct
import threading
import time
from collections import OrderedDict, deque
from typing import Deque, Dict, List, Optional, Tuple

from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

from ..models import EpochRotationEvent, RateLimitDecision, RetryTokenMetadata
from .quic_codec import hkdf_expand_label

_TOKEN_AAD_PREFIX = b"QUIC_RETRY_TOKEN_V1"
SUPPORTED_KEY_UPDATE_MODES = ("hkdf_ratchet", "csprng")


def extract_client_prefix(
    peer_id: str,
    ipv4_prefix_len: int = 24,
    ipv6_prefix_len: int = 48,
) -> str:
    """Aggregate an IPv4/IPv6 address or AF_UNIX socket path into a rate-limit prefix key."""
    try:
        addr = ipaddress.ip_address(peer_id)
        if addr.version == 4:
            net = ipaddress.ip_network(f"{peer_id}/{ipv4_prefix_len}", strict=False)
            return str(net)
        net6 = ipaddress.ip_network(f"{peer_id}/{ipv6_prefix_len}", strict=False)
        return str(net6)
    except ValueError:
        # AF_UNIX socket path: bucket by parent directory to isolate private test namespaces
        if peer_id.startswith("/"):
            parent = os.path.dirname(peer_id)
            return f"unix:{parent}"
        return f"peer:{peer_id}"


def estimate_retry_wire_len(
    peer_ip: str,
    original_dcid_len: int,
    client_scid_len: int,
    retry_scid_len: int,
) -> int:
    """Compute exact wire byte length of an RFC 9000 Retry packet carrying a V1 AEAD token."""
    ip_len = len(peer_ip.encode("utf-8"))
    token_len = 47 + ip_len + original_dcid_len + retry_scid_len
    header_len = 7 + client_scid_len + retry_scid_len
    return header_len + token_len + 16


class KeyUpdatingRetryTokenEngine:
    """Stateless Retry token AEAD engine with HKDF/CSPRNG epoch rotation, grace ring & optional anti-replay.

    Two key-update schedules are supported:
      - ``hkdf_ratchet``: derives K_{E+1} = HKDF-Expand-Label(K_E, "quic retry key", E+1, 32),
        enabling deterministic key synchronization across stateless anycast fleets without KMS RPC.
        Compromise of K_E exposes future epochs derived strictly by the ratchet.
      - ``csprng``: samples fresh 256-bit OS entropy per epoch, breaking both backward (FS) and
        forward (PCS) epoch correlation upon single-epoch key compromise.
    """

    def __init__(
        self,
        aead_suite: str = "aes256_gcm",
        token_ttl_s: float = 30.0,
        secret: Optional[bytes] = None,
        rotation_interval_s: float = 0.0,
        max_issues_per_epoch: int = 0,
        grace_epochs: int = 1,
        key_update_mode: str = "hkdf_ratchet",
        anti_replay_cache_size: int = 0,
        anti_replay_mode: str = "strict_single_use",
    ) -> None:
        if aead_suite not in ("aes256_gcm", "chacha20_poly1305"):
            raise ValueError(f"Unsupported token AEAD suite: {aead_suite}")
        if key_update_mode not in SUPPORTED_KEY_UPDATE_MODES:
            raise ValueError(f"Unsupported key_update_mode: {key_update_mode}")
        if anti_replay_mode not in ("strict_single_use", "tuple_idempotent"):
            raise ValueError(f"Unsupported anti_replay_mode: {anti_replay_mode}")
        if grace_epochs < 0:
            raise ValueError("grace_epochs must be >= 0")
        if anti_replay_cache_size < 0:
            raise ValueError("anti_replay_cache_size must be >= 0")

        self.aead_suite = aead_suite
        self.token_ttl_us = int(token_ttl_s * 1_000_000)
        self.rotation_interval_us = int(rotation_interval_s * 1_000_000) if rotation_interval_s > 0 else 0
        self.max_issues_per_epoch = max_issues_per_epoch
        self.grace_epochs = grace_epochs
        self.key_update_mode = key_update_mode
        self.anti_replay_cache_size = anti_replay_cache_size
        self.anti_replay_mode = anti_replay_mode

        self._lock = threading.RLock()
        self._current_epoch = 1
        root_key = secret if secret is not None else os.urandom(32)
        if len(root_key) != 32:
            raise ValueError("Retry token secret must be 32 bytes")
        self._key_ring: OrderedDict[int, bytearray] = OrderedDict({1: bytearray(root_key)})
        self._epoch_started_us: Optional[int] = None
        self._issues_in_epoch = 0

        # Backward-compatible mirror attributes
        self._current_secret: bytes = bytes(root_key)
        self._prev_epoch: Optional[int] = None
        self._prev_secret: Optional[bytes] = None

        # Bounded Retry token anti-replay table: digest -> (issued_at_us, bound_tuple_or_none)
        self._replay_seen: OrderedDict[bytes, Tuple[int, Optional[Tuple[str, int, bytes, int]]]] = OrderedDict()
        self._rotation_events: Deque[EpochRotationEvent] = deque(maxlen=256)
        self.stats: Dict[str, int] = {
            "tokens_issued": 0,
            "tokens_verified_current": 0,
            "tokens_verified_grace": 0,
            "tokens_rejected_evicted": 0,
            "tokens_rejected_future": 0,
            "tokens_rejected_auth": 0,
            "tokens_rejected_ip": 0,
            "tokens_rejected_rscid": 0,
            "tokens_rejected_expired": 0,
            "tokens_rejected_replayed": 0,
            "tokens_rejected_replay_full": 0,
            "rotations_total": 0,
            "rotations_auto_time": 0,
            "rotations_auto_volume": 0,
        }

    @staticmethod
    def derive_next_epoch_key(epoch_key: bytes, next_epoch: int) -> bytes:
        """One-way RFC 8446 HKDF-Expand-Label ratchet step for stateless Retry keys."""
        if len(epoch_key) != 32:
            raise ValueError("epoch_key must be 32 bytes")
        return hkdf_expand_label(epoch_key, b"quic retry key", struct.pack("!I", next_epoch), 32)

    @property
    def current_epoch(self) -> int:
        with self._lock:
            return self._current_epoch

    @property
    def retained_epochs(self) -> List[int]:
        with self._lock:
            return list(self._key_ring.keys())

    @property
    def rotation_events(self) -> List[EpochRotationEvent]:
        with self._lock:
            return list(self._rotation_events)

    def _zeroize_and_evict_locked(self) -> None:
        max_keys = 1 + self.grace_epochs
        while len(self._key_ring) > max_keys:
            _, old_buf = self._key_ring.popitem(last=False)
            for idx in range(len(old_buf)):
                old_buf[idx] = 0
        # Keep backward-compatible mirror attributes synchronized
        self._current_secret = bytes(self._key_ring[self._current_epoch])
        prev_ep = self._current_epoch - 1
        if prev_ep in self._key_ring:
            self._prev_epoch = prev_ep
            self._prev_secret = bytes(self._key_ring[prev_ep])
        else:
            self._prev_epoch = None
            self._prev_secret = None

    def _rotate_locked(
        self,
        new_secret: Optional[bytes],
        trigger: str,
        ts_us: int,
    ) -> EpochRotationEvent:
        old_epoch = self._current_epoch
        new_epoch = old_epoch + 1
        if new_secret is not None:
            if len(new_secret) != 32:
                raise ValueError("Retry token secret must be 32 bytes")
            derived = new_secret
        elif self.key_update_mode == "hkdf_ratchet":
            derived = self.derive_next_epoch_key(bytes(self._key_ring[old_epoch]), new_epoch)
        else:
            derived = os.urandom(32)

        self._current_epoch = new_epoch
        self._key_ring[new_epoch] = bytearray(derived)
        self._epoch_started_us = ts_us
        self._issues_in_epoch = 0
        self._zeroize_and_evict_locked()

        evt = EpochRotationEvent(
            old_epoch=old_epoch,
            new_epoch=new_epoch,
            trigger=trigger,
            timestamp_us=ts_us,
            key_update_mode=self.key_update_mode,
        )
        self._rotation_events.append(evt)
        self.stats["rotations_total"] += 1
        if trigger == "time_interval":
            self.stats["rotations_auto_time"] += 1
        elif trigger == "issue_count":
            self.stats["rotations_auto_volume"] += 1
        return evt

    def rotate_secret(
        self,
        new_secret: Optional[bytes] = None,
        trigger: str = "manual",
        now_us: Optional[int] = None,
    ) -> int:
        """Rotate token sealing key while zeroizing keys older than grace_epochs."""
        ts_us = now_us if now_us is not None else time.time_ns() // 1000
        with self._lock:
            evt = self._rotate_locked(new_secret=new_secret, trigger=trigger, ts_us=ts_us)
            return evt.new_epoch

    def maybe_auto_rotate(self, now_us: Optional[int] = None) -> Optional[EpochRotationEvent]:
        """Trigger deterministic time-based or volume-based epoch rotation if thresholds are met."""
        ts_us = now_us if now_us is not None else time.time_ns() // 1000
        with self._lock:
            if self._epoch_started_us is None:
                self._epoch_started_us = ts_us
            if self.rotation_interval_us > 0 and (ts_us - self._epoch_started_us) >= self.rotation_interval_us:
                return self._rotate_locked(new_secret=None, trigger="time_interval", ts_us=ts_us)
            if self.max_issues_per_epoch > 0 and self._issues_in_epoch >= self.max_issues_per_epoch:
                return self._rotate_locked(new_secret=None, trigger="issue_count", ts_us=ts_us)
            return None

    def _seal(self, key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
        if self.aead_suite == "chacha20_poly1305":
            return ChaCha20Poly1305(key).encrypt(nonce, plaintext, aad)
        return AESGCM(key).encrypt(nonce, plaintext, aad)

    def _open(self, key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
        if self.aead_suite == "chacha20_poly1305":
            return ChaCha20Poly1305(key).decrypt(nonce, ciphertext, aad)
        return AESGCM(key).decrypt(nonce, ciphertext, aad)

    def _prune_replay_locked(self, now_us: int) -> None:
        cutoff = now_us - self.token_ttl_us
        while self._replay_seen:
            oldest_key, (oldest_ts, _) = next(iter(self._replay_seen.items()))
            if oldest_ts < cutoff:
                self._replay_seen.pop(oldest_key)
            else:
                break

    def mark_token_consumed(
        self,
        token: bytes,
        issued_at_us: int,
        now_us: Optional[int] = None,
        peer_tuple: Optional[Tuple[str, int, bytes, int]] = None,
    ) -> Tuple[bool, str]:
        """Atomically record a verified Retry token digest (strict single-use or tuple-idempotent)."""
        if self.anti_replay_cache_size <= 0:
            return True, "RETRY_REPLAY_CACHE_DISABLED"
        ts_us = now_us if now_us is not None else time.time_ns() // 1000
        digest = hashlib.blake2b(token, digest_size=16).digest()
        with self._lock:
            self._prune_replay_locked(ts_us)
            prev = self._replay_seen.get(digest)
            if prev is not None:
                _, prev_tuple = prev
                if self.anti_replay_mode == "tuple_idempotent" and peer_tuple is not None and prev_tuple == peer_tuple:
                    return True, "RETRY_TOKEN_IDEMPOTENT_PTO"
                self.stats["tokens_rejected_replayed"] += 1
                return False, "RETRY_TOKEN_REPLAYED"
            if len(self._replay_seen) >= self.anti_replay_cache_size:
                self.stats["tokens_rejected_replay_full"] += 1
                return False, "RETRY_TOKEN_REPLAY_FULL"
            bound = peer_tuple if self.anti_replay_mode == "tuple_idempotent" else None
            self._replay_seen[digest] = (issued_at_us, bound)
            return True, "RETRY_TOKEN_CONSUMED"

    def issue_token(
        self,
        client_ip: str,
        original_dcid: bytes,
        retry_scid: bytes,
        now_us: Optional[int] = None,
    ) -> bytes:
        """Mint an encrypted, IP- and CID-bound stateless Retry token under the active epoch."""
        ts_us = now_us if now_us is not None else time.time_ns() // 1000
        ip_bytes = client_ip.encode("utf-8")
        if len(ip_bytes) > 64 or len(original_dcid) > 20 or len(retry_scid) > 20:
            raise ValueError("Retry token metadata exceeds RFC bounds")

        with self._lock:
            if self._epoch_started_us is None:
                self._epoch_started_us = ts_us
            if self.rotation_interval_us > 0 and (ts_us - self._epoch_started_us) >= self.rotation_interval_us:
                self._rotate_locked(new_secret=None, trigger="time_interval", ts_us=ts_us)
            elif self.max_issues_per_epoch > 0 and self._issues_in_epoch >= self.max_issues_per_epoch:
                self._rotate_locked(new_secret=None, trigger="issue_count", ts_us=ts_us)
            epoch = self._current_epoch
            key = bytes(self._key_ring[epoch])
            self._issues_in_epoch += 1
            self.stats["tokens_issued"] += 1

        nonce = os.urandom(12)
        plaintext = (
            struct.pack("!IQB", epoch, ts_us, len(ip_bytes))
            + ip_bytes
            + struct.pack("!B", len(original_dcid))
            + original_dcid
            + struct.pack("!B", len(retry_scid))
            + retry_scid
        )
        aad = _TOKEN_AAD_PREFIX + struct.pack("!I", epoch)
        ct = self._seal(key, nonce, plaintext, aad)
        return struct.pack("!I", epoch) + nonce + ct

    def verify_token(
        self,
        token: bytes,
        client_ip: str,
        expected_retry_scid: Optional[bytes] = None,
        now_us: Optional[int] = None,
        consume_replay: bool = True,
        peer_tuple: Optional[Tuple[str, int, bytes, int]] = None,
    ) -> Tuple[bool, str, Optional[RetryTokenMetadata]]:
        """Validate a Retry token across active/grace epochs, IP, RSCID, TTL, and replay cache."""
        if len(token) < 4 + 12 + 16 + 15:
            return False, "RETRY_TOKEN_TRUNCATED", None
        epoch = struct.unpack("!I", token[:4])[0]
        nonce = token[4:16]
        ct = token[16:]
        aad = _TOKEN_AAD_PREFIX + struct.pack("!I", epoch)
        ts_us = now_us if now_us is not None else time.time_ns() // 1000

        with self._lock:
            if self.rotation_interval_us > 0 and self._epoch_started_us is not None:
                if (ts_us - self._epoch_started_us) >= self.rotation_interval_us:
                    self._rotate_locked(new_secret=None, trigger="time_interval", ts_us=ts_us)
            if epoch > self._current_epoch:
                self.stats["tokens_rejected_future"] += 1
                return False, "RETRY_TOKEN_FUTURE_EPOCH", None
            key_buf = self._key_ring.get(epoch)
            if key_buf is None:
                self.stats["tokens_rejected_evicted"] += 1
                return False, "RETRY_TOKEN_EVICTED_EPOCH", None
            key = bytes(key_buf)
            is_grace = epoch != self._current_epoch

        try:
            pt = self._open(key, nonce, ct, aad)
        except Exception:
            with self._lock:
                self.stats["tokens_rejected_auth"] += 1
            return False, "RETRY_TOKEN_AUTH_FAILED", None

        if len(pt) < 15:
            return False, "RETRY_TOKEN_MALFORMED", None
        dec_epoch, issued_at_us, ip_len = struct.unpack("!IQB", pt[:13])
        idx = 13
        if dec_epoch != epoch or idx + ip_len + 2 > len(pt):
            return False, "RETRY_TOKEN_MALFORMED", None
        try:
            tok_ip = pt[idx : idx + ip_len].decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            return False, "RETRY_TOKEN_MALFORMED", None
        idx += ip_len
        odcid_len = pt[idx]
        idx += 1
        if idx + odcid_len + 1 > len(pt):
            return False, "RETRY_TOKEN_MALFORMED", None
        odcid = pt[idx : idx + odcid_len]
        idx += odcid_len
        rscid_len = pt[idx]
        idx += 1
        if idx + rscid_len != len(pt):
            return False, "RETRY_TOKEN_MALFORMED", None
        rscid = pt[idx : idx + rscid_len]

        if tok_ip != client_ip:
            with self._lock:
                self.stats["tokens_rejected_ip"] += 1
            return False, "RETRY_TOKEN_IP_MISMATCH", None
        if expected_retry_scid is not None and rscid != expected_retry_scid:
            with self._lock:
                self.stats["tokens_rejected_rscid"] += 1
            return False, "RETRY_TOKEN_RSCID_MISMATCH", None

        if ts_us < issued_at_us or (ts_us - issued_at_us) > self.token_ttl_us:
            with self._lock:
                self.stats["tokens_rejected_expired"] += 1
            return False, "RETRY_TOKEN_EXPIRED", None

        if self.anti_replay_cache_size > 0 and (
            self.anti_replay_mode == "strict_single_use" or consume_replay or peer_tuple is not None
        ):
            digest = hashlib.blake2b(token, digest_size=16).digest()
            with self._lock:
                self._prune_replay_locked(ts_us)
                prev = self._replay_seen.get(digest)
                if prev is not None:
                    _, prev_tuple = prev
                    if not (
                        self.anti_replay_mode == "tuple_idempotent"
                        and peer_tuple is not None
                        and prev_tuple == peer_tuple
                    ):
                        self.stats["tokens_rejected_replayed"] += 1
                        return False, "RETRY_TOKEN_REPLAYED", None
                elif consume_replay:
                    if len(self._replay_seen) >= self.anti_replay_cache_size:
                        self.stats["tokens_rejected_replay_full"] += 1
                        return False, "RETRY_TOKEN_REPLAY_FULL", None
                    bound = peer_tuple if self.anti_replay_mode == "tuple_idempotent" else None
                    self._replay_seen[digest] = (issued_at_us, bound)

        meta = RetryTokenMetadata(
            epoch=epoch,
            issued_at_us=issued_at_us,
            client_ip=tok_ip,
            original_dcid=odcid,
            retry_scid=rscid,
        )
        with self._lock:
            if is_grace:
                self.stats["tokens_verified_grace"] += 1
                return True, "RETRY_TOKEN_VALID_GRACE", meta
            self.stats["tokens_verified_current"] += 1
            return True, "RETRY_TOKEN_VALID", meta


class _TokenBucket:
    """Microsecond-resolution continuous token bucket."""

    __slots__ = ("rate_per_s", "capacity", "tokens", "last_us")

    def __init__(self, rate_per_s: float, capacity: float, now_us: int) -> None:
        self.rate_per_s = max(0.0, rate_per_s)
        self.capacity = max(0.0, capacity)
        self.tokens = self.capacity
        self.last_us = now_us

    def _refill(self, now_us: int) -> None:
        if now_us > self.last_us:
            elapsed_s = (now_us - self.last_us) / 1_000_000.0
            self.tokens = min(self.capacity, self.tokens + elapsed_s * self.rate_per_s)
            self.last_us = now_us

    def try_consume(self, cost: float, now_us: int) -> bool:
        self._refill(now_us)
        if self.tokens >= cost:
            self.tokens -= cost
            return True
        return False


class _PrefixBudgetState:
    """Bounded per-prefix amplification, conversion, and dual-bucket tracking state."""

    __slots__ = (
        "pkt_bucket",
        "egress_bucket",
        "reserve_pkt_bucket",
        "retries_issued",
        "validated_handshakes",
        "aead_failures",
        "unval_in_bytes",
        "unval_out_bytes",
        "last_seen_us",
        "last_penalty",
    )

    def __init__(
        self,
        pkt_rate: float,
        pkt_burst: float,
        egress_bps: float,
        egress_burst: float,
        reserve_rate: float,
        reserve_burst: float,
        now_us: int,
    ) -> None:
        self.pkt_bucket = _TokenBucket(pkt_rate, pkt_burst, now_us)
        self.egress_bucket = _TokenBucket(egress_bps, egress_burst, now_us)
        self.reserve_pkt_bucket = _TokenBucket(reserve_rate, reserve_burst, now_us)
        self.retries_issued = 0
        self.validated_handshakes = 0
        self.aead_failures = 0
        self.unval_in_bytes = 0
        self.unval_out_bytes = 0
        self.last_seen_us = now_us
        self.last_penalty = 1.0


class AmplificationAwareRateLimiter:
    """Bounded prefix-level Retry rate limiter weighting egress by unvalidated abuse signals.

    Applies three ordered guards before cryptographic Retry token minting:
      1. Global Retry packet-rate bucket protecting server CPU under distributed spoofing.
      2. Per-prefix packet-rate bucket bounding Retry challenge velocity per /24 (or /48) subnet.
      3. Per-prefix amplification-aware byte-egress bucket charging ``planned_bytes * penalty``
         where ``penalty`` escalates (up to ``penalty_cap``) for prefixes exhibiting high forged-AEAD
         failure ratios or low Retry-to-validation conversion.
    """

    def __init__(
        self,
        prefix_rate_per_sec: float = 50.0,
        prefix_burst: float = 20.0,
        prefix_egress_bps: float = 200_000.0,
        prefix_egress_burst_bytes: float = 8_000.0,
        global_rate_per_sec: float = 5_000.0,
        global_burst: float = 500.0,
        validated_prefix_rate_multiplier: float = 1.0,
        ipv4_prefix_len: int = 24,
        ipv6_prefix_len: int = 48,
        max_tracked_prefixes: int = 16384,
        penalty_cap: float = 4.0,
    ) -> None:
        self.prefix_rate_per_sec = prefix_rate_per_sec
        self.prefix_burst = prefix_burst
        self.prefix_egress_bps = prefix_egress_bps
        self.prefix_egress_burst_bytes = prefix_egress_burst_bytes
        self.global_rate_per_sec = global_rate_per_sec
        self.global_burst = global_burst
        self.validated_prefix_rate_multiplier = max(1.0, validated_prefix_rate_multiplier)
        self.ipv4_prefix_len = ipv4_prefix_len
        self.ipv6_prefix_len = ipv6_prefix_len
        self.max_tracked_prefixes = max(1, max_tracked_prefixes)
        self.penalty_cap = max(1.0, penalty_cap)

        self._lock = threading.RLock()
        init_us = time.time_ns() // 1000
        self._global_bucket = _TokenBucket(global_rate_per_sec, global_burst, init_us)
        self._global_initialized = False
        self._prefixes: OrderedDict[str, _PrefixBudgetState] = OrderedDict()
        self.stats: Dict[str, int] = {
            "checks": 0,
            "allowed": 0,
            "allowed_validated_reserve": 0,
            "dropped_global": 0,
            "dropped_prefix_pkt": 0,
            "dropped_prefix_egress": 0,
            "aead_failures_recorded": 0,
            "validated_recorded": 0,
            "prefixes_evicted": 0,
        }
        self.max_penalty_seen = 1.0

    def _get_or_create_locked(self, prefix: str, now_us: int) -> _PrefixBudgetState:
        st = self._prefixes.get(prefix)
        if st is not None:
            self._prefixes.move_to_end(prefix)
            st.last_seen_us = now_us
            return st
        if len(self._prefixes) >= self.max_tracked_prefixes:
            self._prefixes.popitem(last=False)
            self.stats["prefixes_evicted"] += 1
        reserve_extra = max(0.0, self.validated_prefix_rate_multiplier - 1.0)
        st = _PrefixBudgetState(
            pkt_rate=self.prefix_rate_per_sec,
            pkt_burst=self.prefix_burst,
            egress_bps=self.prefix_egress_bps,
            egress_burst=self.prefix_egress_burst_bytes,
            reserve_rate=self.prefix_rate_per_sec * reserve_extra,
            reserve_burst=self.prefix_burst * reserve_extra,
            now_us=now_us,
        )
        self._prefixes[prefix] = st
        return st

    def _compute_penalty_locked(self, st: _PrefixBudgetState) -> float:
        penalty = 1.0
        total_signals = st.retries_issued + st.aead_failures
        if st.aead_failures >= 4 and total_signals > 0:
            fail_ratio = st.aead_failures / total_signals
            if fail_ratio >= 0.75:
                penalty = max(penalty, min(self.penalty_cap, 4.0))
            elif fail_ratio >= 0.40:
                penalty = max(penalty, min(self.penalty_cap, 2.0))
        if st.retries_issued >= 8:
            conversion = st.validated_handshakes / st.retries_issued
            if conversion < 0.05 and st.retries_issued >= 16:
                penalty = max(penalty, self.penalty_cap)
            elif conversion < 0.15:
                penalty = max(penalty, min(self.penalty_cap, 2.0))
        st.last_penalty = penalty
        if penalty > self.max_penalty_seen:
            self.max_penalty_seen = penalty
        return penalty

    def record_aead_failure(self, peer_ip: str, now_us: Optional[int] = None) -> None:
        ts_us = now_us if now_us is not None else time.time_ns() // 1000
        prefix = extract_client_prefix(peer_ip, self.ipv4_prefix_len, self.ipv6_prefix_len)
        with self._lock:
            st = self._get_or_create_locked(prefix, ts_us)
            st.aead_failures += 1
            self._compute_penalty_locked(st)
            self.stats["aead_failures_recorded"] += 1

    def record_validated(self, peer_ip: str, now_us: Optional[int] = None) -> None:
        ts_us = now_us if now_us is not None else time.time_ns() // 1000
        prefix = extract_client_prefix(peer_ip, self.ipv4_prefix_len, self.ipv6_prefix_len)
        with self._lock:
            st = self._get_or_create_locked(prefix, ts_us)
            st.validated_handshakes += 1
            self._compute_penalty_locked(st)
            self.stats["validated_recorded"] += 1

    def get_prefix_snapshot(self, peer_ip: str) -> Optional[Dict[str, float]]:
        prefix = extract_client_prefix(peer_ip, self.ipv4_prefix_len, self.ipv6_prefix_len)
        with self._lock:
            st = self._prefixes.get(prefix)
            if st is None:
                return None
            return {
                "prefix": prefix,
                "retries_issued": float(st.retries_issued),
                "validated_handshakes": float(st.validated_handshakes),
                "aead_failures": float(st.aead_failures),
                "unval_in_bytes": float(st.unval_in_bytes),
                "unval_out_bytes": float(st.unval_out_bytes),
                "last_penalty": float(st.last_penalty),
            }

    @property
    def tracked_prefix_count(self) -> int:
        with self._lock:
            return len(self._prefixes)

    def allow_retry(
        self,
        peer_ip: str,
        planned_bytes: int,
        inbound_bytes: int = 0,
        now_us: Optional[int] = None,
    ) -> RateLimitDecision:
        """Check whether emitting a Retry packet of ``planned_bytes`` fits global and prefix budgets."""
        ts_us = now_us if now_us is not None else time.time_ns() // 1000
        prefix = extract_client_prefix(peer_ip, self.ipv4_prefix_len, self.ipv6_prefix_len)
        with self._lock:
            if not self._global_initialized:
                self._global_bucket = _TokenBucket(self.global_rate_per_sec, self.global_burst, ts_us)
                self._global_initialized = True
            self.stats["checks"] += 1
            st = self._get_or_create_locked(prefix, ts_us)
            st.unval_in_bytes += inbound_bytes
            penalty = self._compute_penalty_locked(st)
            weighted_cost = float(planned_bytes) * penalty

            if not self._global_bucket.try_consume(1.0, ts_us):
                self.stats["dropped_global"] += 1
                return RateLimitDecision(False, "RATE_LIMIT_GLOBAL_RETRY", prefix, planned_bytes, penalty)

            # Check prefix packet-rate bucket; if exhausted, optionally grant bounded headroom for
            # prefixes with previously validated legitimate handshakes (mitigates shared-NAT starvation).
            pkt_ok = st.pkt_bucket.try_consume(1.0, ts_us)
            used_reserve = False
            if not pkt_ok and st.validated_handshakes > 0 and self.validated_prefix_rate_multiplier > 1.0:
                if st.reserve_pkt_bucket.try_consume(1.0, ts_us):
                    pkt_ok = True
                    used_reserve = True
            if not pkt_ok:
                # Refund global token so one noisy prefix does not starve global capacity
                self._global_bucket.tokens = min(self._global_bucket.capacity, self._global_bucket.tokens + 1.0)
                self.stats["dropped_prefix_pkt"] += 1
                return RateLimitDecision(False, "RATE_LIMIT_PREFIX_PKT", prefix, planned_bytes, penalty)

            if not st.egress_bucket.try_consume(weighted_cost, ts_us):
                if used_reserve:
                    st.reserve_pkt_bucket.tokens = min(
                        st.reserve_pkt_bucket.capacity, st.reserve_pkt_bucket.tokens + 1.0
                    )
                else:
                    st.pkt_bucket.tokens = min(st.pkt_bucket.capacity, st.pkt_bucket.tokens + 1.0)
                self._global_bucket.tokens = min(self._global_bucket.capacity, self._global_bucket.tokens + 1.0)
                self.stats["dropped_prefix_egress"] += 1
                return RateLimitDecision(False, "RATE_LIMIT_PREFIX_EGRESS", prefix, planned_bytes, penalty)

            st.retries_issued += 1
            st.unval_out_bytes += planned_bytes
            self.stats["allowed"] += 1
            if used_reserve:
                self.stats["allowed_validated_reserve"] += 1
                return RateLimitDecision(True, "RATE_LIMIT_ALLOWED_RESERVE", prefix, planned_bytes, penalty)
            return RateLimitDecision(True, "RATE_LIMIT_ALLOWED", prefix, planned_bytes, penalty)


__all__ = [
    "AmplificationAwareRateLimiter",
    "KeyUpdatingRetryTokenEngine",
    "SUPPORTED_KEY_UPDATE_MODES",
    "estimate_retry_wire_len",
    "extract_client_prefix",
]
