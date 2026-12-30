"""Stateful Blue Engine defenses for QUIC address validation, 0-RTT anti-replay, and path migration."""

from __future__ import annotations

import hashlib
import os
import secrets
import struct
import threading
import time
from collections import OrderedDict
from typing import Dict, Optional, Tuple

from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

from ..models import (
    DefenseAction,
    DefenseVerdict,
    MigrationState,
    PacketType,
    QuicDefenseConfig,
    RetryTokenMetadata,
)
from .packet_protection import (
    InvalidTag,
    QuicPacketProtection,
    derive_initial_keys_v1,
    parse_initial_header_bounds,
)
from .quic_codec import (
    PATH_CHALLENGE_FRAME_TYPE,
    PATH_RESPONSE_FRAME_TYPE,
    QuicWireCodec,
)
from .stage3_controls import (
    AmplificationAwareRateLimiter,
    KeyUpdatingRetryTokenEngine,
    estimate_retry_wire_len,
)

_TOKEN_AAD_PREFIX = b"QUIC_RETRY_TOKEN_V1"


class StatelessRetryTokenEngine:
    """AEAD-authenticated stateless Retry Token issuer and verifier with dual-secret epoch rotation."""

    def __init__(
        self,
        aead_suite: str = "aes256_gcm",
        token_ttl_s: float = 30.0,
        secret: Optional[bytes] = None,
    ) -> None:
        if aead_suite not in ("aes256_gcm", "chacha20_poly1305"):
            raise ValueError(f"Unsupported token AEAD suite: {aead_suite}")
        self.aead_suite = aead_suite
        self.token_ttl_us = int(token_ttl_s * 1_000_000)
        self._lock = threading.RLock()
        self._current_epoch = 1
        self._current_secret = secret if secret is not None else os.urandom(32)
        self._prev_epoch: Optional[int] = None
        self._prev_secret: Optional[bytes] = None

    @property
    def current_epoch(self) -> int:
        with self._lock:
            return self._current_epoch

    def rotate_secret(self, new_secret: Optional[bytes] = None) -> int:
        """Rotate token sealing key while retaining the previous epoch for zero-downtime grace."""
        with self._lock:
            self._prev_epoch = self._current_epoch
            self._prev_secret = self._current_secret
            self._current_epoch += 1
            self._current_secret = new_secret if new_secret is not None else os.urandom(32)
            return self._current_epoch

    def _seal(self, key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
        if self.aead_suite == "chacha20_poly1305":
            return ChaCha20Poly1305(key).encrypt(nonce, plaintext, aad)
        return AESGCM(key).encrypt(nonce, plaintext, aad)

    def _open(self, key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
        if self.aead_suite == "chacha20_poly1305":
            return ChaCha20Poly1305(key).decrypt(nonce, ciphertext, aad)
        return AESGCM(key).decrypt(nonce, ciphertext, aad)

    def issue_token(
        self,
        client_ip: str,
        original_dcid: bytes,
        retry_scid: bytes,
        now_us: Optional[int] = None,
    ) -> bytes:
        """Mint an encrypted, IP- and CID-bound stateless Retry Token."""
        ts_us = now_us if now_us is not None else time.time_ns() // 1000
        ip_bytes = client_ip.encode("utf-8")
        if len(ip_bytes) > 64 or len(original_dcid) > 20 or len(retry_scid) > 20:
            raise ValueError("Retry token metadata exceeds RFC bounds")
        with self._lock:
            epoch = self._current_epoch
            secret = self._current_secret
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
        ct = self._seal(secret, nonce, plaintext, aad)
        return struct.pack("!I", epoch) + nonce + ct

    def verify_token(
        self,
        token: bytes,
        client_ip: str,
        expected_retry_scid: Optional[bytes] = None,
        now_us: Optional[int] = None,
    ) -> Tuple[bool, str, Optional[RetryTokenMetadata]]:
        """Decrypt and validate a stateless Retry Token against peer IP, RSCID, and freshness."""
        if len(token) < 4 + 12 + 16 + 15:
            return False, "RETRY_TOKEN_TRUNCATED", None
        epoch = struct.unpack("!I", token[:4])[0]
        nonce = token[4:16]
        ct = token[16:]
        aad = _TOKEN_AAD_PREFIX + struct.pack("!I", epoch)

        with self._lock:
            if epoch == self._current_epoch:
                key = self._current_secret
            elif self._prev_epoch is not None and epoch == self._prev_epoch and self._prev_secret is not None:
                key = self._prev_secret
            else:
                return False, "RETRY_TOKEN_EVICTED_EPOCH", None

        try:
            pt = self._open(key, nonce, ct, aad)
        except Exception:
            return False, "RETRY_TOKEN_AUTH_FAILED", None

        if len(pt) < 15:
            return False, "RETRY_TOKEN_MALFORMED", None
        dec_epoch, issued_at_us, ip_len = struct.unpack("!IQB", pt[:13])
        idx = 13
        if dec_epoch != epoch or idx + ip_len + 2 > len(pt):
            return False, "RETRY_TOKEN_MALFORMED", None
        tok_ip = pt[idx : idx + ip_len].decode("utf-8", errors="strict")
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
            return False, "RETRY_TOKEN_IP_MISMATCH", None
        if expected_retry_scid is not None and rscid != expected_retry_scid:
            return False, "RETRY_TOKEN_RSCID_MISMATCH", None

        ts_us = now_us if now_us is not None else time.time_ns() // 1000
        if ts_us < issued_at_us or (ts_us - issued_at_us) > self.token_ttl_us:
            return False, "RETRY_TOKEN_EXPIRED", None

        meta = RetryTokenMetadata(
            epoch=epoch,
            issued_at_us=issued_at_us,
            client_ip=tok_ip,
            original_dcid=odcid,
            retry_scid=rscid,
        )
        return True, "RETRY_TOKEN_VALID", meta


class AntiAmplificationLedger:
    """RFC 9000 Section 8.1 strict 3x byte-budget tracker per unvalidated peer address."""

    def __init__(self, max_tracked_addrs: int = 65536) -> None:
        self.max_tracked_addrs = max_tracked_addrs
        self._lock = threading.RLock()
        # addr -> [bytes_received, bytes_sent, validated]
        self._entries: OrderedDict[Tuple[str, int], list] = OrderedDict()

    def record_inbound(self, addr: Tuple[str, int], nbytes: int) -> None:
        with self._lock:
            entry = self._entries.get(addr)
            if entry is None:
                if len(self._entries) >= self.max_tracked_addrs:
                    self._entries.popitem(last=False)
                self._entries[addr] = [nbytes, 0, False]
            else:
                entry[0] += nbytes
                self._entries.move_to_end(addr)

    def mark_validated(self, addr: Tuple[str, int]) -> None:
        with self._lock:
            entry = self._entries.get(addr)
            if entry is None:
                if len(self._entries) >= self.max_tracked_addrs:
                    self._entries.popitem(last=False)
                self._entries[addr] = [0, 0, True]
            else:
                entry[2] = True
                self._entries.move_to_end(addr)

    def is_validated(self, addr: Tuple[str, int]) -> bool:
        with self._lock:
            entry = self._entries.get(addr)
            return bool(entry and entry[2])

    def try_consume_outbound(self, addr: Tuple[str, int], planned_bytes: int) -> bool:
        """Return True and deduct budget if outbound bytes fit within RFC 9000 3x rule."""
        with self._lock:
            entry = self._entries.get(addr)
            if entry is None:
                return False
            if entry[2]:
                entry[1] += planned_bytes
                return True
            if entry[1] + planned_bytes <= 3 * entry[0]:
                entry[1] += planned_bytes
                return True
            return False


class ZeroRttStrikeRegister:
    """Bounded, epoch-partitioned O(1) single-use 0-RTT anti-replay strike register."""

    def __init__(self, max_entries: int = 65536, epoch_window_s: float = 60.0) -> None:
        self.max_entries = max_entries
        self.epoch_window_us = int(epoch_window_s * 1_000_000)
        self._lock = threading.RLock()
        self._seen: OrderedDict[bytes, int] = OrderedDict()

    def _prune_expired_locked(self, now_us: int) -> None:
        cutoff = now_us - self.epoch_window_us
        while self._seen:
            oldest_key, oldest_ts = next(iter(self._seen.items()))
            if oldest_ts < cutoff:
                self._seen.pop(oldest_key)
            else:
                break

    def check_and_record(
        self,
        early_data_token: bytes,
        ticket_issued_at_us: int,
        now_us: Optional[int] = None,
    ) -> Tuple[bool, str]:
        """Accept fresh 0-RTT token once; fail closed on replay, expiry, or saturation."""
        ts_us = now_us if now_us is not None else time.time_ns() // 1000
        if ts_us < ticket_issued_at_us or (ts_us - ticket_issued_at_us) > self.epoch_window_us:
            return False, "ZERO_RTT_TICKET_EXPIRED"

        digest = hashlib.blake2b(early_data_token, digest_size=16).digest()
        with self._lock:
            self._prune_expired_locked(ts_us)
            if digest in self._seen:
                return False, "ZERO_RTT_REPLAY_DETECTED"
            if len(self._seen) >= self.max_entries:
                # Fail closed rather than evicting live tickets inside the active window
                return False, "ZERO_RTT_REGISTER_SATURATED"
            self._seen[digest] = ticket_issued_at_us
            return True, "ZERO_RTT_ACCEPTED"


class ConnectionMigrationGuard:
    """RFC 9000 Section 8.2 PATH_CHALLENGE/PATH_RESPONSE migration authenticator."""

    def __init__(self, challenge_ttl_s: float = 5.0, max_pending: int = 16384) -> None:
        if max_pending < 1:
            raise ValueError("max_pending must be >= 1")
        self.challenge_ttl_us = int(challenge_ttl_s * 1_000_000)
        self.max_pending = max_pending
        self._lock = threading.RLock()
        self._active_paths: Dict[bytes, Tuple[str, int]] = {}
        self._pending: OrderedDict[Tuple[bytes, Tuple[str, int]], MigrationState] = OrderedDict()

    def _prune_expired_pending_locked(self, now_us: int) -> None:
        cutoff = now_us - self.challenge_ttl_us
        while self._pending:
            oldest_key, oldest_state = next(iter(self._pending.items()))
            if oldest_state.issued_at_us < cutoff:
                self._pending.popitem(last=False)
            else:
                break

    def register_session(self, dcid: bytes, peer_addr: Tuple[str, int]) -> None:
        with self._lock:
            self._active_paths[dcid] = peer_addr

    def get_active_addr(self, dcid: bytes) -> Optional[Tuple[str, int]]:
        with self._lock:
            return self._active_paths.get(dcid)

    @property
    def pending_count(self) -> int:
        with self._lock:
            return len(self._pending)

    def evaluate_short_packet(
        self,
        dcid: bytes,
        peer_addr: Tuple[str, int],
        payload: bytes,
        inbound_bytes: int,
        now_us: Optional[int] = None,
    ) -> Tuple[str, Optional[bytes]]:
        """Validate 1-RTT packet path; challenge or authenticate migration on address change."""
        ts_us = now_us if now_us is not None else time.time_ns() // 1000
        with self._lock:
            known_addr = self._active_paths.get(dcid)
            if known_addr is None:
                return "UNKNOWN_DCID", None
            if known_addr == peer_addr:
                return "SAME_PATH", None

            self._prune_expired_pending_locked(ts_us)
            key = (dcid, peer_addr)
            state = self._pending.get(key)
            if state is not None and (ts_us - state.issued_at_us) <= self.challenge_ttl_us:
                if len(payload) >= 9 and payload[0] == PATH_RESPONSE_FRAME_TYPE:
                    resp_data = payload[1:9]
                    if secrets.compare_digest(resp_data, state.challenge_data):
                        self._active_paths[dcid] = peer_addr
                        self._pending.pop(key, None)
                        return "MIGRATED", None
                    return "INVALID_PATH_RESPONSE", None
                # Still awaiting matching PATH_RESPONSE on candidate path; enforce 3x budget
                new_rx = state.bytes_received_on_path + inbound_bytes
                self._pending[key] = MigrationState(
                    dcid=state.dcid,
                    candidate_addr=state.candidate_addr,
                    challenge_data=state.challenge_data,
                    issued_at_us=state.issued_at_us,
                    bytes_received_on_path=new_rx,
                    bytes_sent_on_path=state.bytes_sent_on_path,
                )
                return "AWAITING_PATH_RESPONSE", None

            if state is not None:
                self._pending.pop(key, None)
            if len(self._pending) >= self.max_pending:
                # Fail closed on spoofed candidate-path sprays instead of evicting live challenges
                return "MIGRATION_PENDING_FULL", None

            # Issue fresh 64-bit CSPRNG PATH_CHALLENGE on new candidate path
            challenge = os.urandom(8)
            challenge_frame = QuicWireCodec.encode_path_frame(PATH_CHALLENGE_FRAME_TYPE, challenge)
            self._pending[key] = MigrationState(
                dcid=dcid,
                candidate_addr=peer_addr,
                challenge_data=challenge,
                issued_at_us=ts_us,
                bytes_received_on_path=inbound_bytes,
                bytes_sent_on_path=len(challenge_frame) + 1 + len(dcid) + 2,
            )
            return "CHALLENGE_ISSUED", challenge_frame


class QuicDefenseEndpoint:
    """Unified stateful QUIC server defense pipeline against spoofing, amplification, and replay."""

    def __init__(self, config: Optional[QuicDefenseConfig] = None) -> None:
        self.config = config or QuicDefenseConfig()
        self.token_engine = KeyUpdatingRetryTokenEngine(
            aead_suite=self.config.token_aead_suite,
            token_ttl_s=self.config.token_ttl_s,
            rotation_interval_s=self.config.token_rotation_interval_s,
            max_issues_per_epoch=self.config.token_max_issues_per_epoch,
            grace_epochs=self.config.token_grace_epochs,
            key_update_mode=self.config.token_key_update_mode,
            anti_replay_cache_size=self.config.token_anti_replay_cache_size,
            anti_replay_mode=self.config.token_anti_replay_mode,
        )
        self.rate_limiter = AmplificationAwareRateLimiter(
            prefix_rate_per_sec=self.config.retry_prefix_rate_per_sec,
            prefix_burst=self.config.retry_prefix_burst,
            prefix_egress_bps=self.config.retry_prefix_egress_bps,
            prefix_egress_burst_bytes=self.config.retry_prefix_egress_burst_bytes,
            global_rate_per_sec=self.config.retry_global_rate_per_sec,
            global_burst=self.config.retry_global_burst,
            validated_prefix_rate_multiplier=self.config.validated_prefix_rate_multiplier,
            ipv4_prefix_len=self.config.rate_limit_ipv4_prefix_len,
            ipv6_prefix_len=self.config.rate_limit_ipv6_prefix_len,
            max_tracked_prefixes=self.config.rate_limit_max_prefixes,
            penalty_cap=self.config.rate_limit_penalty_cap,
        )
        self.amp_ledger = AntiAmplificationLedger()
        self.strike_register = ZeroRttStrikeRegister(
            max_entries=self.config.zero_rtt_max_entries,
            epoch_window_s=self.config.zero_rtt_epoch_window_s,
        )
        self.migration_guard = ConnectionMigrationGuard(
            challenge_ttl_s=self.config.path_challenge_ttl_s,
        )
        self._lock = threading.RLock()
        self.stats: Dict[str, int] = {
            "total_inbound_packets": 0,
            "total_inbound_bytes": 0,
            "total_outbound_bytes": 0,
            "retries_issued": 0,
            "handshakes_accepted": 0,
            "zero_rtt_accepted": 0,
            "zero_rtt_replays_blocked": 0,
            "undersized_initials_dropped": 0,
            "invalid_tokens_dropped": 0,
            "amp_budget_drops": 0,
            "rate_limit_drops": 0,
            "path_challenges_issued": 0,
            "migrations_accepted": 0,
            "migration_hijacks_blocked": 0,
            "initial_aead_verified": 0,
            "initial_aead_failed": 0,
            "initial_hp_short_dropped": 0,
            "retry_grace_accepts": 0,
            "retry_evicted_epoch_drops": 0,
            "retry_future_epoch_drops": 0,
            "retry_replayed_drops": 0,
            "retry_expired_drops": 0,
        }

    def _record_token_failure_stat(self, reason: str) -> None:
        with self._lock:
            self.stats["invalid_tokens_dropped"] += 1
            if reason == "RETRY_TOKEN_EVICTED_EPOCH":
                self.stats["retry_evicted_epoch_drops"] += 1
            elif reason == "RETRY_TOKEN_FUTURE_EPOCH":
                self.stats["retry_future_epoch_drops"] += 1
            elif reason in ("RETRY_TOKEN_REPLAYED", "RETRY_TOKEN_REPLAY_FULL"):
                self.stats["retry_replayed_drops"] += 1
            elif reason == "RETRY_TOKEN_EXPIRED":
                self.stats["retry_expired_drops"] += 1

    def _finish(
        self,
        t0_ns: int,
        accepted: bool,
        action: DefenseAction,
        reason: str,
        in_bytes: int,
        out_bytes_payload: bytes,
        validated_addr: bool,
    ) -> DefenseVerdict:
        out_len = len(out_bytes_payload)
        with self._lock:
            self.stats["total_outbound_bytes"] += out_len
        elapsed_us = (time.perf_counter_ns() - t0_ns) / 1000.0
        amp_ratio = (out_len / in_bytes) if in_bytes > 0 else 0.0
        return DefenseVerdict(
            accepted=accepted,
            action=action,
            reason=reason,
            response_bytes=out_bytes_payload,
            latency_us=elapsed_us,
            inbound_bytes=in_bytes,
            outbound_bytes=out_len,
            amplification_ratio=amp_ratio,
            validated_addr=validated_addr,
        )

    def _build_handshake_flight(self, client_scid: bytes, server_scid: bytes, target_len: int) -> bytes:
        base_payload = b"SH_CERT_EE_FIN"
        base_pkt = QuicWireCodec.encode_handshake(
            dcid=client_scid,
            scid=server_scid,
            payload=base_payload,
            packet_number=1,
        )
        if len(base_pkt) >= target_len:
            return base_pkt
        # Account for 1-byte vs 2-byte varint growth when padding up to target_len
        pad_len = max(0, target_len - len(base_pkt))
        pkt = QuicWireCodec.encode_handshake(
            dcid=client_scid,
            scid=server_scid,
            payload=base_payload + (b"\x00" * pad_len),
            packet_number=1,
        )
        if len(pkt) > target_len and pad_len >= (len(pkt) - target_len):
            pad_len -= len(pkt) - target_len
            pkt = QuicWireCodec.encode_handshake(
                dcid=client_scid,
                scid=server_scid,
                payload=base_payload + (b"\x00" * pad_len),
                packet_number=1,
            )
        return pkt

    def _build_protected_initial_flight(
        self,
        client_dcid_used: bytes,
        client_scid: bytes,
        server_scid: bytes,
        target_len: int,
    ) -> bytes:
        """Build an RFC 9001 AEAD + Header-Protected Server Initial ACK+CRYPTO flight."""
        suite = self.config.initial_cipher_suite
        # RFC 9001 Sec. 5.2: Server Initial keys derive from the client's current Initial DCID
        srv_keys = derive_initial_keys_v1(client_dcid_used, suite=suite)["server"]
        base_payload = b"\x02\x00\x00\x00\x00\x06\x00\x0eSH_CERT_EE_FIN"
        return QuicPacketProtection.protect_initial(
            dcid=client_scid,
            scid=server_scid,
            payload_plaintext=base_payload,
            token=b"",
            packet_number=1,
            pn_len=2,
            pad_to_min_len=target_len,
            keys=srv_keys,
            suite=suite,
            direction="server",
        )

    def _issue_retry_response(
        self,
        t0_ns: int,
        in_len: int,
        peer_addr: Tuple[str, int],
        client_dcid: bytes,
        client_scid: bytes,
        ts_us: int,
    ) -> DefenseVerdict:
        if self.config.enable_amp_aware_rate_limit:
            est_len = estimate_retry_wire_len(
                peer_ip=peer_addr[0],
                original_dcid_len=len(client_dcid),
                client_scid_len=len(client_scid),
                retry_scid_len=self.config.retry_scid_len,
            )
            decision = self.rate_limiter.allow_retry(
                peer_ip=peer_addr[0],
                planned_bytes=est_len,
                inbound_bytes=in_len,
                now_us=ts_us,
            )
            if not decision.allowed:
                with self._lock:
                    self.stats["rate_limit_drops"] += 1
                return self._finish(
                    t0_ns,
                    False,
                    DefenseAction.DROP_RATE_LIMIT,
                    decision.reason,
                    in_len,
                    b"",
                    False,
                )
        retry_scid = os.urandom(self.config.retry_scid_len)
        tok = self.token_engine.issue_token(
            client_ip=peer_addr[0],
            original_dcid=client_dcid,
            retry_scid=retry_scid,
            now_us=ts_us,
        )
        retry_wire = QuicWireCodec.encode_retry(
            dcid=client_scid,
            scid=retry_scid,
            retry_token=tok,
            original_dcid=client_dcid,
        )
        if self.config.enforce_3x_anti_amplification:
            if not self.amp_ledger.try_consume_outbound(peer_addr, len(retry_wire)):
                with self._lock:
                    self.stats["amp_budget_drops"] += 1
                return self._finish(
                    t0_ns,
                    False,
                    DefenseAction.DROP_AMP_BUDGET,
                    "AMP_3X_BUDGET_EXCEEDED",
                    in_len,
                    b"",
                    False,
                )
        with self._lock:
            self.stats["retries_issued"] += 1
        return self._finish(
            t0_ns,
            False,
            DefenseAction.ISSUE_RETRY,
            "RETRY_CHALLENGE_ISSUED",
            in_len,
            retry_wire,
            False,
        )

    def process_datagram(
        self,
        raw_bytes: bytes,
        peer_addr: Tuple[str, int],
        now_us: Optional[int] = None,
    ) -> DefenseVerdict:
        """Process an incoming QUIC UDP datagram through the ordered defense pipeline."""
        t0_ns = time.perf_counter_ns()
        in_len = len(raw_bytes)
        ts_us = now_us if now_us is not None else time.time_ns() // 1000

        with self._lock:
            self.stats["total_inbound_packets"] += 1
            self.stats["total_inbound_bytes"] += in_len

        # Fast-path for RFC 9001 protected Initial packets (HP masks low 4 bits of first byte)
        is_long_initial = (
            in_len >= 1
            and (raw_bytes[0] & 0xC0) == 0xC0
            and ((raw_bytes[0] >> 4) & 0x03) == 0
        )
        if self.config.enforce_initial_aead_protection and is_long_initial:
            if self.config.enforce_initial_min_1200b and in_len < 1200:
                self.amp_ledger.record_inbound(peer_addr, in_len)
                with self._lock:
                    self.stats["undersized_initials_dropped"] += 1
                return self._finish(
                    t0_ns,
                    False,
                    DefenseAction.DROP_SILENT,
                    "INITIAL_UNDERSIZED_DROP",
                    in_len,
                    b"",
                    False,
                )
            try:
                dcid, scid, token, pn_offset, pkt_end, _, _ = parse_initial_header_bounds(raw_bytes)
            except ValueError as exc:
                self.amp_ledger.record_inbound(peer_addr, in_len)
                with self._lock:
                    self.stats["initial_hp_short_dropped"] += 1
                return self._finish(
                    t0_ns,
                    False,
                    DefenseAction.DROP_SILENT,
                    f"MALFORMED_INITIAL_WIRE:{exc}",
                    in_len,
                    b"",
                    False,
                )
            if pkt_end - pn_offset < 20:
                self.amp_ledger.record_inbound(peer_addr, in_len)
                with self._lock:
                    self.stats["initial_hp_short_dropped"] += 1
                return self._finish(
                    t0_ns,
                    False,
                    DefenseAction.DROP_SILENT,
                    "INITIAL_HP_SAMPLE_SHORT",
                    in_len,
                    b"",
                    False,
                )

            self.amp_ledger.record_inbound(peer_addr, in_len)
            suite = self.config.initial_cipher_suite

            # Optional fast-path: emit stateless Retry before HKDF + HP + AEAD-open
            if self.config.require_retry_token and not token and not self.config.verify_initial_aead_before_retry:
                return self._issue_retry_response(t0_ns, in_len, peer_addr, dcid, scid, ts_us)

            # Token check prior to AEAD decryption if token is present (avoids wasting AEAD on forged tokens).
            # Defer replay consumption until after AEAD succeeds to prevent pre-AEAD token-burn DoS.
            token_meta = None
            token_reason = ""
            if self.config.require_retry_token and token:
                ok, token_reason, token_meta = self.token_engine.verify_token(
                    token=token,
                    client_ip=peer_addr[0],
                    expected_retry_scid=dcid,
                    now_us=ts_us,
                    consume_replay=False,
                )
                if not ok:
                    self._record_token_failure_stat(token_reason)
                    return self._finish(
                        t0_ns,
                        False,
                        DefenseAction.DROP_SILENT,
                        token_reason,
                        in_len,
                        b"",
                        False,
                    )

            # Remove RFC 9001 Header Protection and verify AEAD tag on client Initial
            try:
                cli_keys = derive_initial_keys_v1(dcid, suite=suite)["client"]
                unprot = QuicPacketProtection.unprotect_initial(
                    raw_bytes,
                    keys=cli_keys,
                    suite=suite,
                    direction="client",
                    check_reserved_bits=True,
                )
            except (InvalidTag, ValueError):
                if self.config.enable_amp_aware_rate_limit:
                    self.rate_limiter.record_aead_failure(peer_addr[0], now_us=ts_us)
                with self._lock:
                    self.stats["initial_aead_failed"] += 1
                return self._finish(
                    t0_ns,
                    False,
                    DefenseAction.DROP_SILENT,
                    "INITIAL_AEAD_AUTH_FAILED",
                    in_len,
                    b"",
                    False,
                )

            with self._lock:
                self.stats["initial_aead_verified"] += 1

            if self.config.require_retry_token and not unprot.token:
                return self._issue_retry_response(t0_ns, in_len, peer_addr, unprot.dcid, unprot.scid, ts_us)

            if self.config.require_retry_token:
                if token_meta is not None and self.config.token_anti_replay_cache_size > 0:
                    c_ok, c_reason = self.token_engine.mark_token_consumed(
                        token=unprot.token,
                        issued_at_us=token_meta.issued_at_us,
                        now_us=ts_us,
                        peer_tuple=(peer_addr[0], peer_addr[1], unprot.dcid, unprot.packet_number),
                    )
                    if not c_ok:
                        self._record_token_failure_stat(c_reason)
                        return self._finish(
                            t0_ns,
                            False,
                            DefenseAction.DROP_SILENT,
                            c_reason,
                            in_len,
                            b"",
                            False,
                        )
                if token_reason == "RETRY_TOKEN_VALID_GRACE":
                    with self._lock:
                        self.stats["retry_grace_accepts"] += 1
                self.amp_ledger.mark_validated(peer_addr)
                if self.config.enable_amp_aware_rate_limit:
                    self.rate_limiter.record_validated(peer_addr[0], now_us=ts_us)
                server_scid = unprot.dcid
                self.migration_guard.register_session(server_scid, peer_addr)
                flight = self._build_protected_initial_flight(
                    unprot.dcid,
                    unprot.scid,
                    server_scid,
                    self.config.validated_server_response_bytes,
                )
                self.amp_ledger.try_consume_outbound(peer_addr, len(flight))
                with self._lock:
                    self.stats["handshakes_accepted"] += 1
                return self._finish(
                    t0_ns,
                    True,
                    DefenseAction.ACCEPT_HANDSHAKE,
                    "INITIAL_AEAD_TOKEN_VALIDATED",
                    in_len,
                    flight,
                    True,
                )

            # Unprotected/3x-only baseline with full RFC 9001 Initial AEAD/HP
            server_scid = os.urandom(self.config.short_dcid_len)
            flight = self._build_protected_initial_flight(
                unprot.dcid,
                unprot.scid,
                server_scid,
                self.config.unvalidated_server_response_bytes,
            )
            if self.config.enforce_3x_anti_amplification:
                if not self.amp_ledger.try_consume_outbound(peer_addr, len(flight)):
                    with self._lock:
                        self.stats["amp_budget_drops"] += 1
                    return self._finish(
                        t0_ns,
                        False,
                        DefenseAction.DROP_AMP_BUDGET,
                        "AMP_3X_BUDGET_EXCEEDED",
                        in_len,
                        b"",
                        False,
                    )
            self.migration_guard.register_session(server_scid, peer_addr)
            with self._lock:
                self.stats["handshakes_accepted"] += 1
            return self._finish(
                t0_ns,
                True,
                DefenseAction.ACCEPT_HANDSHAKE,
                "INITIAL_AEAD_ACCEPTED_UNVALIDATED",
                in_len,
                flight,
                False,
            )

        try:
            pkt = QuicWireCodec.decode(raw_bytes, short_dcid_len=self.config.short_dcid_len)
        except ValueError as exc:
            return self._finish(
                t0_ns,
                False,
                DefenseAction.DROP_SILENT,
                f"MALFORMED_WIRE:{exc}",
                in_len,
                b"",
                False,
            )

        self.amp_ledger.record_inbound(peer_addr, in_len)

        if pkt.packet_type == PacketType.INITIAL:
            if self.config.enforce_initial_min_1200b and in_len < 1200:
                with self._lock:
                    self.stats["undersized_initials_dropped"] += 1
                return self._finish(
                    t0_ns,
                    False,
                    DefenseAction.DROP_SILENT,
                    "INITIAL_UNDERSIZED_DROP",
                    in_len,
                    b"",
                    False,
                )

            if self.config.require_retry_token:
                if not pkt.token:
                    return self._issue_retry_response(t0_ns, in_len, peer_addr, pkt.dcid, pkt.scid, ts_us)

                # Token present: verify IP, RSCID == pkt.dcid, TTL, and optional single-use replay cache
                ok, reason, _meta = self.token_engine.verify_token(
                    token=pkt.token,
                    client_ip=peer_addr[0],
                    expected_retry_scid=pkt.dcid,
                    now_us=ts_us,
                    consume_replay=True,
                    peer_tuple=(peer_addr[0], peer_addr[1], pkt.dcid, pkt.packet_number),
                )
                if not ok:
                    self._record_token_failure_stat(reason)
                    return self._finish(
                        t0_ns,
                        False,
                        DefenseAction.DROP_SILENT,
                        reason,
                        in_len,
                        b"",
                        False,
                    )
                if reason == "RETRY_TOKEN_VALID_GRACE":
                    with self._lock:
                        self.stats["retry_grace_accepts"] += 1
                self.amp_ledger.mark_validated(peer_addr)
                if self.config.enable_amp_aware_rate_limit:
                    self.rate_limiter.record_validated(peer_addr[0], now_us=ts_us)
                server_scid = pkt.dcid
                self.migration_guard.register_session(server_scid, peer_addr)
                flight = self._build_handshake_flight(
                    pkt.scid, server_scid, self.config.validated_server_response_bytes
                )
                self.amp_ledger.try_consume_outbound(peer_addr, len(flight))
                with self._lock:
                    self.stats["handshakes_accepted"] += 1
                return self._finish(
                    t0_ns,
                    True,
                    DefenseAction.ACCEPT_HANDSHAKE,
                    "INITIAL_TOKEN_VALIDATED",
                    in_len,
                    flight,
                    True,
                )

            # Unprotected or 3x-budget-only baseline mode
            server_scid = os.urandom(self.config.short_dcid_len)
            flight = self._build_handshake_flight(
                pkt.scid, server_scid, self.config.unvalidated_server_response_bytes
            )
            if self.config.enforce_3x_anti_amplification:
                if not self.amp_ledger.try_consume_outbound(peer_addr, len(flight)):
                    with self._lock:
                        self.stats["amp_budget_drops"] += 1
                    return self._finish(
                        t0_ns,
                        False,
                        DefenseAction.DROP_AMP_BUDGET,
                        "AMP_3X_BUDGET_EXCEEDED",
                        in_len,
                        b"",
                        False,
                    )
            self.migration_guard.register_session(server_scid, peer_addr)
            with self._lock:
                self.stats["handshakes_accepted"] += 1
            return self._finish(
                t0_ns,
                True,
                DefenseAction.ACCEPT_HANDSHAKE,
                "INITIAL_ACCEPTED_UNVALIDATED",
                in_len,
                flight,
                False,
            )

        if pkt.packet_type == PacketType.ZERO_RTT:
            if not self.config.enforce_zero_rtt_strike_register:
                with self._lock:
                    self.stats["zero_rtt_accepted"] += 1
                return self._finish(
                    t0_ns,
                    True,
                    DefenseAction.ACCEPT_ZERO_RTT,
                    "ZERO_RTT_UNPROTECTED",
                    in_len,
                    b"0RTT_ACK",
                    True,
                )
            # Extract 8-byte ticket issuance timestamp prefix + early-data authenticator
            if len(pkt.payload) < 16:
                return self._finish(
                    t0_ns,
                    False,
                    DefenseAction.DROP_SILENT,
                    "ZERO_RTT_MALFORMED_PAYLOAD",
                    in_len,
                    b"",
                    False,
                )
            ticket_ts_us = struct.unpack("!Q", pkt.payload[:8])[0]
            ok, reason = self.strike_register.check_and_record(
                early_data_token=pkt.payload,
                ticket_issued_at_us=ticket_ts_us,
                now_us=ts_us,
            )
            if not ok:
                with self._lock:
                    self.stats["zero_rtt_replays_blocked"] += 1
                return self._finish(
                    t0_ns,
                    False,
                    DefenseAction.DROP_SILENT,
                    reason,
                    in_len,
                    b"",
                    False,
                )
            with self._lock:
                self.stats["zero_rtt_accepted"] += 1
            return self._finish(
                t0_ns,
                True,
                DefenseAction.ACCEPT_ZERO_RTT,
                reason,
                in_len,
                b"0RTT_ACK",
                True,
            )

        if pkt.packet_type == PacketType.SHORT_1RTT:
            if not self.config.enforce_path_migration_challenge:
                return self._finish(
                    t0_ns,
                    True,
                    DefenseAction.ACCEPT_1RTT,
                    "SHORT_1RTT_UNVALIDATED_MIGRATION",
                    in_len,
                    b"1RTT_ACK",
                    True,
                )

            status, challenge_frame = self.migration_guard.evaluate_short_packet(
                dcid=pkt.dcid,
                peer_addr=peer_addr,
                payload=pkt.payload,
                inbound_bytes=in_len,
                now_us=ts_us,
            )
            if status == "SAME_PATH":
                return self._finish(
                    t0_ns,
                    True,
                    DefenseAction.ACCEPT_1RTT,
                    "SHORT_1RTT_ACTIVE_PATH",
                    in_len,
                    b"1RTT_ACK",
                    True,
                )
            if status == "MIGRATED":
                self.amp_ledger.mark_validated(peer_addr)
                with self._lock:
                    self.stats["migrations_accepted"] += 1
                return self._finish(
                    t0_ns,
                    True,
                    DefenseAction.ACCEPT_MIGRATION,
                    "PATH_MIGRATION_AUTHENTICATED",
                    in_len,
                    b"MIGRATION_OK",
                    True,
                )
            if status == "CHALLENGE_ISSUED" and challenge_frame is not None:
                resp = QuicWireCodec.encode_short_1rtt(
                    dcid=pkt.dcid,
                    payload=challenge_frame,
                    packet_number=pkt.packet_number + 1,
                )
                if self.config.enforce_3x_anti_amplification:
                    if not self.amp_ledger.try_consume_outbound(peer_addr, len(resp)):
                        with self._lock:
                            self.stats["amp_budget_drops"] += 1
                        return self._finish(
                            t0_ns,
                            False,
                            DefenseAction.DROP_AMP_BUDGET,
                            "MIGRATION_3X_BUDGET_EXCEEDED",
                            in_len,
                            b"",
                            False,
                        )
                with self._lock:
                    self.stats["path_challenges_issued"] += 1
                return self._finish(
                    t0_ns,
                    False,
                    DefenseAction.ISSUE_PATH_CHALLENGE,
                    "PATH_CHALLENGE_SENT",
                    in_len,
                    resp,
                    False,
                )

            with self._lock:
                self.stats["migration_hijacks_blocked"] += 1
            return self._finish(
                t0_ns,
                False,
                DefenseAction.DROP_SILENT,
                status,
                in_len,
                b"",
                False,
            )

        return self._finish(
            t0_ns,
            False,
            DefenseAction.DROP_SILENT,
            f"UNSUPPORTED_PACKET_TYPE:{pkt.packet_type.value}",
            in_len,
            b"",
            False,
        )
