"""Stage 2 Red Engine: Full RFC 9001 AEAD/HP adversary, AF_UNIX/loopback multi-client stress, and jitter harness."""

from __future__ import annotations

import heapq
import os
import random
import selectors
import shutil
import socket
import struct
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ..blue_engine.packet_protection import (
    InvalidTag,
    QuicPacketProtection,
    derive_initial_keys_v1,
)
from ..blue_engine.quic_codec import QuicWireCodec
from ..blue_engine.retry_shield import QuicDefenseEndpoint
from ..models import (
    DefenseAction,
    JitterProfile,
    PacketType,
    QuicDefenseConfig,
    TransportMode,
)
from .quic_adversary import QuicSpoofAndReplayAttacker, _percentile, assert_isolated_loopback


def _make_short_unix_dir() -> str:
    """Create a private mode-0700 directory with a short path so AF_UNIX peer IDs stay <= 64 B."""
    return tempfile.mkdtemp(prefix="qr_", dir="/tmp")


def _socket_family(mode: TransportMode) -> int:
    if mode == TransportMode.LOOPBACK_UDP:
        return socket.AF_INET
    if mode == TransportMode.AF_UNIX_DGRAM:
        return socket.AF_UNIX
    raise ValueError(f"Unsupported transport mode: {mode}")


def _to_peer_tuple(mode: TransportMode, raw_addr: Any) -> Tuple[str, int]:
    if mode == TransportMode.LOOPBACK_UDP:
        return str(raw_addr[0]), int(raw_addr[1])
    return str(raw_addr), 0


class ProtectedInitialAttacker:
    """Adversarial generator for RFC 9001 AEAD + Header-Protected Initial probes and tampers."""

    @staticmethod
    def craft_protected_initial(
        dcid: Optional[bytes] = None,
        scid: Optional[bytes] = None,
        payload: bytes = b"\x06\x00\x16CHLO_TLS13_CLIENT_HELLO",
        token: bytes = b"",
        packet_number: int = 0,
        pn_len: int = 4,
        pad_to_min_len: int = 1200,
        suite: str = "aes128_gcm",
    ) -> Tuple[bytes, bytes, bytes]:
        use_dcid = dcid if dcid is not None else os.urandom(8)
        use_scid = scid if scid is not None else os.urandom(8)
        wire = QuicPacketProtection.protect_initial(
            dcid=use_dcid,
            scid=use_scid,
            payload_plaintext=payload,
            token=token,
            packet_number=packet_number,
            pn_len=pn_len,
            pad_to_min_len=pad_to_min_len,
            suite=suite,
            direction="client",
        )
        return wire, use_dcid, use_scid

    @staticmethod
    def craft_forged_aead_initial(
        dcid: Optional[bytes] = None,
        scid: Optional[bytes] = None,
        mode: str = "flip_tag",
        suite: str = "aes128_gcm",
        pad_to_min_len: int = 1200,
    ) -> bytes:
        wire, _, _ = ProtectedInitialAttacker.craft_protected_initial(
            dcid=dcid,
            scid=scid,
            suite=suite,
            pad_to_min_len=pad_to_min_len,
        )
        buf = bytearray(wire)
        if mode == "flip_tag":
            buf[-1] ^= 0x5A
        elif mode == "flip_ciphertext":
            mid = len(buf) // 2
            buf[mid] ^= 0xFF
        elif mode == "flip_hp_byte":
            buf[0] ^= 0x05
        elif mode == "random_body":
            # Keep Long Header Initial prefix + Length varint intact, randomize protected region
            prefix_end = 5 + 1 + buf[5] + 1
            scid_len = buf[prefix_end - 1]
            hdr_end = prefix_end + scid_len + 1 + 2  # token_len=0 + 2-byte length
            buf[hdr_end:] = os.urandom(len(buf) - hdr_end)
        else:
            raise ValueError(f"Unsupported forged Initial mutation mode: {mode}")
        return bytes(buf)

    @staticmethod
    def craft_short_hp_sample_initial(
        dcid: Optional[bytes] = None,
        scid: Optional[bytes] = None,
    ) -> bytes:
        """Craft an Initial Long Header with Length < 20 B (insufficient for 16 B HP sample)."""
        use_dcid = dcid if dcid is not None else os.urandom(8)
        use_scid = scid if scid is not None else os.urandom(8)
        header = (
            struct.pack("!BIB", 0xC3, 0x00000001, len(use_dcid))
            + use_dcid
            + struct.pack("!B", len(use_scid))
            + use_scid
            + b"\x00"  # token len = 0
            + b"\x0c"  # pkt len = 12 (< 20 bytes)
            + (b"\xaa" * 12)
        )
        # Pad datagram beyond 1,200 bytes externally to test parser bound check independent of floor
        return header + (b"\x00" * (1200 - len(header)))


class IsolatedQuicTransportServer:
    """Non-blocking selectors server bound strictly to 127.0.0.1 UDP or private AF_UNIX SOCK_DGRAM."""

    def __init__(
        self,
        endpoint: QuicDefenseEndpoint,
        mode: TransportMode = TransportMode.LOOPBACK_UDP,
        host: str = "127.0.0.1",
        port: int = 0,
        unix_dir: Optional[str] = None,
    ) -> None:
        self.endpoint = endpoint
        self.mode = mode
        self._owns_unix_dir = False
        self.unix_dir: Optional[str] = unix_dir
        self.sock = socket.socket(_socket_family(mode), socket.SOCK_DGRAM)
        if mode == TransportMode.LOOPBACK_UDP:
            assert_isolated_loopback(host)
            self.sock.bind((host, port))
            self.address: Any = self.sock.getsockname()
            self.host, self.port = self.address
        else:
            if self.unix_dir is None:
                self.unix_dir = _make_short_unix_dir()
                self._owns_unix_dir = True
            self.sock_path = os.path.join(self.unix_dir, "s.sock")
            if os.path.exists(self.sock_path):
                os.unlink(self.sock_path)
            self.sock.bind(self.sock_path)
            self.address = self.sock_path
            self.host, self.port = self.sock_path, 0
        self.sock.setblocking(False)
        self._selector = selectors.DefaultSelector()
        self._selector.register(self.sock, selectors.EVENT_READ)
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            events = self._selector.select(timeout=0.005)
            for key, _ in events:
                while True:
                    try:
                        data, raw_peer = key.fileobj.recvfrom(65535)
                    except BlockingIOError:
                        break
                    except OSError:
                        break
                    if not raw_peer:
                        continue
                    peer_addr = _to_peer_tuple(self.mode, raw_peer)
                    verdict = self.endpoint.process_datagram(data, peer_addr)
                    if verdict.response_bytes:
                        try:
                            key.fileobj.sendto(verdict.response_bytes, raw_peer)
                        except OSError:
                            pass

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        self._selector.close()
        self.sock.close()
        if self.mode == TransportMode.AF_UNIX_DGRAM:
            if os.path.exists(self.sock_path):
                try:
                    os.unlink(self.sock_path)
                except OSError:
                    pass
            if self._owns_unix_dir and self.unix_dir and os.path.isdir(self.unix_dir):
                shutil.rmtree(self.unix_dir, ignore_errors=True)


class NetworkImpairmentProxy:
    """Isolated 127.0.0.1 UDP delay, jitter, loss, reordering, and duplication relay."""

    def __init__(
        self,
        upstream_addr: Tuple[str, int],
        profile: JitterProfile,
        host: str = "127.0.0.1",
    ) -> None:
        assert_isolated_loopback(host)
        assert_isolated_loopback(upstream_addr[0])
        self.upstream_addr = upstream_addr
        self.profile = profile
        self._rng = random.Random(profile.seed)
        self._lock = threading.Lock()
        self._heap: List[Tuple[float, int, socket.socket, bytes, Tuple[str, int]]] = []
        self._seq = 0
        self._stop = threading.Event()
        self._wake = threading.Event()

        self.front_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.front_sock.bind((host, 0))
        self.front_sock.setblocking(False)
        self.host, self.port = self.front_sock.getsockname()
        self.address = (self.host, self.port)

        self._client_socks: Dict[Tuple[str, int], socket.socket] = {}
        self._back_to_client: Dict[int, Tuple[str, int]] = {}
        self._selector = selectors.DefaultSelector()
        self._selector.register(self.front_sock, selectors.EVENT_READ, data="front")

        self.stats: Dict[str, int] = {
            "tx_packets": 0,
            "dropped_packets": 0,
            "reordered_packets": 0,
            "duplicated_packets": 0,
            "delivered_packets": 0,
        }
        self._rx_thread: Optional[threading.Thread] = None
        self._tx_thread: Optional[threading.Thread] = None

    def _get_or_open_back_sock(self, client_addr: Tuple[str, int]) -> socket.socket:
        sock = self._client_socks.get(client_addr)
        if sock is None:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.bind(("127.0.0.1", 0))
            sock.setblocking(False)
            self._client_socks[client_addr] = sock
            self._back_to_client[sock.fileno()] = client_addr
            self._selector.register(sock, selectors.EVENT_READ, data="back")
        return sock

    def _schedule(self, out_sock: socket.socket, data: bytes, dst: Tuple[str, int]) -> None:
        with self._lock:
            self.stats["tx_packets"] += 1
            if self._rng.random() < self.profile.loss_rate:
                self.stats["dropped_packets"] += 1
                return
            copies = 2 if self._rng.random() < self.profile.dup_rate else 1
            if copies == 2:
                self.stats["duplicated_packets"] += 1
            for copy_idx in range(copies):
                delay_ms = max(
                    0.0,
                    self._rng.gauss(self.profile.mean_delay_ms, self.profile.jitter_std_ms),
                )
                if copy_idx == 0 and self._rng.random() < self.profile.reorder_rate:
                    delay_ms += max(0.5, self.profile.jitter_std_ms * 2.5 + 1.0)
                    self.stats["reordered_packets"] += 1
                elif copy_idx == 1:
                    delay_ms += 0.3
                due = time.perf_counter() + (delay_ms / 1000.0)
                self._seq += 1
                heapq.heappush(self._heap, (due, self._seq, out_sock, data, dst))
        self._wake.set()

    def start(self) -> None:
        self._rx_thread = threading.Thread(target=self._rx_loop, daemon=True)
        self._tx_thread = threading.Thread(target=self._tx_loop, daemon=True)
        self._rx_thread.start()
        self._tx_thread.start()

    def _rx_loop(self) -> None:
        while not self._stop.is_set():
            events = self._selector.select(timeout=0.005)
            for key, _ in events:
                sock: socket.socket = key.fileobj  # type: ignore[assignment]
                while True:
                    try:
                        data, peer = sock.recvfrom(65535)
                    except BlockingIOError:
                        break
                    except OSError:
                        break
                    if key.data == "front":
                        back = self._get_or_open_back_sock(peer)
                        self._schedule(back, data, self.upstream_addr)
                    else:
                        client_addr = self._back_to_client.get(sock.fileno())
                        if client_addr is not None:
                            self._schedule(self.front_sock, data, client_addr)

    def _tx_loop(self) -> None:
        while not self._stop.is_set():
            wait_s = 0.005
            due_items: List[Tuple[socket.socket, bytes, Tuple[str, int]]] = []
            now = time.perf_counter()
            with self._lock:
                while self._heap and self._heap[0][0] <= now:
                    _, _, out_sock, data, dst = heapq.heappop(self._heap)
                    due_items.append((out_sock, data, dst))
                if self._heap:
                    wait_s = max(0.0, min(0.005, self._heap[0][0] - now))
            for out_sock, data, dst in due_items:
                try:
                    out_sock.sendto(data, dst)
                    with self._lock:
                        self.stats["delivered_packets"] += 1
                except OSError:
                    pass
            if not due_items:
                self._wake.wait(timeout=wait_s)
                self._wake.clear()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()
        if self._rx_thread is not None:
            self._rx_thread.join(timeout=2.0)
        if self._tx_thread is not None:
            self._tx_thread.join(timeout=2.0)
        self._selector.close()
        self.front_sock.close()
        for sock in self._client_socks.values():
            sock.close()


DEFAULT_JITTER_PROFILES: Tuple[JitterProfile, ...] = (
    JitterProfile(name="clean", mean_delay_ms=0.0, jitter_std_ms=0.0, loss_rate=0.0, reorder_rate=0.0, dup_rate=0.0, seed=101),
    JitterProfile(name="mobile_lte", mean_delay_ms=0.5, jitter_std_ms=0.8, loss_rate=0.02, reorder_rate=0.05, dup_rate=0.01, seed=202),
    JitterProfile(name="congested_wifi", mean_delay_ms=1.0, jitter_std_ms=2.0, loss_rate=0.05, reorder_rate=0.15, dup_rate=0.03, seed=303),
    JitterProfile(name="severe_lossy", mean_delay_ms=1.5, jitter_std_ms=3.0, loss_rate=0.12, reorder_rate=0.25, dup_rate=0.05, seed=404),
)


class QuicStage2Evaluator:
    """Stage 2 benchmark harness: AEAD+HP suites, ordering ablation, multi-client stress, and jitter sweeps."""

    @staticmethod
    def run_packet_protection_microbenchmarks(
        iterations: int = 3000,
        suites: Sequence[str] = ("aes128_gcm", "aes256_gcm", "chacha20_poly1305"),
    ) -> Dict[str, Dict[str, Dict[str, float]]]:
        """Benchmark RFC 9001 Initial (1,200 B) and Short 1-RTT (1,200 B) AEAD + HP across cipher suites."""
        odcid = bytes.fromhex("8394c8f03e515708")
        scid = bytes.fromhex("1122334455667788")
        payload_init = b"\x06\x00\x16CHLO_TLS13_CLIENT_HELLO"
        payload_1rtt = b"A" * 1170

        def bench(fn, payload_len: int) -> Dict[str, float]:
            lat_us: List[float] = []
            t_start = time.perf_counter_ns()
            for idx in range(iterations):
                t0 = time.perf_counter_ns()
                fn(idx)
                lat_us.append((time.perf_counter_ns() - t0) / 1000.0)
            total_s = (time.perf_counter_ns() - t_start) / 1e9
            lat_us.sort()
            ops_s = iterations / total_s if total_s > 0 else 0.0
            mib_s = (ops_s * payload_len) / (1024.0 * 1024.0)
            return {
                "mean_us": round(sum(lat_us) / len(lat_us), 3),
                "p50_us": round(_percentile(lat_us, 50.0), 3),
                "p95_us": round(_percentile(lat_us, 95.0), 3),
                "p99_us": round(_percentile(lat_us, 99.0), 3),
                "ops_per_sec": round(ops_s, 1),
                "mib_per_sec": round(mib_s, 2),
            }

        results: Dict[str, Dict[str, Dict[str, float]]] = {}
        for suite in suites:
            cli_keys = derive_initial_keys_v1(odcid, suite=suite)["client"]
            protected_init = QuicPacketProtection.protect_initial(
                dcid=odcid,
                scid=scid,
                payload_plaintext=payload_init,
                packet_number=2,
                pn_len=4,
                pad_to_min_len=1200,
                keys=cli_keys,
                suite=suite,
            )
            protected_short = QuicPacketProtection.protect_short_1rtt(
                dcid=scid,
                payload_plaintext=payload_1rtt,
                packet_number=42,
                pn_len=2,
                keys=cli_keys,
                suite=suite,
            )
            results[suite] = {
                "derive_initial_keys": bench(lambda _: derive_initial_keys_v1(odcid, suite=suite), 0),
                "protect_initial_1200b": bench(
                    lambda i: QuicPacketProtection.protect_initial(
                        dcid=odcid,
                        scid=scid,
                        payload_plaintext=payload_init,
                        packet_number=i,
                        pn_len=4,
                        pad_to_min_len=1200,
                        keys=cli_keys,
                        suite=suite,
                    ),
                    1200,
                ),
                "unprotect_initial_1200b": bench(
                    lambda _: QuicPacketProtection.unprotect_initial(
                        protected_init,
                        keys=cli_keys,
                        suite=suite,
                        largest_pn=1,
                    ),
                    1200,
                ),
                "protect_short_1rtt_1200b": bench(
                    lambda i: QuicPacketProtection.protect_short_1rtt(
                        dcid=scid,
                        payload_plaintext=payload_1rtt,
                        packet_number=i,
                        pn_len=2,
                        keys=cli_keys,
                        suite=suite,
                    ),
                    len(protected_short),
                ),
                "unprotect_short_1rtt_1200b": bench(
                    lambda _: QuicPacketProtection.unprotect_short_1rtt(
                        protected_short,
                        dcid_len=len(scid),
                        keys=cli_keys,
                        suite=suite,
                        largest_pn=41,
                    ),
                    len(protected_short),
                ),
            }
        return results

    @staticmethod
    def run_aead_retry_ordering_ablation(
        valid_flood: int = 200,
        forged_aead_flood: int = 200,
        undersized_flood: int = 100,
        legit_clients: int = 40,
        suite: str = "aes128_gcm",
    ) -> Dict[str, Dict[str, Any]]:
        """Compare unprotected_open, amp_limit_3x_only, retry_before_aead, and aead_before_retry."""
        profiles = {
            "unprotected_open": QuicDefenseConfig(
                profile_name="unprotected_open",
                require_retry_token=False,
                enforce_3x_anti_amplification=False,
                enforce_initial_min_1200b=False,
                enforce_initial_aead_protection=True,
                verify_initial_aead_before_retry=True,
                initial_cipher_suite=suite,
                unvalidated_server_response_bytes=3600,
            ),
            "amp_limit_3x_only": QuicDefenseConfig(
                profile_name="amp_limit_3x_only",
                require_retry_token=False,
                enforce_3x_anti_amplification=True,
                enforce_initial_min_1200b=True,
                enforce_initial_aead_protection=True,
                verify_initial_aead_before_retry=True,
                initial_cipher_suite=suite,
                unvalidated_server_response_bytes=3600,
            ),
            "retry_before_initial_aead": QuicDefenseConfig(
                profile_name="retry_before_initial_aead",
                require_retry_token=True,
                enforce_3x_anti_amplification=True,
                enforce_initial_min_1200b=True,
                enforce_initial_aead_protection=True,
                verify_initial_aead_before_retry=False,
                initial_cipher_suite=suite,
                validated_server_response_bytes=3600,
            ),
            "aead_before_retry": QuicDefenseConfig(
                profile_name="aead_before_retry",
                require_retry_token=True,
                enforce_3x_anti_amplification=True,
                enforce_initial_min_1200b=True,
                enforce_initial_aead_protection=True,
                verify_initial_aead_before_retry=True,
                initial_cipher_suite=suite,
                validated_server_response_bytes=3600,
            ),
        }

        modes = ("flip_tag", "flip_ciphertext", "flip_hp_byte", "random_body")
        out: Dict[str, Dict[str, Any]] = {}

        for name, cfg in profiles.items():
            ep = QuicDefenseEndpoint(cfg)
            under_in = under_out = valid_in = valid_out = forged_in = forged_out = 0
            valid_lat: List[float] = []
            forged_lat: List[float] = []

            for idx in range(undersized_flood):
                probe, _, _ = ProtectedInitialAttacker.craft_protected_initial(
                    pad_to_min_len=0, suite=suite
                )
                victim = (f"198.51.100.{(idx % 40) + 1}", 30000 + idx)
                v = ep.process_datagram(probe, victim)
                under_in += v.inbound_bytes
                under_out += v.outbound_bytes

            for idx in range(valid_flood):
                probe, _, _ = ProtectedInitialAttacker.craft_protected_initial(
                    pad_to_min_len=1200, suite=suite, packet_number=idx
                )
                victim = (f"203.0.113.{(idx % 40) + 1}", 40000 + idx)
                v = ep.process_datagram(probe, victim)
                valid_in += v.inbound_bytes
                valid_out += v.outbound_bytes
                valid_lat.append(v.latency_us)

            for idx in range(forged_aead_flood):
                probe = ProtectedInitialAttacker.craft_forged_aead_initial(
                    mode=modes[idx % len(modes)], suite=suite, pad_to_min_len=1200
                )
                victim = (f"192.0.2.{(idx % 40) + 1}", 50000 + idx)
                v = ep.process_datagram(probe, victim)
                forged_in += v.inbound_bytes
                forged_out += v.outbound_bytes
                forged_lat.append(v.latency_us)

            legit_ok = 0
            for idx in range(legit_clients):
                addr = (f"10.10.0.{(idx % 40) + 1}", 60000 + idx)
                init1, odcid, scid = ProtectedInitialAttacker.craft_protected_initial(
                    pad_to_min_len=1200, suite=suite, packet_number=0
                )
                v1 = ep.process_datagram(init1, addr)
                if v1.action == DefenseAction.ACCEPT_HANDSHAKE:
                    srv_keys = derive_initial_keys_v1(odcid, suite=suite)["server"]
                    dec = QuicPacketProtection.unprotect_initial(
                        v1.response_bytes, keys=srv_keys, suite=suite, direction="server"
                    )
                    if dec.packet_type == PacketType.INITIAL:
                        legit_ok += 1
                elif v1.action == DefenseAction.ISSUE_RETRY:
                    retry_pkt = QuicWireCodec.decode(v1.response_bytes)
                    assert QuicWireCodec.verify_retry_integrity_tag(odcid, retry_pkt)
                    # RFC 9001 Sec. 5.2: re-key Initial #2 under Retry SCID
                    init2, rscid, _ = ProtectedInitialAttacker.craft_protected_initial(
                        dcid=retry_pkt.scid,
                        scid=scid,
                        token=retry_pkt.token,
                        pad_to_min_len=1200,
                        suite=suite,
                        packet_number=1,
                    )
                    v2 = ep.process_datagram(init2, addr)
                    if v2.accepted and v2.action == DefenseAction.ACCEPT_HANDSHAKE:
                        srv_keys = derive_initial_keys_v1(rscid, suite=suite)["server"]
                        dec = QuicPacketProtection.unprotect_initial(
                            v2.response_bytes, keys=srv_keys, suite=suite, direction="server"
                        )
                        if dec.packet_type == PacketType.INITIAL:
                            legit_ok += 1

            total_in = under_in + valid_in + forged_in
            total_out = under_out + valid_out + forged_out
            valid_lat.sort()
            forged_lat.sort()
            out[name] = {
                "flood_in_bytes": total_in,
                "flood_out_bytes": total_out,
                "total_amp_factor": round(total_out / total_in, 4) if total_in else 0.0,
                "undersized_amp_factor": round(under_out / under_in, 4) if under_in else 0.0,
                "valid_key_amp_factor": round(valid_out / valid_in, 4) if valid_in else 0.0,
                "forged_aead_amp_factor": round(forged_out / forged_in, 4) if forged_in else 0.0,
                "valid_flood_mean_us": round(sum(valid_lat) / len(valid_lat), 3),
                "valid_flood_p99_us": round(_percentile(valid_lat, 99.0), 3),
                "forged_flood_mean_us": round(sum(forged_lat) / len(forged_lat), 3),
                "forged_flood_p99_us": round(_percentile(forged_lat, 99.0), 3),
                "initial_aead_verified": ep.stats["initial_aead_verified"],
                "initial_aead_failed": ep.stats["initial_aead_failed"],
                "retries_issued": ep.stats["retries_issued"],
                "undersized_dropped": ep.stats["undersized_initials_dropped"],
                "legit_completed": legit_ok,
                "legit_total": legit_clients,
            }
        return out

    @staticmethod
    def _run_benign_protected_client(
        mode: TransportMode,
        server_addr: Any,
        unix_dir: Optional[str],
        client_id: int,
        handshakes: int,
        suite: str,
        timeout_s: float = 0.08,
        max_pto_retries: int = 5,
    ) -> Dict[str, Any]:
        sock = socket.socket(_socket_family(mode), socket.SOCK_DGRAM)
        sock_path = None
        if mode == TransportMode.LOOPBACK_UDP:
            sock.bind(("127.0.0.1", 0))
        else:
            assert unix_dir is not None
            sock_path = os.path.join(unix_dir, f"c{client_id}.sock")
            sock.bind(sock_path)
        sock.settimeout(timeout_s)

        lat_ms: List[float] = []
        completed = 0
        pto_events = 0
        zero_rtt_ok = 0
        zero_rtt_replays_blocked = 0
        migration_ok = 0
        attacker = QuicSpoofAndReplayAttacker()

        try:
            for hs_idx in range(handshakes):
                t0 = time.perf_counter_ns()
                odcid = os.urandom(8)
                scid = os.urandom(8)
                init1, _, _ = ProtectedInitialAttacker.craft_protected_initial(
                    dcid=odcid, scid=scid, pad_to_min_len=1200, suite=suite, packet_number=0
                )
                retry_pkt = None
                for attempt in range(max_pto_retries):
                    sock.sendto(init1, server_addr)
                    deadline = time.perf_counter() + timeout_s
                    while time.perf_counter() < deadline:
                        rem = max(0.001, deadline - time.perf_counter())
                        sock.settimeout(rem)
                        try:
                            resp, _ = sock.recvfrom(65535)
                            cand = QuicWireCodec.decode(resp)
                            if cand.packet_type == PacketType.RETRY and QuicWireCodec.verify_retry_integrity_tag(odcid, cand):
                                retry_pkt = cand
                                break
                        except socket.timeout:
                            break
                        except ValueError:
                            continue
                    if retry_pkt is not None:
                        break
                    pto_events += 1
                if retry_pkt is None:
                    continue

                init2, rscid, _ = ProtectedInitialAttacker.craft_protected_initial(
                    dcid=retry_pkt.scid,
                    scid=scid,
                    token=retry_pkt.token,
                    pad_to_min_len=1200,
                    suite=suite,
                    packet_number=1,
                )
                srv_keys = derive_initial_keys_v1(rscid, suite=suite)["server"]
                hs_done = False
                for attempt in range(max_pto_retries):
                    sock.sendto(init2, server_addr)
                    deadline = time.perf_counter() + timeout_s
                    while time.perf_counter() < deadline:
                        rem = max(0.001, deadline - time.perf_counter())
                        sock.settimeout(rem)
                        try:
                            resp2, _ = sock.recvfrom(65535)
                            if resp2 and (resp2[0] & 0xC0) == 0xC0 and ((resp2[0] >> 4) & 0x03) == 0:
                                dec = QuicPacketProtection.unprotect_initial(
                                    resp2, keys=srv_keys, suite=suite, direction="server"
                                )
                                if dec.packet_type == PacketType.INITIAL:
                                    hs_done = True
                                    break
                        except socket.timeout:
                            break
                        except (InvalidTag, ValueError):
                            continue
                    if hs_done:
                        break
                    pto_events += 1
                if not hs_done:
                    continue

                completed += 1
                lat_ms.append((time.perf_counter_ns() - t0) / 1e6)

                # One 0-RTT fresh + replay check per client handshake #0
                if hs_idx == 0:
                    now_us = time.time_ns() // 1000
                    z_nonce = struct.pack("!II", client_id, hs_idx) + b"STRESS0R"
                    z_pkt = attacker.craft_zero_rtt_probe(rscid, scid, now_us, z_nonce)
                    sock.sendto(z_pkt, server_addr)
                    z_deadline = time.perf_counter() + timeout_s
                    got_0rtt = False
                    while time.perf_counter() < z_deadline:
                        sock.settimeout(max(0.001, z_deadline - time.perf_counter()))
                        try:
                            ack, _ = sock.recvfrom(65535)
                            if ack == b"0RTT_ACK":
                                got_0rtt = True
                                break
                        except socket.timeout:
                            break
                    if got_0rtt:
                        zero_rtt_ok += 1
                    # Immediate replay must receive no 0RTT_ACK
                    sock.sendto(z_pkt, server_addr)
                    rep_deadline = time.perf_counter() + 0.02
                    replay_accepted = False
                    while time.perf_counter() < rep_deadline:
                        sock.settimeout(max(0.001, rep_deadline - time.perf_counter()))
                        try:
                            rep_ack, _ = sock.recvfrom(65535)
                            if rep_ack == b"0RTT_ACK":
                                replay_accepted = True
                                break
                        except socket.timeout:
                            break
                    if not replay_accepted:
                        zero_rtt_replays_blocked += 1
                    sock.settimeout(timeout_s)

                # One migration test on handshake #0 (second isolated socket simulates roaming IP/port)
                if hs_idx == 0:
                    roam_sock = socket.socket(_socket_family(mode), socket.SOCK_DGRAM)
                    roam_path = None
                    try:
                        if mode == TransportMode.LOOPBACK_UDP:
                            roam_sock.bind(("127.0.0.2", 0))
                        else:
                            assert unix_dir is not None
                            roam_path = os.path.join(unix_dir, f"r{client_id}.sock")
                            roam_sock.bind(roam_path)
                        roam_sock.settimeout(timeout_s)
                        probe = attacker.craft_migration_hijack_probe(rscid, packet_number=50)
                        roam_sock.sendto(probe, server_addr)
                        ch_raw, _ = roam_sock.recvfrom(2048)
                        ch_pkt = QuicWireCodec.decode(ch_raw, short_dcid_len=len(rscid))
                        _, ch_data = QuicWireCodec.decode_path_frame(ch_pkt.payload)
                        ans = attacker.craft_migration_hijack_probe(rscid, packet_number=51, guessed_response=ch_data)
                        roam_sock.sendto(ans, server_addr)
                        mig_ack, _ = roam_sock.recvfrom(1024)
                        if mig_ack == b"MIGRATION_OK":
                            migration_ok += 1
                    except (socket.timeout, ValueError, OSError):
                        pass
                    finally:
                        roam_sock.close()
                        if roam_path and os.path.exists(roam_path):
                            try:
                                os.unlink(roam_path)
                            except OSError:
                                pass
        finally:
            sock.close()
            if sock_path and os.path.exists(sock_path):
                try:
                    os.unlink(sock_path)
                except OSError:
                    pass

        return {
            "completed": completed,
            "lat_ms": lat_ms,
            "pto_events": pto_events,
            "zero_rtt_ok": zero_rtt_ok,
            "zero_rtt_replays_blocked": zero_rtt_replays_blocked,
            "migration_ok": migration_ok,
        }

    @staticmethod
    def _run_attack_flood_client(
        mode: TransportMode,
        server_addr: Any,
        unix_dir: Optional[str],
        attacker_id: int,
        flood_packets: int,
        suite: str,
    ) -> Dict[str, int]:
        sock = socket.socket(_socket_family(mode), socket.SOCK_DGRAM)
        sock_path = None
        if mode == TransportMode.LOOPBACK_UDP:
            sock.bind(("127.0.0.2", 0))
        else:
            assert unix_dir is not None
            sock_path = os.path.join(unix_dir, f"a{attacker_id}.sock")
            sock.bind(sock_path)
        sock.settimeout(0.01)

        sent_bytes = 0
        recv_bytes = 0
        sent_pkts = 0
        try:
            for idx in range(flood_packets):
                kind = idx % 3
                if kind == 0:
                    pkt, _, _ = ProtectedInitialAttacker.craft_protected_initial(
                        pad_to_min_len=0, suite=suite, packet_number=idx
                    )
                elif kind == 1:
                    pkt = ProtectedInitialAttacker.craft_forged_aead_initial(
                        mode="flip_tag" if (idx % 2 == 0) else "flip_ciphertext",
                        suite=suite,
                    )
                else:
                    pkt, _, _ = ProtectedInitialAttacker.craft_protected_initial(
                        pad_to_min_len=1200, suite=suite, packet_number=idx
                    )
                sent_bytes += len(pkt)
                sent_pkts += 1
                try:
                    sock.sendto(pkt, server_addr)
                except OSError:
                    continue
            # Drain any responses (e.g., if policy allows Retry before AEAD)
            deadline = time.perf_counter() + 0.03
            while time.perf_counter() < deadline:
                try:
                    resp, _ = sock.recvfrom(65535)
                    recv_bytes += len(resp)
                except socket.timeout:
                    break
        finally:
            sock.close()
            if sock_path and os.path.exists(sock_path):
                try:
                    os.unlink(sock_path)
                except OSError:
                    pass

        return {"sent_pkts": sent_pkts, "sent_bytes": sent_bytes, "recv_bytes": recv_bytes}

    @staticmethod
    def run_multi_client_socket_stress(
        client_counts: Sequence[int] = (1, 4, 8, 16),
        handshakes_per_client: int = 4,
        attack_packets_per_worker: int = 12,
        modes: Sequence[TransportMode] = (TransportMode.LOOPBACK_UDP, TransportMode.AF_UNIX_DGRAM),
        suite: str = "aes128_gcm",
    ) -> Dict[str, List[Dict[str, Any]]]:
        """Run concurrent multi-client benign + adversarial stress over 127.0.0.1 UDP and AF_UNIX."""
        results: Dict[str, List[Dict[str, Any]]] = {}
        for mode in modes:
            mode_rows: List[Dict[str, Any]] = []
            for n_clients in client_counts:
                cfg = QuicDefenseConfig(
                    profile_name="full_aead_retry_shield",
                    require_retry_token=True,
                    enforce_3x_anti_amplification=True,
                    enforce_initial_min_1200b=True,
                    enforce_initial_aead_protection=True,
                    verify_initial_aead_before_retry=True,
                    initial_cipher_suite=suite,
                    validated_server_response_bytes=1200,
                )
                ep = QuicDefenseEndpoint(cfg)
                unix_dir = _make_short_unix_dir() if mode == TransportMode.AF_UNIX_DGRAM else None
                srv = IsolatedQuicTransportServer(ep, mode=mode, unix_dir=unix_dir)
                srv.start()
                t0 = time.perf_counter_ns()
                try:
                    with ThreadPoolExecutor(max_workers=n_clients + 2) as pool:
                        benign_futs = [
                            pool.submit(
                                QuicStage2Evaluator._run_benign_protected_client,
                                mode,
                                srv.address,
                                unix_dir,
                                cid,
                                handshakes_per_client,
                                suite,
                            )
                            for cid in range(n_clients)
                        ]
                        atk_workers = max(1, min(2, n_clients))
                        atk_futs = [
                            pool.submit(
                                QuicStage2Evaluator._run_attack_flood_client,
                                mode,
                                srv.address,
                                unix_dir,
                                aid,
                                attack_packets_per_worker,
                                suite,
                            )
                            for aid in range(atk_workers)
                        ]
                        benign_res = [f.result() for f in benign_futs]
                        atk_res = [f.result() for f in atk_futs]
                    wall_ms = (time.perf_counter_ns() - t0) / 1e6
                finally:
                    srv.stop()
                    if unix_dir and os.path.isdir(unix_dir):
                        shutil.rmtree(unix_dir, ignore_errors=True)

                lats = sorted(x for r in benign_res for x in r["lat_ms"])
                total_hs = n_clients * handshakes_per_client
                ok_hs = sum(r["completed"] for r in benign_res)
                atk_in = sum(r["sent_bytes"] for r in atk_res)
                atk_out = sum(r["recv_bytes"] for r in atk_res)
                mode_rows.append(
                    {
                        "clients": n_clients,
                        "handshakes_completed": ok_hs,
                        "handshakes_total": total_hs,
                        "completion_pct": round(100.0 * ok_hs / total_hs, 2) if total_hs else 0.0,
                        "wall_ms": round(wall_ms, 2),
                        "handshakes_per_sec": round(ok_hs / (wall_ms / 1000.0), 1) if wall_ms > 0 else 0.0,
                        "mean_hs_ms": round(sum(lats) / len(lats), 3) if lats else 0.0,
                        "p50_hs_ms": round(_percentile(lats, 50.0), 3),
                        "p95_hs_ms": round(_percentile(lats, 95.0), 3),
                        "p99_hs_ms": round(_percentile(lats, 99.0), 3),
                        "zero_rtt_fresh_ok": sum(r["zero_rtt_ok"] for r in benign_res),
                        "zero_rtt_replays_blocked": sum(r["zero_rtt_replays_blocked"] for r in benign_res),
                        "migrations_ok": sum(r["migration_ok"] for r in benign_res),
                        "attack_in_bytes": atk_in,
                        "attack_out_bytes": atk_out,
                        "attack_amp_factor": round(atk_out / atk_in, 4) if atk_in else 0.0,
                        "server_aead_verified": ep.stats["initial_aead_verified"],
                        "server_aead_failed": ep.stats["initial_aead_failed"],
                        "server_undersized_dropped": ep.stats["undersized_initials_dropped"],
                        "server_retries_issued": ep.stats["retries_issued"],
                    }
                )
            results[mode.value] = mode_rows
        return results

    @staticmethod
    def run_jitter_loss_reorder_sweep(
        profiles: Sequence[JitterProfile] = DEFAULT_JITTER_PROFILES,
        num_clients: int = 8,
        handshakes_per_client: int = 4,
        max_pto_retries: int = 6,
        suite: str = "aes128_gcm",
    ) -> List[Dict[str, Any]]:
        """Evaluate full RFC 9001 AEAD+HP Retry handshakes across live stochastic jitter/loss/reorder proxies."""
        rows: List[Dict[str, Any]] = []
        for prof in profiles:
            cfg = QuicDefenseConfig(
                profile_name="full_aead_retry_shield",
                require_retry_token=True,
                enforce_3x_anti_amplification=True,
                enforce_initial_min_1200b=True,
                enforce_initial_aead_protection=True,
                verify_initial_aead_before_retry=True,
                initial_cipher_suite=suite,
                validated_server_response_bytes=1200,
            )
            ep = QuicDefenseEndpoint(cfg)
            srv = IsolatedQuicTransportServer(ep, mode=TransportMode.LOOPBACK_UDP)
            srv.start()
            proxy = NetworkImpairmentProxy(upstream_addr=srv.address, profile=prof)
            proxy.start()
            t0 = time.perf_counter_ns()
            try:
                with ThreadPoolExecutor(max_workers=num_clients) as pool:
                    futs = [
                        pool.submit(
                            QuicStage2Evaluator._run_benign_protected_client,
                            TransportMode.LOOPBACK_UDP,
                            proxy.address,
                            None,
                            cid,
                            handshakes_per_client,
                            suite,
                            0.05,
                            max_pto_retries,
                        )
                        for cid in range(num_clients)
                    ]
                    client_res = [f.result() for f in futs]
                wall_ms = (time.perf_counter_ns() - t0) / 1e6
            finally:
                proxy.stop()
                srv.stop()

            lats = sorted(x for r in client_res for x in r["lat_ms"])
            total_hs = num_clients * handshakes_per_client
            ok_hs = sum(r["completed"] for r in client_res)
            total_pto = sum(r["pto_events"] for r in client_res)
            rows.append(
                {
                    "profile": prof.name,
                    "mean_delay_ms": prof.mean_delay_ms,
                    "jitter_std_ms": prof.jitter_std_ms,
                    "loss_rate": prof.loss_rate,
                    "reorder_rate": prof.reorder_rate,
                    "dup_rate": prof.dup_rate,
                    "handshakes_completed": ok_hs,
                    "handshakes_total": total_hs,
                    "completion_pct": round(100.0 * ok_hs / total_hs, 2) if total_hs else 0.0,
                    "mean_hs_ms": round(sum(lats) / len(lats), 3) if lats else 0.0,
                    "p50_hs_ms": round(_percentile(lats, 50.0), 3),
                    "p95_hs_ms": round(_percentile(lats, 95.0), 3),
                    "p99_hs_ms": round(_percentile(lats, 99.0), 3),
                    "pto_retries_total": total_pto,
                    "mean_pto_per_handshake": round(total_pto / ok_hs, 3) if ok_hs else 0.0,
                    "zero_rtt_fresh_ok": sum(r["zero_rtt_ok"] for r in client_res),
                    "zero_rtt_replays_blocked": sum(r["zero_rtt_replays_blocked"] for r in client_res),
                    "server_zero_rtt_accepted": ep.stats["zero_rtt_accepted"],
                    "server_zero_rtt_replays_blocked": ep.stats["zero_rtt_replays_blocked"],
                    "server_aead_verified": ep.stats["initial_aead_verified"],
                    "server_retries_issued": ep.stats["retries_issued"],
                    "server_migrations_accepted": ep.stats["migrations_accepted"],
                    "wall_ms": round(wall_ms, 2),
                    "proxy_stats": dict(proxy.stats),
                }
            )
        return rows


__all__ = [
    "DEFAULT_JITTER_PROFILES",
    "IsolatedQuicTransportServer",
    "NetworkImpairmentProxy",
    "ProtectedInitialAttacker",
    "QuicStage2Evaluator",
]
