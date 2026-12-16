"""Red Engine: QUIC Initial amplification floods, Retry tag forgery, 0-RTT replay, and migration hijack."""

from __future__ import annotations

import ipaddress
import os
import selectors
import socket
import struct
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

from ..blue_engine.quic_codec import (
    PATH_RESPONSE_FRAME_TYPE,
    QuicWireCodec,
)
from ..blue_engine.retry_shield import (
    QuicDefenseEndpoint,
    StatelessRetryTokenEngine,
    ZeroRttStrikeRegister,
)
from ..models import DefenseAction, PacketType, QuicDefenseConfig


def assert_isolated_loopback(host: str) -> None:
    """Strictly forbid binding or sending outside IPv4/IPv6 loopback (127.0.0.0/8, ::1)."""
    addr = ipaddress.ip_address(host)
    if not addr.is_loopback:
        raise ValueError(f"Host safety violation: {host} is not an isolated loopback address")


class QuicSpoofAndReplayAttacker:
    """Adversarial QUIC packet generator for amplification, Retry forgery, 0-RTT replay, and hijack."""

    @staticmethod
    def craft_initial_probe(
        dcid: Optional[bytes] = None,
        scid: Optional[bytes] = None,
        token: bytes = b"",
        pad_to_min_len: int = 0,
        packet_number: int = 0,
    ) -> bytes:
        return QuicWireCodec.encode_initial(
            dcid=dcid if dcid is not None else os.urandom(8),
            scid=scid if scid is not None else os.urandom(8),
            payload=b"CHLO_TLS13_CLIENT_HELLO",
            token=token,
            packet_number=packet_number,
            pad_to_min_len=pad_to_min_len,
        )

    @staticmethod
    def craft_forged_retry(
        original_dcid: bytes,
        client_scid: bytes,
        attacker_scid: bytes,
        fake_token: bytes = b"FORGED_RETRY_TOKEN",
        tamper_tag: bool = True,
    ) -> bytes:
        valid_retry = QuicWireCodec.encode_retry(
            dcid=client_scid,
            scid=attacker_scid,
            retry_token=fake_token,
            original_dcid=original_dcid,
        )
        if not tamper_tag:
            return valid_retry
        mutated = bytearray(valid_retry)
        mutated[-1] ^= 0xFF
        return bytes(mutated)

    @staticmethod
    def craft_zero_rtt_probe(
        dcid: bytes,
        scid: bytes,
        ticket_ts_us: int,
        early_data_nonce: bytes,
        http_payload: bytes = b"GET /transfer?amt=1000",
        packet_number: int = 1,
    ) -> bytes:
        payload = struct.pack("!Q", ticket_ts_us) + early_data_nonce + http_payload
        return QuicWireCodec.encode_zero_rtt(
            dcid=dcid,
            scid=scid,
            payload=payload,
            packet_number=packet_number,
        )

    @staticmethod
    def craft_migration_hijack_probe(
        dcid: bytes,
        packet_number: int = 42,
        guessed_response: Optional[bytes] = None,
    ) -> bytes:
        if guessed_response is not None:
            payload = QuicWireCodec.encode_path_frame(PATH_RESPONSE_FRAME_TYPE, guessed_response)
        else:
            payload = b"SPOOFED_1RTT_APP_DATA"
        return QuicWireCodec.encode_short_1rtt(
            dcid=dcid,
            payload=payload,
            packet_number=packet_number,
        )


class IsolatedLoopbackQuicServer:
    """Non-blocking selectors UDP server strictly bound to 127.0.0.1 for live loopback experiments."""

    def __init__(self, endpoint: QuicDefenseEndpoint, host: str = "127.0.0.1", port: int = 0) -> None:
        assert_isolated_loopback(host)
        self.endpoint = endpoint
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((host, port))
        self.sock.setblocking(False)
        self.host, self.port = self.sock.getsockname()
        self._selector = selectors.DefaultSelector()
        self._selector.register(self.sock, selectors.EVENT_READ)
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            events = self._selector.select(timeout=0.01)
            for key, _ in events:
                try:
                    data, peer_addr = key.fileobj.recvfrom(4096)
                except OSError:
                    continue
                verdict = self.endpoint.process_datagram(data, peer_addr)
                if verdict.response_bytes:
                    try:
                        key.fileobj.sendto(verdict.response_bytes, peer_addr)
                    except OSError:
                        pass

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        self._selector.close()
        self.sock.close()


def _percentile(sorted_vals: List[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int((pct / 100.0) * (len(sorted_vals) - 1))))
    return sorted_vals[idx]


class QuicStage1Evaluator:
    """Comprehensive Stage 1 microbenchmark, amplification, 0-RTT, migration, and loopback evaluator."""

    @staticmethod
    def run_crypto_and_codec_microbenchmarks(iterations: int = 5000) -> Dict[str, Dict[str, float]]:
        codec = QuicWireCodec()
        odcid = b"\x83\x94\xc8\xf0\x3e\x51\x57\x08"
        scid = b"\x11\x22\x33\x44\x55\x66\x77\x88"
        init_raw = codec.encode_initial(odcid, scid, b"CHLO", pad_to_min_len=1200)
        retry_raw = codec.encode_retry(scid, b"\xaa\xbb\xcc\xdd\xee\xff\x00\x11", b"T" * 64, odcid)
        token_aes = StatelessRetryTokenEngine("aes256_gcm")
        token_chacha = StatelessRetryTokenEngine("chacha20_poly1305")
        tok_a = token_aes.issue_token("198.51.100.10", odcid, scid)
        tok_c = token_chacha.issue_token("198.51.100.10", odcid, scid)
        strike = ZeroRttStrikeRegister(max_entries=iterations + 1000)

        def bench(fn) -> Dict[str, float]:
            lat_us: List[float] = []
            t_start = time.perf_counter_ns()
            for idx in range(iterations):
                t0 = time.perf_counter_ns()
                fn(idx)
                lat_us.append((time.perf_counter_ns() - t0) / 1000.0)
            total_s = (time.perf_counter_ns() - t_start) / 1e9
            lat_us.sort()
            return {
                "mean_us": sum(lat_us) / len(lat_us),
                "p50_us": _percentile(lat_us, 50.0),
                "p99_us": _percentile(lat_us, 99.0),
                "ops_per_sec": iterations / total_s if total_s > 0 else 0.0,
            }

        now_us = time.time_ns() // 1000
        strike_tokens = [struct.pack("!Q", idx) + b"TICKET_AUTH_16B_" for idx in range(iterations)]

        return {
            "initial_encode_1200b": bench(lambda _: codec.encode_initial(odcid, scid, b"CHLO", pad_to_min_len=1200)),
            "initial_decode_1200b": bench(lambda _: codec.decode(init_raw)),
            "retry_tag_sign_aes128gcm": bench(lambda _: codec.encode_retry(scid, scid, b"T" * 64, odcid)),
            "retry_tag_verify_aes128gcm": bench(lambda _: codec.verify_retry_integrity_tag(odcid, retry_raw)),
            "token_issue_aes256gcm": bench(lambda _: token_aes.issue_token("198.51.100.10", odcid, scid, now_us)),
            "token_verify_aes256gcm": bench(lambda _: token_aes.verify_token(tok_a, "198.51.100.10", scid, now_us)),
            "token_issue_chacha20": bench(lambda _: token_chacha.issue_token("198.51.100.10", odcid, scid, now_us)),
            "token_verify_chacha20": bench(lambda _: token_chacha.verify_token(tok_c, "198.51.100.10", scid, now_us)),
            "zero_rtt_strike_check": bench(lambda i: strike.check_and_record(strike_tokens[i], now_us, now_us)),
        }

    @staticmethod
    def run_amplification_flood_evaluation(
        undersized_probes: int = 200,
        padded_probes: int = 200,
        legit_clients: int = 40,
    ) -> Dict[str, Dict[str, Any]]:
        """Compare unprotected_open vs amp_limit_3x_only vs full_retry_0rtt_shield under spoofed floods."""
        profiles = {
            "unprotected_open": QuicDefenseConfig(
                profile_name="unprotected_open",
                require_retry_token=False,
                enforce_3x_anti_amplification=False,
                enforce_initial_min_1200b=False,
                unvalidated_server_response_bytes=3600,
            ),
            "amp_limit_3x_only": QuicDefenseConfig(
                profile_name="amp_limit_3x_only",
                require_retry_token=False,
                enforce_3x_anti_amplification=True,
                enforce_initial_min_1200b=True,
                unvalidated_server_response_bytes=3600,
            ),
            "full_retry_0rtt_shield": QuicDefenseConfig(
                profile_name="full_retry_0rtt_shield",
                require_retry_token=True,
                enforce_3x_anti_amplification=True,
                enforce_initial_min_1200b=True,
                validated_server_response_bytes=3600,
            ),
        }

        attacker = QuicSpoofAndReplayAttacker()
        results: Dict[str, Dict[str, Any]] = {}

        for name, cfg in profiles.items():
            ep = QuicDefenseEndpoint(cfg)
            under_in = 0
            under_out = 0
            pad_in = 0
            pad_out = 0
            latencies: List[float] = []

            # 1. Undersized spoofed Initial probes (victim IP rotated across 40 targets)
            for idx in range(undersized_probes):
                probe = attacker.craft_initial_probe(pad_to_min_len=0)
                victim = (f"198.51.100.{(idx % 40) + 1}", 40000 + idx)
                v = ep.process_datagram(probe, victim)
                under_in += v.inbound_bytes
                under_out += v.outbound_bytes
                latencies.append(v.latency_us)

            # 2. RFC-minimum 1200 B padded spoofed Initial probes
            for idx in range(padded_probes):
                probe = attacker.craft_initial_probe(pad_to_min_len=1200)
                victim = (f"203.0.113.{(idx % 40) + 1}", 50000 + idx)
                v = ep.process_datagram(probe, victim)
                pad_in += v.inbound_bytes
                pad_out += v.outbound_bytes
                latencies.append(v.latency_us)

            flood_in_bytes = under_in + pad_in
            flood_out_bytes = under_out + pad_out

            # 3. Legitimate clients completing full Initial -> Retry -> Validated Initial handshake
            legit_ok = 0
            for idx in range(legit_clients):
                c_addr = (f"192.0.2.{(idx % 40) + 1}", 60000 + idx)
                odcid = os.urandom(8)
                scid = os.urandom(8)
                init1 = attacker.craft_initial_probe(dcid=odcid, scid=scid, pad_to_min_len=1200)
                v1 = ep.process_datagram(init1, c_addr)
                if v1.action == DefenseAction.ACCEPT_HANDSHAKE:
                    legit_ok += 1
                elif v1.action == DefenseAction.ISSUE_RETRY:
                    retry_pkt = QuicWireCodec.decode(v1.response_bytes)
                    assert QuicWireCodec.verify_retry_integrity_tag(odcid, retry_pkt)
                    init2 = attacker.craft_initial_probe(
                        dcid=retry_pkt.scid,
                        scid=scid,
                        token=retry_pkt.token,
                        pad_to_min_len=1200,
                        packet_number=1,
                    )
                    v2 = ep.process_datagram(init2, c_addr)
                    if v2.accepted and v2.action == DefenseAction.ACCEPT_HANDSHAKE:
                        legit_ok += 1

            latencies.sort()
            results[name] = {
                "flood_in_bytes": flood_in_bytes,
                "flood_out_bytes": flood_out_bytes,
                "amplification_factor": (flood_out_bytes / flood_in_bytes) if flood_in_bytes else 0.0,
                "undersized_amp_factor": (under_out / under_in) if under_in else 0.0,
                "padded_amp_factor": (pad_out / pad_in) if pad_in else 0.0,
                "legit_completed": legit_ok,
                "legit_total": legit_clients,
                "mean_eval_us": sum(latencies) / len(latencies),
                "p99_eval_us": _percentile(latencies, 99.0),
                "undersized_dropped": ep.stats["undersized_initials_dropped"],
                "retries_issued": ep.stats["retries_issued"],
            }
        return results

    @staticmethod
    def run_zero_rtt_and_migration_evaluation(
        unique_tickets: int = 100,
        replays_per_ticket: int = 5,
        migration_hijack_probes: int = 100,
        legit_migrations: int = 50,
    ) -> Dict[str, Any]:
        """Measure 0-RTT strike-register replay blocking and PATH_CHALLENGE migration security."""
        attacker = QuicSpoofAndReplayAttacker()
        ep = QuicDefenseEndpoint(QuicDefenseConfig(profile_name="full_retry_0rtt_shield"))
        now_us = time.time_ns() // 1000

        fresh_accepted = 0
        replays_blocked = 0
        z_latencies: List[float] = []
        for idx in range(unique_tickets):
            dcid = os.urandom(8)
            scid = os.urandom(8)
            nonce = struct.pack("!I", idx) + b"EARLY_TICKET"
            pkt = attacker.craft_zero_rtt_probe(dcid, scid, now_us, nonce)
            v_fresh = ep.process_datagram(pkt, ("192.0.2.10", 4433), now_us=now_us)
            z_latencies.append(v_fresh.latency_us)
            if v_fresh.accepted:
                fresh_accepted += 1
            for _ in range(replays_per_ticket):
                v_rep = ep.process_datagram(pkt, ("198.51.100.77", 9999), now_us=now_us + 100)
                z_latencies.append(v_rep.latency_us)
                if not v_rep.accepted:
                    replays_blocked += 1

        # Active sessions for migration testing
        hijacks_blocked = 0
        legit_migrated = 0
        for idx in range(migration_hijack_probes):
            dcid = os.urandom(8)
            orig_addr = ("192.0.2.50", 40000 + idx)
            ep.migration_guard.register_session(dcid, orig_addr)
            spoof_addr = ("198.51.100.99", 55000 + idx)
            # Off-path attacker tries guessed PATH_RESPONSE without seeing PATH_CHALLENGE
            probe1 = attacker.craft_migration_hijack_probe(dcid, guessed_response=b"\x00" * 8)
            ep.process_datagram(probe1, spoof_addr)
            probe2 = attacker.craft_migration_hijack_probe(dcid, guessed_response=os.urandom(8))
            ep.process_datagram(probe2, spoof_addr)
            if ep.migration_guard.get_active_addr(dcid) == orig_addr:
                hijacks_blocked += 1

        for idx in range(legit_migrations):
            dcid = os.urandom(8)
            orig_addr = ("192.0.2.60", 41000 + idx)
            new_addr = ("192.0.2.61", 42000 + idx)
            ep.migration_guard.register_session(dcid, orig_addr)
            ep.amp_ledger.mark_validated(orig_addr)
            # Client roams to new_addr -> receives PATH_CHALLENGE -> echoes PATH_RESPONSE
            roam_pkt = attacker.craft_migration_hijack_probe(dcid)
            v1 = ep.process_datagram(roam_pkt, new_addr)
            if v1.action == DefenseAction.ISSUE_PATH_CHALLENGE:
                short_resp = QuicWireCodec.decode(v1.response_bytes, short_dcid_len=8)
                _, challenge_data = QuicWireCodec.decode_path_frame(short_resp.payload)
                resp_pkt = attacker.craft_migration_hijack_probe(dcid, guessed_response=challenge_data)
                v2 = ep.process_datagram(resp_pkt, new_addr)
                if v2.accepted and v2.action == DefenseAction.ACCEPT_MIGRATION:
                    if ep.migration_guard.get_active_addr(dcid) == new_addr:
                        legit_migrated += 1

        z_latencies.sort()
        return {
            "zero_rtt_fresh_accepted": fresh_accepted,
            "zero_rtt_fresh_total": unique_tickets,
            "zero_rtt_replays_blocked": replays_blocked,
            "zero_rtt_replays_total": unique_tickets * replays_per_ticket,
            "zero_rtt_mean_us": sum(z_latencies) / len(z_latencies),
            "zero_rtt_p99_us": _percentile(z_latencies, 99.0),
            "migration_hijacks_blocked": hijacks_blocked,
            "migration_hijacks_total": migration_hijack_probes,
            "legit_migrations_completed": legit_migrated,
            "legit_migrations_total": legit_migrations,
        }

    @staticmethod
    def run_isolated_loopback_udp_evaluation(
        flood_packets: int = 100,
        legit_handshakes: int = 25,
        replay_probes: int = 50,
    ) -> Dict[str, Any]:
        """Execute live isolated 127.0.0.1 UDP socket amplification flood + Retry + 0-RTT tests."""
        ep = QuicDefenseEndpoint(QuicDefenseConfig(profile_name="full_retry_0rtt_shield"))
        srv = IsolatedLoopbackQuicServer(ep, host="127.0.0.1", port=0)
        srv.start()
        attacker = QuicSpoofAndReplayAttacker()
        try:
            # 1. Spoofed 1200 B flood from isolated 127.0.0.2
            flood_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            flood_sock.bind(("127.0.0.2", 0))
            flood_sock.settimeout(0.05)
            flood_in = 0
            flood_out = 0
            t0 = time.perf_counter_ns()
            for idx in range(flood_packets):
                pkt = attacker.craft_initial_probe(pad_to_min_len=1200, packet_number=idx)
                flood_in += len(pkt)
                flood_sock.sendto(pkt, (srv.host, srv.port))
                try:
                    resp, _ = flood_sock.recvfrom(4096)
                    flood_out += len(resp)
                except socket.timeout:
                    pass
            flood_elapsed_ms = (time.perf_counter_ns() - t0) / 1e6
            flood_sock.close()

            # 2. Legitimate clients from 127.0.0.1 completing Retry + 0-RTT
            client_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            client_sock.bind(("127.0.0.1", 0))
            client_sock.settimeout(1.0)
            handshakes_ok = 0
            for idx in range(legit_handshakes):
                odcid = os.urandom(8)
                scid = os.urandom(8)
                init1 = attacker.craft_initial_probe(dcid=odcid, scid=scid, pad_to_min_len=1200)
                client_sock.sendto(init1, (srv.host, srv.port))
                retry_raw, _ = client_sock.recvfrom(4096)
                retry_pkt = QuicWireCodec.decode(retry_raw)
                assert QuicWireCodec.verify_retry_integrity_tag(odcid, retry_pkt)
                init2 = attacker.craft_initial_probe(
                    dcid=retry_pkt.scid,
                    scid=scid,
                    token=retry_pkt.token,
                    pad_to_min_len=1200,
                    packet_number=1,
                )
                client_sock.sendto(init2, (srv.host, srv.port))
                hs_raw, _ = client_sock.recvfrom(4096)
                hs_pkt = QuicWireCodec.decode(hs_raw)
                if hs_pkt.packet_type == PacketType.HANDSHAKE:
                    handshakes_ok += 1

            # 3. Live 0-RTT fresh + replay storm over UDP
            now_us = time.time_ns() // 1000
            z_pkt = attacker.craft_zero_rtt_probe(os.urandom(8), os.urandom(8), now_us, b"LIVE_0RTT_NONCE1")
            client_sock.sendto(z_pkt, (srv.host, srv.port))
            ack, _ = client_sock.recvfrom(1024)
            live_fresh_ok = (ack == b"0RTT_ACK")

            client_sock.settimeout(0.02)
            live_replays_accepted = 0
            for _ in range(replay_probes):
                client_sock.sendto(z_pkt, (srv.host, srv.port))
                try:
                    rep_resp, _ = client_sock.recvfrom(1024)
                    if rep_resp == b"0RTT_ACK":
                        live_replays_accepted += 1
                except socket.timeout:
                    pass
            client_sock.close()

            return {
                "loopback_flood_in_bytes": flood_in,
                "loopback_flood_out_bytes": flood_out,
                "loopback_amp_factor": (flood_out / flood_in) if flood_in else 0.0,
                "loopback_flood_ms": flood_elapsed_ms,
                "loopback_handshakes_ok": handshakes_ok,
                "loopback_handshakes_total": legit_handshakes,
                "live_zero_rtt_fresh_ok": live_fresh_ok,
                "live_zero_rtt_replays_blocked": replay_probes - live_replays_accepted,
                "live_zero_rtt_replays_total": replay_probes,
            }
        finally:
            srv.stop()
