"""Stage 5 peer-review hardening regression tests."""

from __future__ import annotations

import os
import struct

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from quic_retry_amplification_shield.blue_engine.lifecycle import NewTokenEngine
from quic_retry_amplification_shield.blue_engine.quic_codec import QuicWireCodec
from quic_retry_amplification_shield.blue_engine.retry_shield import (
    ConnectionMigrationGuard,
    QuicDefenseEndpoint,
)
from quic_retry_amplification_shield.models import DefenseAction, QuicDefenseConfig


def test_migration_guard_prunes_expired_and_fails_closed() -> None:
    guard = ConnectionMigrationGuard(challenge_ttl_s=1.0, max_pending=2)
    dcid = b"\xaa" * 8
    guard.register_session(dcid, ("192.0.2.10", 40000))

    s1, f1 = guard.evaluate_short_packet(dcid, ("198.51.100.1", 50001), b"\x00" * 16, 48, now_us=1_000_000)
    s2, f2 = guard.evaluate_short_packet(dcid, ("198.51.100.2", 50002), b"\x00" * 16, 48, now_us=1_200_000)
    assert s1 == "CHALLENGE_ISSUED" and f1 is not None
    assert s2 == "CHALLENGE_ISSUED" and f2 is not None
    assert guard.pending_count == 2

    # Third distinct candidate inside TTL must fail closed without evicting live challenges
    s3, f3 = guard.evaluate_short_packet(dcid, ("198.51.100.3", 50003), b"\x00" * 16, 48, now_us=1_500_000)
    assert s3 == "MIGRATION_PENDING_FULL" and f3 is None
    assert guard.pending_count == 2
    assert guard.get_active_addr(dcid) == ("192.0.2.10", 40000)

    # After first challenge expires, pruning reclaims slot without disrupting the second live entry
    s4, f4 = guard.evaluate_short_packet(dcid, ("198.51.100.4", 50004), b"\x00" * 16, 48, now_us=2_100_000)
    assert s4 == "CHALLENGE_ISSUED" and f4 is not None
    assert guard.pending_count == 2


def test_endpoint_drops_saturated_migration_spray_silently() -> None:
    cfg = QuicDefenseConfig(enforce_initial_aead_protection=False, short_dcid_len=8)
    ep = QuicDefenseEndpoint(cfg)
    ep.migration_guard = ConnectionMigrationGuard(challenge_ttl_s=5.0, max_pending=3)
    dcid = b"\xbb" * 8
    ep.migration_guard.register_session(dcid, ("192.0.2.20", 4444))

    for i in range(3):
        pkt = QuicWireCodec.encode_short_1rtt(dcid=dcid, payload=b"\x01" * 16, packet_number=i + 1)
        verdict = ep.process_datagram(pkt, ("203.0.113.1", 50000 + i), now_us=10_000_000 + i)
        assert verdict.action == DefenseAction.ISSUE_PATH_CHALLENGE

    spray_pkt = QuicWireCodec.encode_short_1rtt(dcid=dcid, payload=b"\x01" * 16, packet_number=99)
    verdict = ep.process_datagram(spray_pkt, ("203.0.113.99", 59999), now_us=10_000_100)
    assert verdict.action == DefenseAction.DROP_SILENT
    assert verdict.reason == "MIGRATION_PENDING_FULL"
    assert verdict.outbound_bytes == 0
    assert ep.stats["migration_hijacks_blocked"] == 1
    assert ep.migration_guard.get_active_addr(dcid) == ("192.0.2.20", 4444)


def test_new_token_engine_rejects_malformed_utf8_and_short_plaintext() -> None:
    secret = os.urandom(32)
    eng = NewTokenEngine(secret=secret)
    nonce = os.urandom(12)
    aad = b"QUIC_NEW_TOKEN_V1" + struct.pack("!I", 1)

    short_ct = AESGCM(secret).encrypt(nonce, b"\x00" * 5, aad)
    short_tok = struct.pack("!I", 1) + nonce + short_ct
    ok, reason = eng.verify_and_consume(short_tok, "192.0.2.1", now_us=10_000)
    assert not ok and reason == "NEW_TOKEN_TRUNCATED"

    bad_utf8_pt = struct.pack("!IQB", 1, 9_000, 2) + b"\xff\xfe"
    bad_ct = AESGCM(secret).encrypt(nonce, bad_utf8_pt, aad)
    bad_tok = struct.pack("!I", 1) + nonce + bad_ct
    ok, reason = eng.verify_and_consume(bad_tok, "192.0.2.1", now_us=10_000)
    assert not ok and reason == "NEW_TOKEN_MALFORMED"
