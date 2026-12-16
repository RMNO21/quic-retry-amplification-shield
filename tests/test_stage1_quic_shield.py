"""Stage 1 unit and integration tests for QUIC-Retry-Amplification-Shield."""

from __future__ import annotations

import os
import struct
import time

import pytest

from quic_retry_amplification_shield.blue_engine.quic_codec import (
    QUIC_V1_VERSION,
    QuicWireCodec,
    decode_varint,
    derive_initial_secrets_v1,
    encode_varint,
)
from quic_retry_amplification_shield.blue_engine.retry_shield import (
    AntiAmplificationLedger,
    QuicDefenseEndpoint,
    StatelessRetryTokenEngine,
    ZeroRttStrikeRegister,
)
from quic_retry_amplification_shield.models import DefenseAction, PacketType, QuicDefenseConfig
from quic_retry_amplification_shield.red_engine.quic_adversary import (
    QuicSpoofAndReplayAttacker,
    QuicStage1Evaluator,
    assert_isolated_loopback,
)


def test_rfc9000_varint_and_rfc9001_appendix_a1_initial_keys() -> None:
    for val in (0, 37, 63, 64, 15293, 16383, 16384, 494878333, 151288809941952652):
        enc = encode_varint(val)
        dec, next_off = decode_varint(enc, 0)
        assert dec == val
        assert next_off == len(enc)

    # RFC 9001 Appendix A.1 official QUIC v1 Initial Key Derivation test vector
    odcid = bytes.fromhex("8394c8f03e515708")
    secrets = derive_initial_secrets_v1(odcid)
    assert secrets["client"]["secret"].hex() == "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea"
    assert secrets["client"]["key"].hex() == "1f369613dd76d5467730efcbe3b1a22d"
    assert secrets["client"]["iv"].hex() == "fa044b2f42a3fd3b46fb255c"
    assert secrets["client"]["hp"].hex() == "9f50449e04a0e810283a1e9933adedd2"
    assert secrets["server"]["key"].hex() == "cf3a5331653c364c88f0f379b6067e37"
    assert secrets["server"]["iv"].hex() == "0ac1493ca1905853b0bba03e"
    assert secrets["server"]["hp"].hex() == "c206b8d9b9f0f37644430b490eeaa314"


def test_rfc9001_retry_integrity_tag_and_wire_codec_roundtrip() -> None:
    odcid = bytes.fromhex("8394c8f03e515708")
    dcid = b"\x01\x02\x03\x04\x05\x06\x07\x08"
    scid = b"\xaa\xbb\xcc\xdd\xee\xff\x00\x11"
    token = b"STATELESS_RETRY_TOKEN_PAYLOAD"

    retry_wire = QuicWireCodec.encode_retry(dcid=dcid, scid=scid, retry_token=token, original_dcid=odcid)
    parsed = QuicWireCodec.decode(retry_wire)
    assert parsed.packet_type == PacketType.RETRY
    assert parsed.version == QUIC_V1_VERSION
    assert parsed.dcid == dcid
    assert parsed.scid == scid
    assert parsed.token == token
    assert QuicWireCodec.verify_retry_integrity_tag(odcid, parsed)

    # Forged / tampered Retry tag or wrong ODCID must fail constant-time AES-128-GCM verification
    forged = QuicSpoofAndReplayAttacker.craft_forged_retry(odcid, dcid, scid, token, tamper_tag=True)
    assert not QuicWireCodec.verify_retry_integrity_tag(odcid, forged)
    assert not QuicWireCodec.verify_retry_integrity_tag(b"\x00" * 8, parsed)

    init_wire = QuicWireCodec.encode_initial(dcid, scid, b"CHLO", token=token, pad_to_min_len=1200)
    assert len(init_wire) == 1200
    parsed_init = QuicWireCodec.decode(init_wire)
    assert parsed_init.packet_type == PacketType.INITIAL
    assert parsed_init.token == token


@pytest.mark.parametrize("suite", ["aes256_gcm", "chacha20_poly1305"])
def test_stateless_retry_token_ip_binding_rotation_and_expiry(suite: str) -> None:
    eng = StatelessRetryTokenEngine(aead_suite=suite, token_ttl_s=10.0)
    odcid = os.urandom(8)
    rscid = os.urandom(8)
    t0 = 1_000_000_000

    tok = eng.issue_token("192.0.2.15", odcid, rscid, now_us=t0)
    ok, reason, meta = eng.verify_token(tok, "192.0.2.15", expected_retry_scid=rscid, now_us=t0 + 500_000)
    assert ok and reason == "RETRY_TOKEN_VALID"
    assert meta is not None and meta.original_dcid == odcid

    # Cross-IP replay and wrong RSCID must fail
    ok_ip, r_ip, _ = eng.verify_token(tok, "198.51.100.99", expected_retry_scid=rscid, now_us=t0 + 500_000)
    assert not ok_ip and r_ip == "RETRY_TOKEN_IP_MISMATCH"
    ok_cid, r_cid, _ = eng.verify_token(tok, "192.0.2.15", expected_retry_scid=os.urandom(8), now_us=t0 + 500_000)
    assert not ok_cid and r_cid == "RETRY_TOKEN_RSCID_MISMATCH"

    # Single-epoch rotation preserves E-1 grace; E-2 evicts cleanly
    eng.rotate_secret()
    ok_e1, _, _ = eng.verify_token(tok, "192.0.2.15", expected_retry_scid=rscid, now_us=t0 + 1_000_000)
    assert ok_e1
    eng.rotate_secret()
    ok_e2, r_e2, _ = eng.verify_token(tok, "192.0.2.15", expected_retry_scid=rscid, now_us=t0 + 1_000_000)
    assert not ok_e2 and r_e2 == "RETRY_TOKEN_EVICTED_EPOCH"

    # TTL expiration
    tok2 = eng.issue_token("192.0.2.15", odcid, rscid, now_us=t0)
    ok_exp, r_exp, _ = eng.verify_token(tok2, "192.0.2.15", expected_retry_scid=rscid, now_us=t0 + 11_000_000)
    assert not ok_exp and r_exp == "RETRY_TOKEN_EXPIRED"


def test_anti_amplification_3x_ledger_and_initial_flood_suppression() -> None:
    ledger = AntiAmplificationLedger()
    addr = ("203.0.113.5", 44444)
    ledger.record_inbound(addr, 1200)
    assert ledger.try_consume_outbound(addr, 2400)
    assert ledger.try_consume_outbound(addr, 1200)
    assert not ledger.try_consume_outbound(addr, 1)  # 3,601 > 3 * 1,200
    ledger.mark_validated(addr)
    assert ledger.try_consume_outbound(addr, 100_000)

    eval_res = QuicStage1Evaluator.run_amplification_flood_evaluation(
        undersized_probes=50, padded_probes=50, legit_clients=10
    )
    assert eval_res["unprotected_open"]["undersized_amp_factor"] > 40.0
    assert eval_res["amp_limit_3x_only"]["undersized_amp_factor"] == 0.0
    assert 2.9 <= eval_res["amp_limit_3x_only"]["padded_amp_factor"] <= 3.0
    assert eval_res["amp_limit_3x_only"]["legit_completed"] == 10
    assert eval_res["full_retry_0rtt_shield"]["amplification_factor"] < 0.15
    assert eval_res["full_retry_0rtt_shield"]["legit_completed"] == 10


def test_zero_rtt_strike_register_and_connection_migration_guard() -> None:
    reg = ZeroRttStrikeRegister(max_entries=2, epoch_window_s=10.0)
    t0 = 2_000_000_000
    ok1, _ = reg.check_and_record(b"TICKET_A", t0, now_us=t0 + 100)
    ok_rep, r_rep = reg.check_and_record(b"TICKET_A", t0, now_us=t0 + 200)
    ok2, _ = reg.check_and_record(b"TICKET_B", t0, now_us=t0 + 300)
    ok_sat, r_sat = reg.check_and_record(b"TICKET_C", t0, now_us=t0 + 400)
    assert ok1
    assert not ok_rep and r_rep == "ZERO_RTT_REPLAY_DETECTED"
    assert ok2
    assert not ok_sat and r_sat == "ZERO_RTT_REGISTER_SATURATED"

    res = QuicStage1Evaluator.run_zero_rtt_and_migration_evaluation(
        unique_tickets=25, replays_per_ticket=4, migration_hijack_probes=25, legit_migrations=15
    )
    assert res["zero_rtt_fresh_accepted"] == 25
    assert res["zero_rtt_replays_blocked"] == 100
    assert res["migration_hijacks_blocked"] == 25
    assert res["legit_migrations_completed"] == 15


def test_isolated_loopback_udp_quic_defense_and_host_safety() -> None:
    assert_isolated_loopback("127.0.0.1")
    assert_isolated_loopback("127.0.0.2")
    with pytest.raises(ValueError):
        assert_isolated_loopback("8.8.8.8")

    loop = QuicStage1Evaluator.run_isolated_loopback_udp_evaluation(
        flood_packets=40, legit_handshakes=10, replay_probes=20
    )
    assert loop["loopback_amp_factor"] < 0.10
    assert loop["loopback_handshakes_ok"] == 10
    assert loop["live_zero_rtt_fresh_ok"] is True
    assert loop["live_zero_rtt_replays_blocked"] == 20
