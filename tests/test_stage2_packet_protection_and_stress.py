"""Stage 2 tests: RFC 9001 Appendix A.2-A.5 vectors, Initial AEAD/HP, AF_UNIX/loopback stress, and jitter."""

from __future__ import annotations

import os
import pytest

from quic_retry_amplification_shield.blue_engine import (
    InvalidTag,
    QuicDefenseEndpoint,
    QuicPacketProtection,
    QuicWireCodec,
    compute_hp_mask,
    decode_packet_number,
    derive_initial_keys_v1,
    derive_packet_protection_keys,
    encode_packet_number,
)
from quic_retry_amplification_shield.models import (
    DefenseAction,
    JitterProfile,
    PacketType,
    QuicDefenseConfig,
    TransportMode,
)
from quic_retry_amplification_shield.red_engine import (
    IsolatedQuicTransportServer,
    NetworkImpairmentProxy,
    ProtectedInitialAttacker,
    QuicStage2Evaluator,
)


def test_rfc9001_appendix_a2_client_initial_vector() -> None:
    odcid = bytes.fromhex("8394c8f03e515708")
    keys = derive_initial_keys_v1(odcid, suite="aes128_gcm")["client"]
    crypto_frame = bytes.fromhex(
        "060040f1010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e868"
        "04fe3a47f06a2b69484c00000413011302010000c000000010000e00000b6578"
        "616d706c652e636f6dff01000100000a00080006001d00170018001000070005"
        "04616c706e000500050100000000003300260024001d00209370b2c9caa47fba"
        "baf4559fedba753de171fa71f50f1ce15d43e994ec74d748002b000302030400"
        "0d0010000e0403050306030203080408050806002d00020101001c0002400100"
        "3900320408ffffffffffffffff05048000ffff07048000ffff08011001048000"
        "75300901100f088394c8f03e51570806048000ffff"
    )
    unprot_hdr = bytes.fromhex("c300000001088394c8f03e5157080000449e00000002")
    payload_padded = crypto_frame + b"\x00" * (1162 - len(crypto_frame))
    assert len(payload_padded) == 1162

    wire = QuicPacketProtection.protect_packet(
        unprotected_header=unprot_hdr,
        pn_offset=18,
        pn_len=4,
        full_pn=2,
        payload_plaintext=payload_padded,
        key=keys["key"],
        iv=keys["iv"],
        hp_key=keys["hp"],
        suite="aes128_gcm",
        is_short_header=False,
    )
    assert len(wire) == 1200
    assert wire[:22].hex() == "c000000001088394c8f03e5157080000449e7b9aec34"
    assert wire[22:38].hex() == "d1b1c98dd7689fb8ec11d242b123dc9b"
    assert wire[-16:].hex() == "e221af44860018ab0856972e194cd934"
    assert compute_hp_mask(keys["hp"], wire[22:38], suite="aes128_gcm").hex() == "437b9aec36"

    parsed = QuicPacketProtection.unprotect_initial(wire, keys=keys, suite="aes128_gcm", largest_pn=-1)
    assert parsed.packet_number == 2
    assert parsed.dcid == odcid
    assert parsed.payload == payload_padded


def test_rfc9001_appendix_a3_server_initial_and_a4_retry_vectors() -> None:
    odcid = bytes.fromhex("8394c8f03e515708")
    srv_keys = derive_initial_keys_v1(odcid, suite="aes128_gcm")["server"]
    srv_payload = bytes.fromhex(
        "02000000000600405a020000560303ee"
        "fce7f7b37ba1d1632e96677825ddf739"
        "88cfc79825df566dc5430b9a045a1200"
        "130100002e00330024001d00209d3c94"
        "0d89690b84d08a60993c144eca684d10"
        "81287c834d5311bcf32bb9da1a002b00"
        "020304"
    )
    unprot_hdr = bytes.fromhex("c1000000010008f067a5502a4262b50040750001")
    expected_pkt = bytes.fromhex(
        "cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a"
        "5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3"
        "dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84"
        "022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc4"
        "2158407dd074ee"
    )
    wire = QuicPacketProtection.protect_packet(
        unprotected_header=unprot_hdr,
        pn_offset=18,
        pn_len=2,
        full_pn=1,
        payload_plaintext=srv_payload,
        key=srv_keys["key"],
        iv=srv_keys["iv"],
        hp_key=srv_keys["hp"],
        suite="aes128_gcm",
        is_short_header=False,
    )
    assert wire == expected_pkt
    parsed = QuicPacketProtection.unprotect_initial(wire, keys=srv_keys, suite="aes128_gcm", direction="server")
    assert parsed.packet_number == 1
    assert parsed.payload == srv_payload

    # Appendix A.4 Retry packet
    expected_retry = bytes.fromhex(
        "ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba"
    )
    assert QuicWireCodec.verify_retry_integrity_tag(odcid, expected_retry)
    rebuilt_retry = QuicWireCodec.encode_retry(
        dcid=b"",
        scid=bytes.fromhex("f067a5502a4262b5"),
        retry_token=b"token",
        original_dcid=odcid,
        unused_bits=0x0F,
    )
    assert rebuilt_retry == expected_retry


def test_rfc9001_appendix_a5_chacha20_short_header_vector() -> None:
    secret = bytes.fromhex("9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b")
    keys = derive_packet_protection_keys(secret, suite="chacha20_poly1305")
    assert keys["key"].hex() == "c6d98ff3441c3fe1b2182094f69caa2ed4b716b65488960a7a984979fb23e1c8"
    assert keys["iv"].hex() == "e0459b3474bdd0e44a41c144"
    assert keys["hp"].hex() == "25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4"

    expected_pkt = bytes.fromhex("4cfe4189655e5cd55c41f69080575d7999c25a5bfb")
    wire = QuicPacketProtection.protect_short_1rtt(
        dcid=b"",
        payload_plaintext=b"\x01",
        packet_number=654360564,
        pn_len=3,
        keys=keys,
        suite="chacha20_poly1305",
    )
    assert wire == expected_pkt
    assert compute_hp_mask(keys["hp"], bytes.fromhex("5e5cd55c41f69080575d7999c25a5bfb"), suite="chacha20_poly1305").hex() == "aefefe7d03"

    parsed = QuicPacketProtection.unprotect_short_1rtt(
        wire,
        dcid_len=0,
        keys=keys,
        suite="chacha20_poly1305",
        largest_pn=654360560,
    )
    assert parsed.packet_number == 654360564
    assert parsed.payload == b"\x01"


def test_packet_number_reconstruction_and_suite_roundtrips() -> None:
    # RFC 9000 Appendix A.3 example: largest=0xa82f30ea, truncated=0x9b32 (16-bit) -> 0xa82f9b32
    assert decode_packet_number(0xA82F30EA, 0x9B32, 16) == 0xA82F9B32
    assert decode_packet_number(0x00FF, 0x02, 8) == 0x0102
    pn_bytes, pn_len = encode_packet_number(0xA82F9B32, 0xA82F30EA)
    assert pn_len in (2, 3, 4)
    assert decode_packet_number(0xA82F30EA, int.from_bytes(pn_bytes, "big"), pn_len * 8) == 0xA82F9B32

    for suite in ("aes128_gcm", "aes256_gcm", "chacha20_poly1305"):
        wire, dcid, scid = ProtectedInitialAttacker.craft_protected_initial(
            payload=b"\x06\x00\x0aCLIENTHELO",
            packet_number=7,
            pn_len=2,
            pad_to_min_len=1200,
            suite=suite,
        )
        assert len(wire) == 1200
        dec = QuicPacketProtection.unprotect_initial(wire, suite=suite, largest_pn=5)
        assert dec.dcid == dcid and dec.scid == scid and dec.packet_number == 7
        assert dec.payload.startswith(b"\x06\x00\x0aCLIENTHELO")

        for mode in ("flip_tag", "flip_ciphertext", "flip_hp_byte", "random_body"):
            bad = ProtectedInitialAttacker.craft_forged_aead_initial(dcid=dcid, scid=scid, mode=mode, suite=suite)
            with pytest.raises((InvalidTag, ValueError)):
                QuicPacketProtection.unprotect_initial(bad, suite=suite, largest_pn=5)

    # Short HP sample (< 20 B Length) must fail closed
    ep = QuicDefenseEndpoint(QuicDefenseConfig(enforce_initial_aead_protection=True))
    short_hp = ProtectedInitialAttacker.craft_short_hp_sample_initial()
    v = ep.process_datagram(short_hp, ("198.51.100.12", 4444))
    assert not v.accepted and v.outbound_bytes == 0
    assert v.action == DefenseAction.DROP_SILENT
    assert ep.stats["initial_hp_short_dropped"] == 1


def test_aead_retry_ordering_ablation_and_rekeying() -> None:
    res = QuicStage2Evaluator.run_aead_retry_ordering_ablation(
        valid_flood=30, forged_aead_flood=30, undersized_flood=20, legit_clients=10
    )
    assert res["unprotected_open"]["undersized_amp_factor"] > 30.0
    assert res["amp_limit_3x_only"]["undersized_amp_factor"] == 0.0
    assert res["amp_limit_3x_only"]["forged_aead_amp_factor"] == 0.0
    assert res["amp_limit_3x_only"]["valid_key_amp_factor"] == 3.0
    assert res["retry_before_initial_aead"]["forged_aead_amp_factor"] > 0.05
    assert res["aead_before_retry"]["forged_aead_amp_factor"] == 0.0
    assert res["aead_before_retry"]["valid_key_amp_factor"] < 0.12
    assert res["aead_before_retry"]["legit_completed"] == 10
    assert res["retry_before_initial_aead"]["legit_completed"] == 10


@pytest.mark.parametrize("mode", [TransportMode.LOOPBACK_UDP, TransportMode.AF_UNIX_DGRAM])
def test_multi_client_isolated_socket_stress(mode: TransportMode) -> None:
    out = QuicStage2Evaluator.run_multi_client_socket_stress(
        client_counts=(4,),
        handshakes_per_client=2,
        attack_packets_per_worker=6,
        modes=(mode,),
    )
    row = out[mode.value][0]
    assert row["handshakes_completed"] == 8
    assert row["completion_pct"] == 100.0
    assert row["zero_rtt_fresh_ok"] == 4
    assert row["zero_rtt_replays_blocked"] == 4
    assert row["migrations_ok"] == 4
    assert row["attack_amp_factor"] < 0.08
    assert row["server_aead_failed"] > 0


def test_jitter_loss_reorder_proxy_and_host_safety() -> None:
    with pytest.raises(ValueError):
        NetworkImpairmentProxy(("8.8.8.8", 443), JitterProfile(name="bad"))
    with pytest.raises(ValueError):
        IsolatedQuicTransportServer(QuicDefenseEndpoint(), mode=TransportMode.LOOPBACK_UDP, host="8.8.8.8")

    rows = QuicStage2Evaluator.run_jitter_loss_reorder_sweep(
        profiles=(
            JitterProfile(name="clean", mean_delay_ms=0.0, jitter_std_ms=0.0, loss_rate=0.0, reorder_rate=0.0, dup_rate=0.0, seed=1),
            JitterProfile(name="lossy_reorder", mean_delay_ms=0.8, jitter_std_ms=1.5, loss_rate=0.10, reorder_rate=0.20, dup_rate=0.05, seed=2),
        ),
        num_clients=4,
        handshakes_per_client=2,
        max_pto_retries=6,
    )
    assert rows[0]["completion_pct"] == 100.0
    assert rows[0]["server_zero_rtt_accepted"] == 4
    assert rows[0]["server_zero_rtt_replays_blocked"] == 4
    assert rows[1]["completion_pct"] >= 87.5
    # Under packet loss/duplication, the server must never accept any ticket more than once
    assert rows[1]["server_zero_rtt_accepted"] <= 4
    assert rows[1]["server_zero_rtt_replays_blocked"] >= 1
