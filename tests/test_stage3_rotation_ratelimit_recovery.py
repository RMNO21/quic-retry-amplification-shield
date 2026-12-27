"""Stage 3 tests: key-updating Retry token rotation, amplification-aware rate limiting & recovery sweeps."""

from __future__ import annotations

import os
import pytest

from quic_retry_amplification_shield.blue_engine import (
    AmplificationAwareRateLimiter,
    KeyUpdatingRetryTokenEngine,
    QuicDefenseEndpoint,
    QuicPacketProtection,
    QuicWireCodec,
    estimate_retry_wire_len,
    extract_client_prefix,
)
from quic_retry_amplification_shield.models import (
    DefenseAction,
    QuicDefenseConfig,
)
from quic_retry_amplification_shield.red_engine import (
    LossReorderRecoverySweepEvaluator,
    ProtectedInitialAttacker,
    RateLimitingEvaluationHarness,
    TokenRotationSweepEvaluator,
)


def test_key_updating_token_engine_modes_triggers_and_zeroization() -> None:
    root = os.urandom(32)
    # Two stateless nodes initialized with the same root key derive identical hkdf_ratchet epochs
    n1 = KeyUpdatingRetryTokenEngine(secret=root, key_update_mode="hkdf_ratchet", grace_epochs=1, max_issues_per_epoch=2)
    n2 = KeyUpdatingRetryTokenEngine(secret=root, key_update_mode="hkdf_ratchet", grace_epochs=1, max_issues_per_epoch=2)
    base_us = 1_766_800_000_000_000

    t1 = n1.issue_token("203.0.113.5", b"ODCID001", b"RSCID001", now_us=base_us)
    t2 = n1.issue_token("203.0.113.5", b"ODCID002", b"RSCID002", now_us=base_us + 10)
    # 3rd issue hits max_issues_per_epoch=2 and auto-rotates to epoch 2
    t3 = n1.issue_token("203.0.113.5", b"ODCID003", b"RSCID003", now_us=base_us + 20)
    assert n1.current_epoch == 2
    assert n1.stats["rotations_auto_volume"] == 1
    assert n1.retained_epochs == [1, 2]

    # Node 2 rotates identically via hkdf_ratchet and accepts Node 1's epoch-2 token with zero RPC
    n2.rotate_secret(now_us=base_us + 20)
    ok, reason, _ = n2.verify_token(t3, "203.0.113.5", expected_retry_scid=b"RSCID003", now_us=base_us + 30)
    assert ok and reason == "RETRY_TOKEN_VALID"

    # E-1 token still accepted during grace=1 window
    ok_g, reason_g, _ = n2.verify_token(t1, "203.0.113.5", expected_retry_scid=b"RSCID001", now_us=base_us + 30)
    assert ok_g and reason_g == "RETRY_TOKEN_VALID_GRACE"

    # Rotate again to epoch 3; epoch 1 is evicted and its bytearray buffer is zeroized
    old_buf = n1._key_ring[1]
    n1.rotate_secret(now_us=base_us + 40)
    assert n1.retained_epochs == [2, 3]
    assert all(b == 0 for b in old_buf)
    ok_ev, r_ev, _ = n1.verify_token(t2, "203.0.113.5", expected_retry_scid=b"RSCID002", now_us=base_us + 50)
    assert not ok_ev and r_ev == "RETRY_TOKEN_EVICTED_EPOCH"

    # Time-based auto-rotation trigger
    t_eng = KeyUpdatingRetryTokenEngine(
        secret=root, key_update_mode="csprng", rotation_interval_s=5.0, grace_epochs=0
    )
    tk_a = t_eng.issue_token("198.51.100.1", b"ODCIDAAA", b"RSCIDAAA", now_us=base_us)
    tk_b = t_eng.issue_token("198.51.100.1", b"ODCIDBBB", b"RSCIDBBB", now_us=base_us + 6_000_000)
    assert t_eng.current_epoch == 2
    assert t_eng.stats["rotations_auto_time"] == 1
    assert t_eng.retained_epochs == [2]
    ok_a, r_a, _ = t_eng.verify_token(tk_a, "198.51.100.1", expected_retry_scid=b"RSCIDAAA", now_us=base_us + 6_000_100)
    assert not ok_a and r_a == "RETRY_TOKEN_EVICTED_EPOCH"
    ok_b, r_b, _ = t_eng.verify_token(tk_b, "198.51.100.1", expected_retry_scid=b"RSCIDBBB", now_us=base_us + 6_000_100)
    assert ok_b and r_b == "RETRY_TOKEN_VALID"


def test_retry_token_anti_replay_and_token_burn_resistance() -> None:
    ep = QuicDefenseEndpoint(
        QuicDefenseConfig(
            enforce_initial_aead_protection=True,
            verify_initial_aead_before_retry=True,
            token_anti_replay_cache_size=2,
        )
    )
    base_us = 1_766_800_000_000_000
    addr = ("203.0.113.77", 51000)
    init1, odcid, scid = ProtectedInitialAttacker.craft_protected_initial(pad_to_min_len=1200)
    v1 = ep.process_datagram(init1, addr, now_us=base_us)
    assert v1.action == DefenseAction.ISSUE_RETRY
    retry = QuicWireCodec.decode(v1.response_bytes)
    assert len(v1.response_bytes) == estimate_retry_wire_len(addr[0], len(odcid), len(scid), 8)

    # Attacker embeds stolen Retry token into corrupted AEAD Initial #2
    corrupt = bytearray(
        QuicPacketProtection.protect_initial(
            dcid=retry.scid, scid=scid, payload_plaintext=b"\x06\x00\x05ABCDF", token=retry.token, pad_to_min_len=1200
        )
    )
    corrupt[-1] ^= 0xAA
    v_corrupt = ep.process_datagram(bytes(corrupt), addr, now_us=base_us + 100)
    assert not v_corrupt.accepted and v_corrupt.reason == "INITIAL_AEAD_AUTH_FAILED"

    # Authentic Initial #2 from client must still succeed (no pre-AEAD token burning)
    good, _, _ = ProtectedInitialAttacker.craft_protected_initial(
        dcid=retry.scid, scid=scid, token=retry.token, pad_to_min_len=1200, packet_number=1
    )
    v_good = ep.process_datagram(good, addr, now_us=base_us + 200)
    assert v_good.accepted and v_good.action == DefenseAction.ACCEPT_HANDSHAKE

    # Replaying authentic Initial #2 must be blocked as RETRY_TOKEN_REPLAYED
    v_rep = ep.process_datagram(good, addr, now_us=base_us + 300)
    assert not v_rep.accepted and v_rep.reason == "RETRY_TOKEN_REPLAYED"
    assert ep.stats["retry_replayed_drops"] == 1


def test_amplification_aware_rate_limiter_prefixes_penalty_and_lru() -> None:
    assert extract_client_prefix("198.51.100.42", ipv4_prefix_len=24) == "198.51.100.0/24"
    assert extract_client_prefix("2001:db8:abcd:1234::1", ipv6_prefix_len=48) == "2001:db8:abcd::/48"
    assert extract_client_prefix("/tmp/qr_xyz/c0.sock") == "unix:/tmp/qr_xyz"

    rl = AmplificationAwareRateLimiter(
        prefix_rate_per_sec=10.0,
        prefix_burst=4.0,
        prefix_egress_bps=1000.0,
        prefix_egress_burst_bytes=600.0,
        max_tracked_prefixes=3,
        penalty_cap=4.0,
    )
    t = 1_000_000
    # Record 8 AEAD failures on 198.51.100.1 -> penalty escalates to 4.0x
    for _ in range(8):
        rl.record_aead_failure("198.51.100.1", now_us=t)
    d = rl.allow_retry("198.51.100.2", planned_bytes=160, now_us=t)
    assert d.penalty_multiplier == 4.0
    assert not d.allowed and d.reason == "RATE_LIMIT_PREFIX_EGRESS"

    # Clean prefix still passes immediately with penalty 1.0
    d_clean = rl.allow_retry("203.0.113.5", planned_bytes=111, now_us=t)
    assert d_clean.allowed and d_clean.penalty_multiplier == 1.0

    # Adding 2 more distinct prefixes enforces LRU bound of max_tracked_prefixes=3
    rl.allow_retry("192.0.2.1", planned_bytes=111, now_us=t)
    rl.allow_retry("10.20.30.1", planned_bytes=111, now_us=t)
    assert rl.tracked_prefix_count == 3
    assert rl.stats["prefixes_evicted"] == 1


def test_stage3_rotation_and_compromise_sweep() -> None:
    res = TokenRotationSweepEvaluator.run_rotation_sweep(
        num_epochs=5, grace_values=(0, 1, 2), modes=("hkdf_ratchet", "csprng"), suites=("aes256_gcm",)
    )
    assert res["token_burn_dos_audit"]["legit_after_burn_accepted"] is True
    assert res["token_burn_dos_audit"]["replay_after_legit_blocked"] is True
    assert res["compromise_model_audit"]["hkdf_ratchet"]["forged_e2_accepted_from_leaked_e1"] == 25
    assert res["compromise_model_audit"]["csprng"]["forged_e2_accepted_from_leaked_e1"] == 0

    for row in res["rotation_sweep"]:
        assert row["active_ok"] == row["active_total"]
        assert row["replay_blocked"] == row["replay_total"]
        assert row["future_blocked"] == row["future_total"]
        if row["grace_epochs"] == 0:
            assert row["grace_e1_dropped_no_grace"] == row["num_epochs"] - 1
        else:
            assert row["grace_e1_ok"] == row["grace_e1_expected"]
        if row["grace_epochs"] == 2:
            assert row["grace_e2_verified"] is True


def test_stage3_rate_limit_evaluation_and_live_udp() -> None:
    res = RateLimitingEvaluationHarness.run_rate_limit_evaluation(
        flood_per_prefix_levels=(100,), attacker_prefixes=2, benign_clients=8
    )
    by_pol = {r["policy"]: r for r in res["distributed_prefix_flood"]}
    assert by_pol["retry_plus_amp_rl"]["attack_amp_factor"] < by_pol["retry_no_rl"]["attack_amp_factor"]
    assert by_pol["retry_plus_amp_rl"]["benign_ok"] == 8
    assert by_pol["aead_plus_amp_rl"]["benign_ok"] == 8

    live = res["live_loopback_udp_rl"]
    assert live["server_rate_limit_drops"] > 0
    assert live["legit_handshakes_ok"] == live["legit_handshakes_total"]


def test_stage3_midflight_rotation_and_loss_sweep() -> None:
    mf = LossReorderRecoverySweepEvaluator.run_midflight_rotation_recovery(num_clients=6, grace_values=(0, 1))
    by_g = {r["grace_epochs"]: r for r in mf}
    assert by_g[0]["first_try_survived"] == 0
    assert by_g[0]["evicted_epoch_drops"] == 6
    assert by_g[1]["first_try_survived"] == 6
    assert by_g[1]["grace_accepts"] == 6

    sweep = LossReorderRecoverySweepEvaluator.run_loss_rate_sweep(
        loss_rates=(0.0, 0.15), num_clients=4, handshakes_per_client=2, max_pto_retries=6, anti_replay_mode="tuple_idempotent"
    )
    assert sweep[0]["completion_pct"] == 100.0
    assert sweep[0]["server_zero_rtt_accepted"] == 4
    assert sweep[1]["completion_pct"] == 100.0
    assert sweep[1]["server_zero_rtt_accepted"] <= 4


def test_tuple_idempotent_pto_retry_and_cross_tuple_blocking() -> None:
    ep = QuicDefenseEndpoint(
        QuicDefenseConfig(
            enforce_initial_aead_protection=True,
            verify_initial_aead_before_retry=True,
            token_anti_replay_cache_size=128,
            token_anti_replay_mode="tuple_idempotent",
        )
    )
    base_us = 1_766_800_000_000_000
    addr = ("203.0.113.88", 52000)
    init1, _, scid = ProtectedInitialAttacker.craft_protected_initial(pad_to_min_len=1200)
    v1 = ep.process_datagram(init1, addr, now_us=base_us)
    retry = QuicWireCodec.decode(v1.response_bytes)

    good, _, _ = ProtectedInitialAttacker.craft_protected_initial(
        dcid=retry.scid, scid=scid, token=retry.token, pad_to_min_len=1200, packet_number=1
    )
    assert ep.process_datagram(good, addr, now_us=base_us + 100).accepted is True
    # Exact PTO retransmission (same IP, port, RSCID, PN) succeeds idempotently
    assert ep.process_datagram(good, addr, now_us=base_us + 200).accepted is True

    # Cross-port replay must be blocked
    v_port = ep.process_datagram(good, ("203.0.113.88", 52001), now_us=base_us + 300)
    assert not v_port.accepted and v_port.reason == "RETRY_TOKEN_REPLAYED"

    # Different packet number from same IP/port must also be blocked
    diff_pn, _, _ = ProtectedInitialAttacker.craft_protected_initial(
        dcid=retry.scid, scid=scid, token=retry.token, pad_to_min_len=1200, packet_number=2
    )
    v_pn = ep.process_datagram(diff_pn, addr, now_us=base_us + 400)
    assert not v_pn.accepted and v_pn.reason == "RETRY_TOKEN_REPLAYED"
