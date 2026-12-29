"""Stage 4b tests: X.509 cert chain, RFC 9000 NEW_TOKEN, RFC 9001 KeyUpdate, Wilson CIs & 8-invariant audit."""

from __future__ import annotations

import os

from quic_retry_amplification_shield.blue_engine import (
    EphemeralX509CertChain,
    KeyUpdateEngine,
    NewTokenEngine,
)
from quic_retry_amplification_shield.red_engine.stage4b_audit import (
    QuicSecurityProofAuditor,
    run_combined_stress_matrix,
    run_high_power_loss_sweep,
    wilson_ci95,
)


def test_ephemeral_x509_cert_chain() -> None:
    flight = EphemeralX509CertChain.generate("quic.example.test")
    assert len(flight.root_cert_der) > 250
    assert len(flight.leaf_cert_der) > 250
    assert flight.total_flight_bytes > len(flight.root_cert_der) + len(flight.leaf_cert_der)
    assert flight.signature_bytes >= 64


def test_new_token_single_use_and_ip_binding() -> None:
    nt = NewTokenEngine(token_ttl_s=60.0)
    tok = nt.issue("198.19.0.10", now_us=1_000_000)
    ok_bad_ip, r_ip = nt.verify_and_consume(tok, "203.0.113.10", now_us=1_000_500)
    assert not ok_bad_ip and r_ip == "NEW_TOKEN_IP_MISMATCH"
    ok_exp, r_exp = nt.verify_and_consume(tok, "198.19.0.10", now_us=62_000_000)
    assert not ok_exp and r_exp == "NEW_TOKEN_EXPIRED"
    ok1, r1 = nt.verify_and_consume(tok, "198.19.0.10", now_us=1_000_500)
    assert ok1 and r1 == "NEW_TOKEN_VALID"
    ok2, r2 = nt.verify_and_consume(tok, "198.19.0.10", now_us=1_000_600)
    assert not ok2 and r2 == "NEW_TOKEN_REPLAYED"


def test_key_update_forward_secrecy_and_grace() -> None:
    ku = KeyUpdateEngine(os.urandom(32), retain_prev_grace=True)
    assert ku.generation == 0 and ku.key_phase == 0
    gen0, ct0 = ku.seal_packet(1, b"hello-v0", b"hdr0")
    gen1, phase1 = ku.update()
    assert gen1 == 1 and phase1 == 1
    # Out-of-order gen0 packet still opens inside grace window
    ok_grace, _, pt_grace = ku.open_packet(gen0, 1, ct0, b"hdr0")
    assert ok_grace and pt_grace == b"hello-v0"
    # New gen1 packet seals & opens
    g_new, ct1 = ku.seal_packet(2, b"hello-v1", b"hdr1")
    ok_new, _, pt_new = ku.open_packet(g_new, 2, ct1, b"hdr1")
    assert ok_new and pt_new == b"hello-v1"
    # After retiring previous secret, gen0 is rejected and zeroized
    assert ku.retire_previous_secret() is True
    assert ku.zeroized_count == 1
    ok_old, reason_old, _ = ku.open_packet(gen0, 1, ct0, b"hdr0")
    assert not ok_old and reason_old == "KEY_UPDATE_RETIRED_GENERATION"


def test_wilson_ci_and_8_invariant_audit() -> None:
    lo, hi = wilson_ci95(200, 200)
    assert 98.0 <= lo <= 98.5 and hi == 100.0
    audit = QuicSecurityProofAuditor.run_audit(seed=42)
    assert audit["all_passed"] is True
    assert audit["invariants_passed"] == 8

    hp = run_high_power_loss_sweep(loss_rates=(0.0, 0.25), n_per_arm=20, max_pto_retries=3, seed=42)
    assert len(hp["rows"]) == 4

    stress = run_combined_stress_matrix(seed=42)
    assert stress["benign_ok"] == 50
    assert stress["new_token_repeat_ok"] == 50
    assert stress["token_burn_blocked"] == 50
    assert stress["key_update_retired_blocked"] == 50
    assert stress["zero_rtt_accepted"] == 50
    assert stress["zero_rtt_replays_blocked"] == 50
    assert stress["attack_amp_factor"] < 0.01
