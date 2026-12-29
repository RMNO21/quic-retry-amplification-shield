"""Stage 4a unit and integration tests: exact statistics, dispersion, contention, and token races."""

from __future__ import annotations

import math

from quic_retry_amplification_shield.red_engine import (
    QuicDispersionAndScalingAnalyzer,
    bootstrap_ci95,
    fisher_exact_two_sided,
    holm_bonferroni_adjust,
    linear_percentile,
    mann_whitney_u_test,
    student_t_crit_95,
)


def test_exact_statistical_primitives() -> None:
    # Linear percentile (R type 7)
    vals = [10.0, 20.0, 30.0, 40.0, 50.0]
    assert math.isclose(linear_percentile(vals, 0.0), 10.0)
    assert math.isclose(linear_percentile(vals, 25.0), 20.0)
    assert math.isclose(linear_percentile(vals, 50.0), 30.0)
    assert math.isclose(linear_percentile(vals, 75.0), 40.0)
    assert math.isclose(linear_percentile(vals, 100.0), 50.0)

    # Exact Student-t 95% critical values
    assert math.isclose(student_t_crit_95(19), 2.093024054, rel_tol=1e-7)
    assert math.isclose(student_t_crit_95(29), 2.045229642, rel_tol=1e-7)
    assert math.isclose(student_t_crit_95(1000), 1.962339, rel_tol=1e-4)

    # Deterministic bootstrap CI
    sample = [1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0]
    lo1, hi1 = bootstrap_ci95(sample, statistic="mean", num_resamples=2000, seed=42)
    lo2, hi2 = bootstrap_ci95(sample, statistic="mean", num_resamples=2000, seed=42)
    assert (lo1, hi1) == (lo2, hi2)
    assert lo1 < 4.5 < hi1

    # Tie-corrected Mann-Whitney U (completely separated vs identical with ties)
    sep = mann_whitney_u_test([1.0, 1.1, 1.2, 1.3, 1.4, 1.5], [9.0, 9.1, 9.2, 9.3, 9.4, 9.5], "sep")
    assert sep.p_value < 0.01
    assert math.isclose(sep.effect_size, -1.0)
    same = mann_whitney_u_test([2.0, 2.0, 3.0, 4.0], [2.0, 2.0, 3.0, 4.0], "same")
    assert same.p_value == 1.0
    assert math.isclose(same.effect_size, 0.0)

    # Fisher's exact two-sided test (classic 2x2 table [[25, 0], [0, 25]])
    fe = fisher_exact_two_sided(25, 0, 0, 25, "hkdf_vs_csprng")
    assert fe.p_value < 1e-12
    assert fe.significant_alpha_005 is True
    fe_null = fisher_exact_two_sided(10, 10, 10, 10, "null")
    assert math.isclose(fe_null.p_value, 1.0, abs_tol=1e-9)

    # Holm-Bonferroni monotonicity
    adj = holm_bonferroni_adjust([sep, fe, same, fe_null])
    for item in adj:
        assert item.p_value <= item.p_holm <= 1.0


def test_dispersion_and_hypothesis_pipeline() -> None:
    disp = QuicDispersionAndScalingAnalyzer.run_20_trial_dispersion(
        trials=5,
        samples_per_trial=20,
        warmup_samples=5,
        seed=12345,
        num_bootstrap=500,
    )
    assert len(disp["summaries"]) == 16
    for s in disp["summaries"]:
        assert s["trials"] == 5
        assert s["ci95_t_low_us"] <= s["mean_us"] or s["ci95_t_low_us"] <= s["ci95_t_high_us"]
        assert s["ci95_boot_low_us"] <= s["ci95_boot_high_us"]
        assert s["p25_us"] <= s["p50_us"] <= s["p75_us"] <= s["p95_us"] <= s["p99_us"]
        assert s["throughput_ops_s"] > 0.0

    hyps = QuicDispersionAndScalingAnalyzer.run_hypothesis_tests(dispersion_payload=disp)
    assert len(hyps) == 5
    for h in hyps:
        assert 0.0 <= h["p_value"] <= h["p_holm"] <= 1.0


def test_multi_thread_contention_preserves_security_invariants() -> None:
    rows = QuicDispersionAndScalingAnalyzer.run_thread_contention_sweep(
        workers_list=(1, 4),
        valid_flood_packets=80,
        forged_flood_packets=80,
        legit_handshakes=16,
        unique_zero_rtt_tickets=16,
        seed=777,
    )
    assert len(rows) == 4
    for r in rows:
        assert r["legit_completed"] == 16
        assert r["zero_rtt_accepted"] == 16
        assert r["zero_rtt_replays_blocked"] == 16
        assert r["attack_amp_factor"] < 0.05
        if r["policy"] == "aead_plus_amp_rl":
            assert r["forged_aead_dropped"] == 80


def test_concurrent_retry_token_replay_race() -> None:
    race = QuicDispersionAndScalingAnalyzer.run_concurrent_token_race(num_threads=16)
    strict = race["strict_single_use"]
    assert strict["same_tuple_accepted"] == 1
    assert strict["same_tuple_blocked"] == 15
    assert strict["cross_port_accepted"] == 0
    assert strict["cross_port_reason"] == "RETRY_TOKEN_REPLAYED"

    idemp = race["tuple_idempotent"]
    assert idemp["same_tuple_accepted"] == 16
    assert idemp["same_tuple_blocked"] == 0
    assert idemp["cross_port_accepted"] == 0
    assert idemp["cross_port_reason"] == "RETRY_TOKEN_REPLAYED"
