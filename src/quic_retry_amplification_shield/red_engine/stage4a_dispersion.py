"""Stage 4a statistical dispersion, nonparametric hypothesis testing, and thread contention scaling."""

from __future__ import annotations

import math
import os
import random
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from ..blue_engine.packet_protection import QuicPacketProtection, derive_initial_keys_v1
from ..blue_engine.quic_codec import QuicWireCodec
from ..blue_engine.retry_shield import QuicDefenseEndpoint, ZeroRttStrikeRegister
from ..blue_engine.stage3_controls import AmplificationAwareRateLimiter, KeyUpdatingRetryTokenEngine
from ..models import (
    DefenseAction,
    HypothesisTestResult,
    QuicDefenseConfig,
    QuantileVarianceSummary,
    ThreadContentionPoint,
)
from .multi_client_harness import ProtectedInitialAttacker
from .quic_adversary import QuicSpoofAndReplayAttacker

# Exact two-sided 95% Student-t critical values t_{0.975, df} for df = 1..30
_T_CRIT_95_TABLE: Dict[int, float] = {
    1: 12.706204736432095,
    2: 4.302652729911275,
    3: 3.182446305284263,
    4: 2.7764451051977987,
    5: 2.5705818366147395,
    6: 2.4469118487916806,
    7: 2.3646242510102993,
    8: 2.3060041350333704,
    9: 2.2621571627409915,
    10: 2.2281388519649385,
    11: 2.200985160082949,
    12: 2.1788128296634177,
    13: 2.1603686564610127,
    14: 2.1447866879169273,
    15: 2.131449545559323,
    16: 2.1199052992210112,
    17: 2.1098155778331806,
    18: 2.10092204024096,
    19: 2.093024054408263,
    20: 2.0859634472658364,
    21: 2.079613844727662,
    22: 2.0738730679040147,
    23: 2.0686576104190406,
    24: 2.0638985616280205,
    25: 2.059538552753294,
    26: 2.055529438642871,
    27: 2.0518305164802833,
    28: 2.048407141795244,
    29: 2.045229642132703,
    30: 2.0422724563012373,
}


def linear_percentile(sorted_vals: Sequence[float], pct: float) -> float:
    """Compute R type-7 linear-interpolated percentile from a pre-sorted sequence."""
    n = len(sorted_vals)
    if n == 0:
        return 0.0
    if n == 1:
        return float(sorted_vals[0])
    pos = (max(0.0, min(100.0, pct)) / 100.0) * (n - 1)
    lo = int(math.floor(pos))
    hi = min(n - 1, lo + 1)
    frac = pos - lo
    return float(sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac)


def student_t_crit_95(df: int) -> float:
    """Return two-sided 95% Student-t critical value t_{0.975, df}."""
    if df < 1:
        return 0.0
    if df in _T_CRIT_95_TABLE:
        return _T_CRIT_95_TABLE[df]
    # Accurate asymptotic expansion for df > 30 (Cornish-Fisher from z = 1.959963984540054)
    z = 1.959963984540054
    z3 = z ** 3
    z5 = z ** 5
    z7 = z ** 7
    z9 = z ** 9
    inv_df = 1.0 / df
    return (
        z
        + (z3 + z) * inv_df / 4.0
        + (5.0 * z5 + 16.0 * z3 + 3.0 * z) * (inv_df ** 2) / 96.0
        + (3.0 * z7 + 19.0 * z5 + 17.0 * z3 - 15.0 * z) * (inv_df ** 3) / 384.0
        + (79.0 * z9 + 776.0 * z7 + 1482.0 * z5 - 1920.0 * z3 - 945.0 * z) * (inv_df ** 4) / 92160.0
    )


def bootstrap_ci95(
    values: Sequence[float],
    statistic: str = "mean",
    num_resamples: int = 10_000,
    seed: int = 20261229,
) -> Tuple[float, float]:
    """Deterministic percentile bootstrap 95% confidence interval (mean or median)."""
    n = len(values)
    if n == 0:
        return 0.0, 0.0
    if n == 1:
        return float(values[0]), float(values[0])
    rng = random.Random(seed)
    vals = [float(v) for v in values]
    boot_stats: List[float] = []
    if statistic == "mean":
        for _ in range(num_resamples):
            total = 0.0
            for _j in range(n):
                total += vals[rng.randrange(n)]
            boot_stats.append(total / n)
    elif statistic == "median":
        for _ in range(num_resamples):
            sample = sorted(vals[rng.randrange(n)] for _ in range(n))
            boot_stats.append(linear_percentile(sample, 50.0))
    else:
        raise ValueError(f"Unsupported bootstrap statistic: {statistic}")
    boot_stats.sort()
    return linear_percentile(boot_stats, 2.5), linear_percentile(boot_stats, 97.5)


def mann_whitney_u_test(
    sample_a: Sequence[float],
    sample_b: Sequence[float],
    comparison: str,
    note: str = "",
) -> HypothesisTestResult:
    """Two-sided tie-corrected Mann-Whitney U test with continuity correction and Cliff's delta."""
    n1 = len(sample_a)
    n2 = len(sample_b)
    if n1 == 0 or n2 == 0:
        raise ValueError("Mann-Whitney U requires non-empty samples")

    combined = [(float(x), 0) for x in sample_a] + [(float(x), 1) for x in sample_b]
    combined.sort(key=lambda item: item[0])

    rank_sum_a = 0.0
    tie_correction_sum = 0.0
    i = 0
    total_n = n1 + n2
    while i < total_n:
        j = i + 1
        while j < total_n and combined[j][0] == combined[i][0]:
            j += 1
        # Average rank (1-indexed) for tie group [i, j)
        avg_rank = 0.5 * ((i + 1) + j)
        tie_size = j - i
        if tie_size > 1:
            tie_correction_sum += (tie_size ** 3) - tie_size
        for k in range(i, j):
            if combined[k][1] == 0:
                rank_sum_a += avg_rank
        i = j

    u1 = rank_sum_a - (n1 * (n1 + 1)) / 2.0
    u2 = (n1 * n2) - u1
    u_min = min(u1, u2)
    mu_u = 0.5 * n1 * n2
    denom_tie = total_n * (total_n - 1)
    tie_term = (tie_correction_sum / denom_tie) if denom_tie > 0 else 0.0
    var_u = (n1 * n2 / 12.0) * (total_n + 1.0 - tie_term)

    if var_u <= 0.0:
        p_val = 1.0
    else:
        diff = abs(u1 - mu_u)
        # Continuity correction (0.5)
        z = max(0.0, diff - 0.5) / math.sqrt(var_u)
        p_val = math.erfc(z / math.sqrt(2.0))

    # Cliff's delta = P(A > B) - P(A < B) = 2*U1/(n1*n2) - 1
    cliffs_delta = (2.0 * u1 / (n1 * n2)) - 1.0
    return HypothesisTestResult(
        comparison=comparison,
        test_name="mann_whitney_u",
        statistic=round(u_min, 3),
        p_value=p_val,
        p_holm=p_val,
        effect_size_name="cliffs_delta",
        effect_size=round(cliffs_delta, 4),
        n_a=n1,
        n_b=n2,
        significant_alpha_005=p_val < 0.05,
        note=note,
    )


def _log_hypergeom_pmf(k: int, row1: int, row2: int, col1: int) -> float:
    total = row1 + row2
    col2 = total - col1
    return (
        math.lgamma(row1 + 1)
        + math.lgamma(row2 + 1)
        + math.lgamma(col1 + 1)
        + math.lgamma(col2 + 1)
        - math.lgamma(total + 1)
        - math.lgamma(k + 1)
        - math.lgamma(row1 - k + 1)
        - math.lgamma(col1 - k + 1)
        - math.lgamma(row2 - col1 + k + 1)
    )


def fisher_exact_two_sided(
    a: int,
    b: int,
    c: int,
    d: int,
    comparison: str,
    note: str = "",
) -> HypothesisTestResult:
    """Exact two-sided Fisher test for 2x2 contingency table [[a, b], [c, d]]."""
    if min(a, b, c, d) < 0:
        raise ValueError("Contingency counts must be non-negative")
    row1 = a + b
    row2 = c + d
    col1 = a + c
    k_min = max(0, col1 - row2)
    k_max = min(row1, col1)
    if k_min == k_max:
        p_val = 1.0
    else:
        log_p_obs = _log_hypergeom_pmf(a, row1, row2, col1)
        # Sum all outcomes whose probability is <= observed probability (with float slack)
        cutoff = log_p_obs + 1e-12
        p_sum = 0.0
        for k in range(k_min, k_max + 1):
            lp = _log_hypergeom_pmf(k, row1, row2, col1)
            if lp <= cutoff:
                p_sum += math.exp(lp)
        p_val = min(1.0, p_sum)

    # Odds ratio with Haldane-Anscombe +0.5 continuity adjustment if any zero cell exists
    if 0 in (a, b, c, d):
        odds_ratio = ((a + 0.5) * (d + 0.5)) / ((b + 0.5) * (c + 0.5))
        es_name = "odds_ratio_ha05"
    else:
        odds_ratio = (a * d) / (b * c)
        es_name = "odds_ratio"

    return HypothesisTestResult(
        comparison=comparison,
        test_name="fisher_exact",
        statistic=round(odds_ratio, 4),
        p_value=p_val,
        p_holm=p_val,
        effect_size_name=es_name,
        effect_size=round(odds_ratio, 4),
        n_a=row1,
        n_b=row2,
        significant_alpha_005=p_val < 0.05,
        note=note,
    )


def holm_bonferroni_adjust(results: Sequence[HypothesisTestResult]) -> List[HypothesisTestResult]:
    """Apply Holm-Bonferroni step-down family-wise error correction across tests."""
    m = len(results)
    if m == 0:
        return []
    indexed = sorted(enumerate(results), key=lambda pair: pair[1].p_value)
    adjusted = [0.0] * m
    running_max = 0.0
    for rank, (orig_idx, res) in enumerate(indexed):
        factor = m - rank
        p_adj = min(1.0, res.p_value * factor)
        running_max = max(running_max, p_adj)
        adjusted[orig_idx] = running_max
    return [
        HypothesisTestResult(
            comparison=res.comparison,
            test_name=res.test_name,
            statistic=res.statistic,
            p_value=res.p_value,
            p_holm=adjusted[idx],
            effect_size_name=res.effect_size_name,
            effect_size=res.effect_size,
            n_a=res.n_a,
            n_b=res.n_b,
            significant_alpha_005=adjusted[idx] < 0.05,
            note=res.note,
        )
        for idx, res in enumerate(results)
    ]


def _sample_std(vals: Sequence[float], mean: float) -> float:
    n = len(vals)
    if n < 2:
        return 0.0
    var = sum((x - mean) ** 2 for x in vals) / (n - 1)
    return math.sqrt(max(0.0, var))


def summarize_trials(
    operation: str,
    suite: str,
    trial_means: Sequence[float],
    all_samples: Sequence[float],
    warmup_samples: int,
    samples_per_trial: int,
    seed: int = 20261229,
    num_bootstrap: int = 10_000,
) -> QuantileVarianceSummary:
    """Compute parametric Student-t CI, bootstrap CIs, IQR, CV, and P99/P50 tail ratio."""
    trials = len(trial_means)
    sorted_all = sorted(float(x) for x in all_samples)
    mean_us = sum(sorted_all) / len(sorted_all) if sorted_all else 0.0
    std_us = _sample_std(sorted_all, mean_us)
    t_mean = sum(trial_means) / trials if trials else 0.0
    t_std = _sample_std(trial_means, t_mean)
    cv = (std_us / mean_us) if mean_us > 0.0 else 0.0
    t_cv = (t_std / t_mean) if t_mean > 0.0 else 0.0

    t_crit = student_t_crit_95(trials - 1) if trials >= 2 else 0.0
    half_width = (t_crit * t_std / math.sqrt(trials)) if trials >= 2 else 0.0
    boot_lo, boot_hi = bootstrap_ci95(trial_means, statistic="mean", num_resamples=num_bootstrap, seed=seed)
    med_lo, med_hi = bootstrap_ci95(trial_means, statistic="median", num_resamples=num_bootstrap, seed=seed + 17)

    p25 = linear_percentile(sorted_all, 25.0)
    p50 = linear_percentile(sorted_all, 50.0)
    p75 = linear_percentile(sorted_all, 75.0)
    p95 = linear_percentile(sorted_all, 95.0)
    p99 = linear_percentile(sorted_all, 99.0)
    iqr = p75 - p25
    tail_ratio = (p99 / p50) if p50 > 0.0 else 0.0
    throughput = (1_000_000.0 / mean_us) if mean_us > 0.0 else 0.0

    return QuantileVarianceSummary(
        operation=operation,
        suite=suite,
        trials=trials,
        samples_per_trial=samples_per_trial,
        warmup_samples=warmup_samples,
        mean_us=round(mean_us, 3),
        std_us=round(std_us, 3),
        trial_std_us=round(t_std, 3),
        cv=round(cv, 4),
        trial_cv=round(t_cv, 4),
        ci95_t_low_us=round(t_mean - half_width, 3),
        ci95_t_high_us=round(t_mean + half_width, 3),
        ci95_boot_low_us=round(boot_lo, 3),
        ci95_boot_high_us=round(boot_hi, 3),
        ci95_boot_median_low_us=round(med_lo, 3),
        ci95_boot_median_high_us=round(med_hi, 3),
        p25_us=round(p25, 3),
        p50_us=round(p50, 3),
        p75_us=round(p75, 3),
        iqr_us=round(iqr, 3),
        p95_us=round(p95, 3),
        p99_us=round(p99, 3),
        tail_ratio_p99_p50=round(tail_ratio, 3),
        throughput_ops_s=round(throughput, 1),
    )


def _time_operation(
    fn: Callable[[int], Any],
    trials: int,
    samples_per_trial: int,
    warmup_samples: int,
) -> Tuple[List[float], List[float]]:
    for idx in range(warmup_samples):
        fn(idx)
    trial_means: List[float] = []
    all_samples: List[float] = []
    counter = warmup_samples
    for _ in range(trials):
        t_samples: List[float] = []
        for _s in range(samples_per_trial):
            t0 = time.perf_counter_ns()
            fn(counter)
            dt_us = (time.perf_counter_ns() - t0) / 1000.0
            t_samples.append(dt_us)
            counter += 1
        trial_means.append(sum(t_samples) / len(t_samples))
        all_samples.extend(t_samples)
    return trial_means, all_samples


class QuicDispersionAndScalingAnalyzer:
    """Stage 4a evaluator for 20-trial dispersion, hypothesis tests, and RLock/GIL contention."""

    @staticmethod
    def run_20_trial_dispersion(
        trials: int = 20,
        samples_per_trial: int = 200,
        warmup_samples: int = 50,
        seed: int = 20261229,
        num_bootstrap: int = 10_000,
    ) -> Dict[str, Any]:
        """Measure 20-trial latency distributions across core RFC 9001, Retry, RL, and pipeline ops."""
        rng = random.Random(seed)
        fixed_dcid = rng.randbytes(8)
        fixed_scid = rng.randbytes(8)
        fixed_rscid = rng.randbytes(8)
        fixed_payload = b"\x06\x00\x16CHLO_TLS13_CLIENT_HELLO"
        base_us = 1_766_900_000_000_000

        # Precompute deterministic protected Initial packets & tokens per suite
        cli_keys_map = {
            suite: derive_initial_keys_v1(fixed_dcid, suite=suite)["client"]
            for suite in ("aes128_gcm", "aes256_gcm", "chacha20_poly1305")
        }
        protected_init_map = {
            suite: QuicPacketProtection.protect_initial(
                dcid=fixed_dcid,
                scid=fixed_scid,
                payload_plaintext=fixed_payload,
                token=b"",
                packet_number=0,
                pn_len=4,
                pad_to_min_len=1200,
                keys=cli_keys_map[suite],
                suite=suite,
                direction="client",
            )
            for suite in ("aes128_gcm", "aes256_gcm", "chacha20_poly1305")
        }

        tok_hkdf_eng = KeyUpdatingRetryTokenEngine(
            aead_suite="aes256_gcm",
            token_ttl_s=300.0,
            secret=rng.randbytes(32),
            grace_epochs=1,
            key_update_mode="hkdf_ratchet",
            anti_replay_cache_size=65536,
            anti_replay_mode="tuple_idempotent",
        )
        tok_csprng_eng = KeyUpdatingRetryTokenEngine(
            aead_suite="aes256_gcm",
            token_ttl_s=300.0,
            secret=rng.randbytes(32),
            grace_epochs=1,
            key_update_mode="csprng",
            anti_replay_cache_size=65536,
            anti_replay_mode="tuple_idempotent",
        )
        tok_issue_eng = KeyUpdatingRetryTokenEngine(
            aead_suite="aes256_gcm",
            token_ttl_s=300.0,
            secret=rng.randbytes(32),
            grace_epochs=1,
            key_update_mode="csprng",
            anti_replay_cache_size=0,
        )
        # Pre-mint unique tokens for tuple_idempotent verify benchmark (no replay collision)
        total_ops = warmup_samples + trials * samples_per_trial
        verify_eng = KeyUpdatingRetryTokenEngine(
            aead_suite="aes256_gcm",
            token_ttl_s=300.0,
            secret=rng.randbytes(32),
            grace_epochs=1,
            key_update_mode="csprng",
            anti_replay_cache_size=max(65536, total_ops + 1024),
            anti_replay_mode="tuple_idempotent",
        )
        pre_tokens = [
            verify_eng.issue_token("203.0.113.10", fixed_dcid, fixed_rscid, now_us=base_us)
            for _ in range(total_ops)
        ]

        # Precompute Retry packet for RFC 9001 Section 5.8 integrity tag verification
        sample_retry_pkt = QuicWireCodec.encode_retry(
            dcid=fixed_scid,
            scid=fixed_rscid,
            retry_token=pre_tokens[0],
            original_dcid=fixed_dcid,
        )

        # Precompute 0-RTT tickets (fresh per call to measure check+insert path)
        zero_rtt_reg = ZeroRttStrikeRegister(max_entries=max(65536, total_ops + 1024), epoch_window_s=300.0)
        zero_rtt_tickets = [i.to_bytes(16, "big") for i in range(total_ops)]

        # Rate limiter with generous burst so we measure nominal allow_retry overhead
        rl_allow = AmplificationAwareRateLimiter(
            prefix_rate_per_sec=1_000_000.0,
            prefix_burst=float(total_ops + 1024),
            prefix_egress_bps=1_000_000_000.0,
            prefix_egress_burst_bytes=float((total_ops + 1024) * 200),
            global_rate_per_sec=1_000_000.0,
            global_burst=float(total_ops + 1024),
        )

        # Forged AEAD Initial probes across two endpoints (aead_first vs retry_first)
        forged_probe = ProtectedInitialAttacker.craft_forged_aead_initial(
            dcid=fixed_dcid,
            scid=fixed_scid,
            mode="flip_tag",
            suite="aes128_gcm",
            pad_to_min_len=1200,
        )
        ep_aead_first = QuicDefenseEndpoint(
            QuicDefenseConfig(
                profile_name="aead_first",
                enforce_initial_aead_protection=True,
                verify_initial_aead_before_retry=True,
                enable_amp_aware_rate_limit=False,
            )
        )
        ep_retry_first = QuicDefenseEndpoint(
            QuicDefenseConfig(
                profile_name="retry_first",
                enforce_initial_aead_protection=True,
                verify_initial_aead_before_retry=False,
                enable_amp_aware_rate_limit=False,
            )
        )

        specs: List[Tuple[str, str, Callable[[int], Any]]] = [
            (
                "derive_initial_keys",
                "aes128_gcm",
                lambda _: derive_initial_keys_v1(fixed_dcid, suite="aes128_gcm"),
            ),
            (
                "protect_initial_1200b",
                "aes128_gcm",
                lambda i: QuicPacketProtection.protect_initial(
                    dcid=fixed_dcid,
                    scid=fixed_scid,
                    payload_plaintext=fixed_payload,
                    token=b"",
                    packet_number=i & 0xFFFF,
                    pn_len=4,
                    pad_to_min_len=1200,
                    keys=cli_keys_map["aes128_gcm"],
                    suite="aes128_gcm",
                    direction="client",
                ),
            ),
            (
                "unprotect_initial_1200b",
                "aes128_gcm",
                lambda _: QuicPacketProtection.unprotect_initial(
                    protected_init_map["aes128_gcm"],
                    keys=cli_keys_map["aes128_gcm"],
                    suite="aes128_gcm",
                    direction="client",
                    check_reserved_bits=True,
                ),
            ),
            (
                "protect_initial_1200b",
                "aes256_gcm",
                lambda i: QuicPacketProtection.protect_initial(
                    dcid=fixed_dcid,
                    scid=fixed_scid,
                    payload_plaintext=fixed_payload,
                    token=b"",
                    packet_number=i & 0xFFFF,
                    pn_len=4,
                    pad_to_min_len=1200,
                    keys=cli_keys_map["aes256_gcm"],
                    suite="aes256_gcm",
                    direction="client",
                ),
            ),
            (
                "unprotect_initial_1200b",
                "aes256_gcm",
                lambda _: QuicPacketProtection.unprotect_initial(
                    protected_init_map["aes256_gcm"],
                    keys=cli_keys_map["aes256_gcm"],
                    suite="aes256_gcm",
                    direction="client",
                    check_reserved_bits=True,
                ),
            ),
            (
                "protect_initial_1200b",
                "chacha20_poly1305",
                lambda i: QuicPacketProtection.protect_initial(
                    dcid=fixed_dcid,
                    scid=fixed_scid,
                    payload_plaintext=fixed_payload,
                    token=b"",
                    packet_number=i & 0xFFFF,
                    pn_len=4,
                    pad_to_min_len=1200,
                    keys=cli_keys_map["chacha20_poly1305"],
                    suite="chacha20_poly1305",
                    direction="client",
                ),
            ),
            (
                "unprotect_initial_1200b",
                "chacha20_poly1305",
                lambda _: QuicPacketProtection.unprotect_initial(
                    protected_init_map["chacha20_poly1305"],
                    keys=cli_keys_map["chacha20_poly1305"],
                    suite="chacha20_poly1305",
                    direction="client",
                    check_reserved_bits=True,
                ),
            ),
            (
                "retry_tag_verify",
                "aes128_gcm",
                lambda _: QuicWireCodec.verify_retry_integrity_tag(fixed_dcid, sample_retry_pkt),
            ),
            (
                "retry_token_issue",
                "aes256_gcm_csprng",
                lambda _: tok_issue_eng.issue_token("203.0.113.10", fixed_dcid, fixed_rscid, now_us=base_us),
            ),
            (
                "retry_token_verify_idemp",
                "aes256_gcm_csprng",
                lambda i: verify_eng.verify_token(
                    pre_tokens[i],
                    "203.0.113.10",
                    expected_retry_scid=fixed_rscid,
                    now_us=base_us,
                    consume_replay=True,
                    peer_tuple=("203.0.113.10", 40000 + (i & 0xFFF), fixed_rscid, i & 0xFF),
                ),
            ),
            (
                "retry_token_rotate",
                "hkdf_ratchet",
                lambda i: tok_hkdf_eng.rotate_secret(trigger="manual", now_us=base_us + i),
            ),
            (
                "retry_token_rotate",
                "csprng",
                lambda i: tok_csprng_eng.rotate_secret(trigger="manual", now_us=base_us + i),
            ),
            (
                "zero_rtt_strike_check",
                "blake2b_16b",
                lambda i: zero_rtt_reg.check_and_record(zero_rtt_tickets[i], base_us, now_us=base_us),
            ),
            (
                "rate_limit_allow_check",
                "prefix_24_lru",
                lambda i: rl_allow.allow_retry(f"198.51.100.{(i % 200) + 1}", 111, 1200, now_us=base_us + i),
            ),
            (
                "forged_aead_drop",
                "aead_before_retry",
                lambda i: ep_aead_first.process_datagram(
                    forged_probe, (f"192.0.2.{(i % 200) + 1}", 41000 + (i % 1000)), now_us=base_us + i
                ),
            ),
            (
                "forged_aead_drop",
                "retry_before_aead",
                lambda i: ep_retry_first.process_datagram(
                    forged_probe, (f"192.0.2.{(i % 200) + 1}", 41000 + (i % 1000)), now_us=base_us + i
                ),
            ),
        ]

        summaries: List[Dict[str, Any]] = []
        trial_means_map: Dict[str, List[float]] = {}
        for idx, (op_name, suite_name, fn) in enumerate(specs):
            t_means, all_s = _time_operation(
                fn=fn,
                trials=trials,
                samples_per_trial=samples_per_trial,
                warmup_samples=warmup_samples,
            )
            key = f"{op_name}:{suite_name}"
            trial_means_map[key] = [round(v, 4) for v in t_means]
            summary = summarize_trials(
                operation=op_name,
                suite=suite_name,
                trial_means=t_means,
                all_samples=all_s,
                warmup_samples=warmup_samples,
                samples_per_trial=samples_per_trial,
                seed=seed + idx * 101,
                num_bootstrap=num_bootstrap,
            )
            summaries.append(asdict(summary))

        return {
            "seed": seed,
            "trials": trials,
            "samples_per_trial": samples_per_trial,
            "warmup_samples": warmup_samples,
            "bootstrap_resamples": num_bootstrap,
            "summaries": summaries,
            "trial_means_us": trial_means_map,
        }

    @staticmethod
    def run_hypothesis_tests(
        dispersion_payload: Dict[str, Any],
        stage3_payload: Optional[Dict[str, Any]] = None,
    ) -> List[Dict[str, Any]]:
        """Run tie-corrected Mann-Whitney U and Fisher's exact tests with Holm-Bonferroni correction."""
        tm = dispersion_payload["trial_means_us"]
        tests: List[HypothesisTestResult] = [
            mann_whitney_u_test(
                tm["protect_initial_1200b:aes128_gcm"],
                tm["protect_initial_1200b:chacha20_poly1305"],
                comparison="aes128_gcm_vs_chacha20_protect_initial",
                note="20-trial mean latency comparison (AES-NI vs ChaCha20)",
            ),
            mann_whitney_u_test(
                tm["unprotect_initial_1200b:aes128_gcm"],
                tm["unprotect_initial_1200b:chacha20_poly1305"],
                comparison="aes128_gcm_vs_chacha20_unprotect_initial",
                note="20-trial mean latency comparison (AES-NI vs ChaCha20)",
            ),
            mann_whitney_u_test(
                tm["protect_initial_1200b:aes128_gcm"],
                tm["protect_initial_1200b:aes256_gcm"],
                comparison="aes128_gcm_vs_aes256_gcm_protect_initial",
                note="20-trial mean latency comparison (AES-128 vs AES-256)",
            ),
            mann_whitney_u_test(
                tm["retry_token_rotate:csprng"],
                tm["retry_token_rotate:hkdf_ratchet"],
                comparison="csprng_vs_hkdf_retry_token_rotate",
                note="20-trial mean rotation latency (os.urandom vs HKDF-Expand-Label)",
            ),
            mann_whitney_u_test(
                tm["forged_aead_drop:aead_before_retry"],
                tm["forged_aead_drop:retry_before_aead"],
                comparison="aead_first_vs_retry_first_forged_drop",
                note="20-trial mean forged-AEAD Initial processing latency",
            ),
        ]

        if stage3_payload is not None:
            comp = stage3_payload["token_rotation_sweep"]["compromise_model_audit"]
            hk_f = int(comp["hkdf_ratchet"]["forged_e2_accepted_from_leaked_e1"])
            hk_n = int(comp["hkdf_ratchet"]["forged_e2_attempts"])
            cs_f = int(comp["csprng"]["forged_e2_accepted_from_leaked_e1"])
            cs_n = int(comp["csprng"]["forged_e2_attempts"])
            tests.append(
                fisher_exact_two_sided(
                    hk_f,
                    hk_n - hk_f,
                    cs_f,
                    cs_n - cs_f,
                    comparison="hkdf_vs_csprng_epoch2_forgery",
                    note="Stage 3 leaked K_1 -> forged epoch-2 acceptance",
                )
            )

            mid = {int(r["grace_epochs"]): r for r in stage3_payload["midflight_rotation_recovery"]}
            g0_ok = int(mid[0]["first_try_survived"])
            g0_n = int(mid[0]["clients"])
            g1_ok = int(mid[1]["first_try_survived"])
            g1_n = int(mid[1]["clients"])
            tests.append(
                fisher_exact_two_sided(
                    g1_ok,
                    g1_n - g1_ok,
                    g0_ok,
                    g0_n - g0_ok,
                    comparison="grace1_vs_grace0_midflight_survival",
                    note="Stage 3 live UDP mid-flight key rotation survival",
                )
            )

            strict_by_prof = {r["profile"]: r for r in stage3_payload["loss_rate_recovery_sweep_strict"]}
            idemp_by_prof = {r["profile"]: r for r in stage3_payload["loss_rate_recovery_sweep_idempotent"]}
            for prof_key, label in (
                ("loss_15pct", "idemp_vs_strict_loss15_completion"),
                ("loss_25pct", "idemp_vs_strict_loss25_completion"),
            ):
                sr = strict_by_prof[prof_key]
                ir = idemp_by_prof[prof_key]
                i_ok = int(ir["handshakes_completed"])
                i_n = int(ir["handshakes_total"])
                s_ok = int(sr["handshakes_completed"])
                s_n = int(sr["handshakes_total"])
                tests.append(
                    fisher_exact_two_sided(
                        i_ok,
                        i_n - i_ok,
                        s_ok,
                        s_n - s_ok,
                        comparison=label,
                        note=f"Stage 3 live UDP completion at {prof_key}",
                    )
                )

            # Pooled false PTO block counts across 0%-25% loss profiles
            s_blk = sum(int(r["server_retry_replays_blocked"]) for r in stage3_payload["loss_rate_recovery_sweep_strict"])
            s_tot = sum(int(r["handshakes_total"]) for r in stage3_payload["loss_rate_recovery_sweep_strict"])
            i_blk = sum(int(r["server_retry_replays_blocked"]) for r in stage3_payload["loss_rate_recovery_sweep_idempotent"])
            i_tot = sum(int(r["handshakes_total"]) for r in stage3_payload["loss_rate_recovery_sweep_idempotent"])
            tests.append(
                fisher_exact_two_sided(
                    s_blk,
                    max(0, s_tot - s_blk),
                    i_blk,
                    max(0, i_tot - i_blk),
                    comparison="strict_vs_idemp_pooled_false_pto_blocks",
                    note="Pooled Stage 3 false PTO Retry blocks across 0%-25% loss (192 HS/policy)",
                )
            )

            dist_max = max(
                int(r["flood_per_prefix"]) for r in stage3_payload["rate_limit_evaluation"]["distributed_prefix_flood"]
            )
            dist_rows = {
                r["policy"]: r
                for r in stage3_payload["rate_limit_evaluation"]["distributed_prefix_flood"]
                if int(r["flood_per_prefix"]) == dist_max
            }
            no_rl = dist_rows["retry_no_rl"]
            yes_rl = dist_rows["retry_plus_amp_rl"]
            tests.append(
                fisher_exact_two_sided(
                    int(yes_rl["rate_limit_drops"]),
                    int(yes_rl["total_attack_packets"]) - int(yes_rl["rate_limit_drops"]),
                    int(no_rl["rate_limit_drops"]),
                    int(no_rl["total_attack_packets"]) - int(no_rl["rate_limit_drops"]),
                    comparison="amp_rl_vs_no_rl_dist4k_drop_rate",
                    note="Stage 3 4,000-pkt distributed valid-key flood drops",
                )
            )

        adjusted = holm_bonferroni_adjust(tests)
        return [asdict(item) for item in adjusted]

    @staticmethod
    def run_thread_contention_sweep(
        workers_list: Sequence[int] = (1, 2, 4, 8, 16),
        valid_flood_packets: int = 800,
        forged_flood_packets: int = 800,
        legit_handshakes: int = 160,
        unique_zero_rtt_tickets: int = 80,
        seed: int = 20261229,
    ) -> List[Dict[str, Any]]:
        """Measure shared-RLock/GIL throughput, tail amplification, and isolation across w=1..16."""
        rng = random.Random(seed)
        base_us = 1_766_950_000_000_000

        # Precompute attack packets deterministically so worker threads contend solely on the server
        valid_probes: List[Tuple[bytes, Tuple[str, int]]] = []
        for idx in range(valid_flood_packets):
            # Three RFC 5737 TEST-NET /24s + one RFC 2544 benchmark /24
            valid_nets = ("192.0.2", "198.51.100", "203.0.113", "198.18.0")
            pfx = f"{valid_nets[idx % 4]}.{(idx % 200) + 1}"
            pkt, _, _ = ProtectedInitialAttacker.craft_protected_initial(
                dcid=rng.randbytes(8),
                scid=rng.randbytes(8),
                suite="aes128_gcm",
                pad_to_min_len=1200,
            )
            valid_probes.append((pkt, (pfx, 30000 + (idx % 2000))))

        forged_probes: List[Tuple[bytes, Tuple[str, int]]] = []
        for idx in range(forged_flood_packets):
            # Distinct RFC 2544 benchmark /24 prefixes (198.18.10.0/24, 198.18.11.0/24)
            pfx = f"198.18.{10 + (idx % 2)}.{(idx % 200) + 1}"
            pkt = ProtectedInitialAttacker.craft_forged_aead_initial(
                dcid=rng.randbytes(8),
                scid=rng.randbytes(8),
                mode="flip_tag",
                suite="aes128_gcm",
                pad_to_min_len=1200,
            )
            forged_probes.append((pkt, (pfx, 40000 + (idx % 2000))))

        # Legitimate clients each occupy a distinct RFC 2544 /24 (198.19.<0..255>.10)
        legit_specs = [
            (rng.randbytes(8), rng.randbytes(8), (f"198.19.{idx % 250}.{(idx // 250) + 10}", 50000 + idx))
            for idx in range(legit_handshakes)
        ]

        zero_rtt_specs: List[Tuple[bytes, Tuple[str, int]]] = []
        for idx in range(unique_zero_rtt_tickets):
            ticket = QuicSpoofAndReplayAttacker.craft_zero_rtt_probe(
                dcid=rng.randbytes(8),
                scid=rng.randbytes(8),
                ticket_ts_us=base_us,
                early_data_nonce=rng.randbytes(16),
            )
            addr = (f"198.19.250.{(idx % 200) + 1}", 55000 + idx)
            # First copy (fresh) and second copy (replay)
            zero_rtt_specs.append((ticket, addr))
            zero_rtt_specs.append((ticket, addr))

        # Mix tasks deterministically across categories
        results: List[Dict[str, Any]] = []
        for policy, aead_first in (("aead_plus_amp_rl", True), ("retry_first_plus_rl", False)):
            for w in workers_list:
                cfg = QuicDefenseConfig(
                    profile_name=policy,
                    enforce_initial_aead_protection=True,
                    verify_initial_aead_before_retry=aead_first,
                    initial_cipher_suite="aes128_gcm",
                    token_aead_suite="aes256_gcm",
                    token_key_update_mode="csprng",
                    token_anti_replay_cache_size=65536,
                    token_anti_replay_mode="tuple_idempotent",
                    enable_amp_aware_rate_limit=True,
                    retry_prefix_rate_per_sec=20.0,
                    retry_prefix_burst=10.0,
                    retry_prefix_egress_bps=40_000.0,
                    retry_prefix_egress_burst_bytes=2_000.0,
                    retry_global_rate_per_sec=50_000.0,
                    retry_global_burst=5_000.0,
                    rate_limit_ipv4_prefix_len=24,
                    rate_limit_penalty_cap=4.0,
                )
                ep = QuicDefenseEndpoint(cfg)
                tasks: List[Tuple[str, Any]] = (
                    [("attack_valid", x) for x in valid_probes]
                    + [("attack_forged", x) for x in forged_probes]
                    + [("legit", x) for x in legit_specs]
                    + [("zero_rtt", x) for x in zero_rtt_specs]
                )
                task_rng = random.Random(seed + w)
                task_rng.shuffle(tasks)

                lock = threading.Lock()
                latencies_us: List[float] = []
                attack_out_bytes = 0
                attack_in_bytes = 0
                legit_completed = 0
                total_ops = 0

                def _run_task(item: Tuple[str, Any]) -> Tuple[List[float], int, int, int, int]:
                    kind, payload = item
                    local_lats: List[float] = []
                    local_out = 0
                    local_in = 0
                    local_ok = 0
                    local_cnt = 0
                    if kind in ("attack_valid", "attack_forged"):
                        pkt, addr = payload
                        v = ep.process_datagram(pkt, addr, now_us=base_us)
                        local_lats.append(v.latency_us)
                        local_in += v.inbound_bytes
                        local_out += v.outbound_bytes
                        local_cnt += 1
                    elif kind == "legit":
                        odcid, cscid, addr = payload
                        init1, _, _ = ProtectedInitialAttacker.craft_protected_initial(
                            dcid=odcid, scid=cscid, suite="aes128_gcm", pad_to_min_len=1200
                        )
                        v1 = ep.process_datagram(init1, addr, now_us=base_us)
                        local_lats.append(v1.latency_us)
                        local_cnt += 1
                        if v1.action == DefenseAction.ISSUE_RETRY and v1.response_bytes:
                            rp = QuicWireCodec.decode(v1.response_bytes)
                            init2, _, _ = ProtectedInitialAttacker.craft_protected_initial(
                                dcid=rp.scid,
                                scid=cscid,
                                token=rp.token,
                                packet_number=1,
                                suite="aes128_gcm",
                                pad_to_min_len=1200,
                            )
                            v2 = ep.process_datagram(init2, addr, now_us=base_us)
                            local_lats.append(v2.latency_us)
                            local_cnt += 1
                            if v2.accepted and v2.action == DefenseAction.ACCEPT_HANDSHAKE:
                                local_ok = 1
                    elif kind == "zero_rtt":
                        pkt, addr = payload
                        v = ep.process_datagram(pkt, addr, now_us=base_us)
                        local_lats.append(v.latency_us)
                        local_cnt += 1
                    return local_lats, local_in, local_out, local_ok, local_cnt

                t_wall0 = time.perf_counter_ns()
                if w == 1:
                    for item in tasks:
                        ll, li, lo, lok, lcnt = _run_task(item)
                        latencies_us.extend(ll)
                        attack_in_bytes += li
                        attack_out_bytes += lo
                        legit_completed += lok
                        total_ops += lcnt
                else:
                    with ThreadPoolExecutor(max_workers=w) as ex:
                        for ll, li, lo, lok, lcnt in ex.map(_run_task, tasks):
                            with lock:
                                latencies_us.extend(ll)
                                attack_in_bytes += li
                                attack_out_bytes += lo
                                legit_completed += lok
                                total_ops += lcnt
                wall_ms = (time.perf_counter_ns() - t_wall0) / 1_000_000.0
                latencies_us.sort()
                p50 = linear_percentile(latencies_us, 50.0)
                p95 = linear_percentile(latencies_us, 95.0)
                p99 = linear_percentile(latencies_us, 99.0)
                mean_us = sum(latencies_us) / len(latencies_us) if latencies_us else 0.0
                dps = (total_ops / (wall_ms / 1000.0)) if wall_ms > 0.0 else 0.0
                amp = (attack_out_bytes / attack_in_bytes) if attack_in_bytes > 0 else 0.0

                pt = ThreadContentionPoint(
                    policy=policy,
                    workers=w,
                    total_datagrams=total_ops,
                    attack_datagrams=valid_flood_packets + forged_flood_packets,
                    legit_handshakes=legit_handshakes,
                    wall_ms=round(wall_ms, 2),
                    throughput_dps=round(dps, 1),
                    mean_us=round(mean_us, 3),
                    p50_us=round(p50, 3),
                    p95_us=round(p95, 3),
                    p99_us=round(p99, 3),
                    tail_ratio_p99_p50=round((p99 / p50) if p50 > 0 else 0.0, 3),
                    forged_aead_dropped=int(ep.stats["initial_aead_failed"]),
                    rate_limit_dropped=int(ep.stats["rate_limit_drops"]),
                    legit_completed=legit_completed,
                    zero_rtt_accepted=int(ep.stats["zero_rtt_accepted"]),
                    zero_rtt_replays_blocked=int(ep.stats["zero_rtt_replays_blocked"]),
                    attack_out_bytes=attack_out_bytes,
                    attack_amp_factor=round(amp, 5),
                )
                results.append(asdict(pt))
        return results

    @staticmethod
    def run_concurrent_token_race(num_threads: int = 16) -> Dict[str, Any]:
        """Synchronize num_threads on a Barrier submitting the same valid Retry token concurrently."""
        base_us = 1_766_960_000_000_000
        outcomes: Dict[str, Dict[str, Any]] = {}
        for mode in ("strict_single_use", "tuple_idempotent"):
            cfg = QuicDefenseConfig(
                profile_name=f"race_{mode}",
                enforce_initial_aead_protection=True,
                verify_initial_aead_before_retry=True,
                token_key_update_mode="csprng",
                token_anti_replay_cache_size=4096,
                token_anti_replay_mode=mode,
                enable_amp_aware_rate_limit=False,
            )
            ep = QuicDefenseEndpoint(cfg)
            addr = ("198.19.20.5", 45678)
            odcid, cscid = os.urandom(8), os.urandom(8)
            init1, _, _ = ProtectedInitialAttacker.craft_protected_initial(
                dcid=odcid, scid=cscid, suite="aes128_gcm", pad_to_min_len=1200
            )
            v1 = ep.process_datagram(init1, addr, now_us=base_us)
            rp = QuicWireCodec.decode(v1.response_bytes)
            init2, _, _ = ProtectedInitialAttacker.craft_protected_initial(
                dcid=rp.scid, scid=cscid, token=rp.token, packet_number=1, suite="aes128_gcm", pad_to_min_len=1200
            )

            barrier = threading.Barrier(num_threads)
            accepted_list: List[bool] = []
            reasons: List[str] = []
            rlock = threading.Lock()

            def _worker() -> None:
                barrier.wait()
                v = ep.process_datagram(init2, addr, now_us=base_us)
                with rlock:
                    accepted_list.append(v.accepted)
                    reasons.append(v.reason)

            threads = [threading.Thread(target=_worker) for _ in range(num_threads)]
            for th in threads:
                th.start()
            for th in threads:
                th.join()

            # Cross-port concurrent hijack attempt using same token & PN
            cross_port_addr = ("198.19.20.5", 45679)
            cross_v = ep.process_datagram(init2, cross_port_addr, now_us=base_us)

            outcomes[mode] = {
                "threads": num_threads,
                "same_tuple_accepted": sum(1 for ok in accepted_list if ok),
                "same_tuple_blocked": sum(1 for ok in accepted_list if not ok),
                "cross_port_accepted": int(cross_v.accepted),
                "cross_port_reason": cross_v.reason,
            }
        return outcomes


__all__ = [
    "QuicDispersionAndScalingAnalyzer",
    "bootstrap_ci95",
    "fisher_exact_two_sided",
    "holm_bonferroni_adjust",
    "linear_percentile",
    "mann_whitney_u_test",
    "student_t_crit_95",
    "summarize_trials",
]
