"""Stage 4a empirical benchmark suite for QUIC-Retry-Amplification-Shield.

Executes 20-trial quantile dispersion (Student-t + percentile bootstrap 95% CIs),
tie-corrected Mann-Whitney U and two-sided Fisher's exact tests with Holm-Bonferroni
correction, multi-thread RLock/GIL contention scaling (w=1..16), and barrier-synchronized
concurrent Retry token replay races. Saves raw executed telemetry to data/stage4a_results.json.
"""

from __future__ import annotations

import datetime
import json
import os
import platform
import sys

import cryptography

from quic_retry_amplification_shield.red_engine import QuicDispersionAndScalingAnalyzer


def _detect_cpu_model() -> str:
    try:
        with open("/proc/cpuinfo", encoding="utf-8") as f:
            for line in f:
                if line.startswith("model name"):
                    return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or "unknown"


def main() -> None:
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    data_dir = os.path.join(repo_root, "data")
    os.makedirs(data_dir, exist_ok=True)
    stage3_path = os.path.join(data_dir, "stage3_results.json")
    out_path = os.path.join(data_dir, "stage4a_results.json")

    stage3_payload = None
    if os.path.exists(stage3_path):
        with open(stage3_path, encoding="utf-8") as f:
            stage3_payload = json.load(f)

    env = {
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "os": platform.system(),
        "kernel": platform.release(),
        "machine": platform.machine(),
        "cpu_model": _detect_cpu_model(),
        "cpu_count": os.cpu_count(),
        "python_version": sys.version.split()[0],
        "cryptography_version": cryptography.__version__,
    }

    print("=" * 84)
    print(" QUIC-Retry-Amplification-Shield Stage 4a Statistical & Contention Benchmarks")
    print(f" Host: Linux {env['kernel']} | {env['cpu_model']} ({env['cpu_count']} vCPU) | Python {env['python_version']}")
    print("=" * 84)

    print("\n[1] 20-Trial Quantile Dispersion (200 samples/trial, 50 warmup, 10k bootstrap)")
    dispersion = QuicDispersionAndScalingAnalyzer.run_20_trial_dispersion(
        trials=20,
        samples_per_trial=200,
        warmup_samples=50,
        seed=20261229,
        num_bootstrap=10_000,
    )
    for s in dispersion["summaries"]:
        print(
            f"  {s['operation']:26s} | {s['suite']:18s} | mean={s['mean_us']:6.2f} us "
            f"| boot95=[{s['ci95_boot_low_us']:5.2f}, {s['ci95_boot_high_us']:5.2f}] "
            f"| P50={s['p50_us']:5.2f} | P99={s['p99_us']:6.2f} | IQR={s['iqr_us']:4.2f} "
            f"| CV={s['cv']:.3f} | {s['throughput_ops_s']:9.1f} ops/s"
        )

    print("\n[2] Nonparametric Hypothesis Tests (Holm-Bonferroni Adjusted)")
    hyp_tests = QuicDispersionAndScalingAnalyzer.run_hypothesis_tests(
        dispersion_payload=dispersion,
        stage3_payload=stage3_payload,
    )
    for h in hyp_tests:
        sig = "SIG" if h["significant_alpha_005"] else "ns "
        print(
            f"  [{sig}] {h['test_name']:14s} | {h['comparison']:42s} "
            f"| stat={h['statistic']:9.3f} | p={h['p_value']:.3e} | p_holm={h['p_holm']:.3e} "
            f"| {h['effect_size_name']}={h['effect_size']}"
        )

    print("\n[3] Multi-Thread Shared-RLock/GIL Contention Sweep (w=1,2,4,8,16)")
    contention = QuicDispersionAndScalingAnalyzer.run_thread_contention_sweep(
        workers_list=(1, 2, 4, 8, 16),
        valid_flood_packets=800,
        forged_flood_packets=800,
        legit_handshakes=160,
        unique_zero_rtt_tickets=80,
        seed=20261229,
    )
    for c in contention:
        print(
            f"  {c['policy']:20s} | w={c['workers']:2d} | {c['throughput_dps']:8.1f} dps "
            f"| mean={c['mean_us']:6.2f} | P50={c['p50_us']:5.2f} | P99={c['p99_us']:6.2f} "
            f"| P99/P50={c['tail_ratio_p99_p50']:4.2f}x | legit={c['legit_completed']}/{c['legit_handshakes']} "
            f"| 0rtt={c['zero_rtt_accepted']}/{c['zero_rtt_replays_blocked']} "
            f"| aead_fail={c['forged_aead_dropped']} | rl_drop={c['rate_limit_dropped']} "
            f"| amp={c['attack_amp_factor']:.5f}x"
        )

    print("\n[4] Barrier-Synchronized Concurrent Retry Token Replay Race (16 threads)")
    race = QuicDispersionAndScalingAnalyzer.run_concurrent_token_race(num_threads=16)
    for mode, info in race.items():
        print(f"  {mode:18s} | {info}")

    payload = {
        "stage": "4a",
        "environment": env,
        "dispersion_20trial": dispersion,
        "hypothesis_tests": hyp_tests,
        "thread_contention_sweep": contention,
        "concurrent_token_race": race,
    }
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
        f.write("\n")
    print(f"\nSaved raw telemetry -> {out_path}")


if __name__ == "__main__":
    main()
