"""Stage 2 empirical benchmark suite for QUIC-Retry-Amplification-Shield.

Saves raw executed telemetry (plus host environment metadata) to data/stage2_results.json.
"""

from __future__ import annotations

import datetime
import json
import os
import platform
import sys

import cryptography

from quic_retry_amplification_shield.models import TransportMode
from quic_retry_amplification_shield.red_engine import QuicStage2Evaluator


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
    out_path = os.path.join(data_dir, "stage2_results.json")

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

    print("=" * 76)
    print(" QUIC-Retry-Amplification-Shield Stage 2 Empirical Benchmarks")
    print(f" Host: Linux {env['kernel']} | {env['cpu_model']} ({env['cpu_count']} vCPU) | Python {env['python_version']}")
    print("=" * 76)

    print("\n[1] RFC 9001 Full AEAD + Header Protection Microbenchmarks (3,000 iterations/op)")
    micro = QuicStage2Evaluator.run_packet_protection_microbenchmarks(iterations=3000)
    for suite, ops in micro.items():
        print(f"  -- Suite: {suite} --")
        for op, m in ops.items():
            print(
                f"    {op:28s} | mean={m['mean_us']:6.2f} us | p50={m['p50_us']:6.2f} us "
                f"| p99={m['p99_us']:6.2f} us | {m['ops_per_sec']:9.1f} ops/s | {m['mib_per_sec']:6.2f} MiB/s"
            )

    print("\n[2] Initial AEAD vs Retry Ordering Ablation (100x50B + 200x1200B valid + 200x1200B forged + 40 legit)")
    ablation = QuicStage2Evaluator.run_aead_retry_ordering_ablation(
        valid_flood=200, forged_aead_flood=200, undersized_flood=100, legit_clients=40
    )
    for name, m in ablation.items():
        print(
            f"  {name:26s} | out={m['flood_out_bytes']:7d} B | total={m['total_amp_factor']:.4f}x "
            f"(under={m['undersized_amp_factor']:.2f}x, valid={m['valid_key_amp_factor']:.4f}x, forged={m['forged_aead_amp_factor']:.4f}x) "
            f"| legit={m['legit_completed']}/{m['legit_total']} | forged_lat={m['forged_flood_mean_us']:.2f} us"
        )

    print("\n[3] Multi-Client Isolated Socket Stress (127.0.0.1 UDP & AF_UNIX SOCK_DGRAM)")
    stress = QuicStage2Evaluator.run_multi_client_socket_stress(
        client_counts=(1, 4, 8, 16),
        handshakes_per_client=4,
        attack_packets_per_worker=20,
        modes=(TransportMode.LOOPBACK_UDP, TransportMode.AF_UNIX_DGRAM),
    )
    for mode_name, rows in stress.items():
        print(f"  -- Transport: {mode_name} --")
        for r in rows:
            print(
                f"    clients={r['clients']:2d} | hs={r['handshakes_completed']:2d}/{r['handshakes_total']:2d} "
                f"({r['completion_pct']:6.2f}%) | {r['handshakes_per_sec']:6.1f} hs/s "
                f"| p50={r['p50_hs_ms']:5.2f} ms | p99={r['p99_hs_ms']:5.2f} ms "
                f"| atk_amp={r['attack_amp_factor']:.4f}x | aead_fail={r['server_aead_failed']}"
            )

    print("\n[4] Stochastic Jitter, Loss, Reordering & Duplication Sweep (8 clients x 4 handshakes)")
    jitter = QuicStage2Evaluator.run_jitter_loss_reorder_sweep(
        num_clients=8, handshakes_per_client=4, max_pto_retries=6
    )
    for r in jitter:
        ps = r["proxy_stats"]
        print(
            f"  {r['profile']:16s} | hs={r['handshakes_completed']:2d}/{r['handshakes_total']:2d} ({r['completion_pct']:6.2f}%) "
            f"| p50={r['p50_hs_ms']:6.2f} ms | p99={r['p99_hs_ms']:6.2f} ms "
            f"| pto/hs={r['mean_pto_per_handshake']:.2f} "
            f"| drop={ps['dropped_packets']} reorder={ps['reordered_packets']} dup={ps['duplicated_packets']}"
        )

    payload = {
        "stage": 2,
        "environment": env,
        "packet_protection_microbenchmarks": micro,
        "aead_retry_ordering_ablation": ablation,
        "multi_client_socket_stress": stress,
        "jitter_loss_reorder_sweep": jitter,
    }
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
        f.write("\n")
    print(f"\nSaved raw telemetry -> {out_path}")


if __name__ == "__main__":
    main()
