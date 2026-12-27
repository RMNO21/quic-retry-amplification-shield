"""Stage 3 empirical benchmark suite for QUIC-Retry-Amplification-Shield.

Saves raw executed telemetry (plus host environment metadata) to data/stage3_results.json.
"""

from __future__ import annotations

import datetime
import json
import os
import platform
import sys

import cryptography

from quic_retry_amplification_shield.red_engine import (
    LossReorderRecoverySweepEvaluator,
    RateLimitingEvaluationHarness,
    TokenRotationSweepEvaluator,
)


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
    out_path = os.path.join(data_dir, "stage3_results.json")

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

    print("=" * 78)
    print(" QUIC-Retry-Amplification-Shield Stage 3 Empirical Benchmarks")
    print(f" Host: Linux {env['kernel']} | {env['cpu_model']} ({env['cpu_count']} vCPU) | Python {env['python_version']}")
    print("=" * 78)

    print("\n[1] Key-Updating Stateless Retry Token Rotation Sweep (10 epochs, grace in {0,1,2})")
    rotation = TokenRotationSweepEvaluator.run_rotation_sweep(
        num_epochs=10,
        grace_values=(0, 1, 2),
        modes=("hkdf_ratchet", "csprng"),
        suites=("aes256_gcm", "chacha20_poly1305"),
    )
    for r in rotation["rotation_sweep"]:
        print(
            f"  {r['aead_suite']:17s} | {r['key_update_mode']:12s} | g={r['grace_epochs']} "
            f"| active={r['active_ok']}/{r['active_total']} | e1_ok={r['grace_e1_ok']}/{r['grace_e1_expected']} "
            f"| e1_drop={r['grace_e1_dropped_no_grace']} | evict_blk={r['evicted_blocked']}/{r['evicted_total']} "
            f"| iss={r['issue_mean_us']:.2f}us | ver={r['verify_mean_us']:.2f}us | rot={r['rotate_mean_us']:.2f}us"
        )
    print("  Compromise audit:", rotation["compromise_model_audit"])
    print("  Token-burn audit:", rotation["token_burn_dos_audit"])

    print("\n[2] Amplification-Aware Retry Rate Limiting (Distributed, Shared-NAT, Forged-AEAD & Live UDP)")
    rl = RateLimitingEvaluationHarness.run_rate_limit_evaluation(
        flood_per_prefix_levels=(50, 200, 500, 1000),
        attacker_prefixes=4,
        benign_clients=40,
    )
    print("  -- Distributed /24 Valid-Key Flood --")
    for r in rl["distributed_prefix_flood"]:
        print(
            f"    n/pfx={r['flood_per_prefix']:4d} | {r['policy']:18s} | out={r['attack_out_bytes']:7d} B "
            f"| amp={r['attack_amp_factor']:.5f}x | drop={r['drop_ratio_pct']:6.2f}% "
            f"| benign={r['benign_ok']}/{r['benign_total']} | mean={r['attack_mean_us']:5.2f}us | pen={r['max_penalty_seen']:.1f}x"
        )
    print("  -- Shared-NAT Collateral (same /24) --")
    for r in rl["shared_nat_collateral"]:
        print(
            f"    {r['policy']:21s} | pfx=/{r['prefix_len']} | out={r['attack_out_bytes']:6d} B "
            f"| amp={r['attack_amp_factor']:.5f}x | benign={r['benign_ok']}/{r['benign_total']} ({r['benign_completion_pct']:.1f}%)"
        )
    print("  -- Forged-AEAD 1,000-pkt Flood --")
    for r in rl["forged_aead_flood_rl"]:
        print(
            f"    {r['policy']:20s} | out={r['forged_out_bytes']:6d} B | amp={r['forged_amp_factor']:.5f}x "
            f"| rl_drop={r['rate_limit_drops']:3d} | aead_fail={r['aead_failed']:4d} "
            f"| mean={r['mean_us']:5.2f}us | pen={r['max_penalty_seen']:.1f}x"
        )
    print("  -- Live 127.0.0.1/127.0.0.2 UDP RL --", rl["live_loopback_udp_rl"])

    print("\n[3] Live Loss-Rate Recovery Sweep: strict_single_use vs tuple_idempotent (0%-25% loss, 8x4 HS)")
    loss_strict = LossReorderRecoverySweepEvaluator.run_loss_rate_sweep(
        loss_rates=(0.0, 0.05, 0.10, 0.15, 0.20, 0.25),
        num_clients=8,
        handshakes_per_client=4,
        max_pto_retries=6,
        anti_replay_mode="strict_single_use",
    )
    print("  -- strict_single_use --")
    for r in loss_strict:
        print(
            f"    {r['profile']:12s} | hs={r['handshakes_completed']:2d}/{r['handshakes_total']:2d} ({r['completion_pct']:6.2f}%) "
            f"| p50={r['p50_hs_ms']:6.2f} ms | p99={r['p99_hs_ms']:6.2f} ms "
            f"| pto/hs={r['mean_pto_per_handshake']:.2f} | 0rtt={r['server_zero_rtt_accepted']} | r_blk={r['server_retry_replays_blocked']}"
        )
    loss_idempotent = LossReorderRecoverySweepEvaluator.run_loss_rate_sweep(
        loss_rates=(0.0, 0.05, 0.10, 0.15, 0.20, 0.25),
        num_clients=8,
        handshakes_per_client=4,
        max_pto_retries=6,
        anti_replay_mode="tuple_idempotent",
    )
    print("  -- tuple_idempotent --")
    for r in loss_idempotent:
        print(
            f"    {r['profile']:12s} | hs={r['handshakes_completed']:2d}/{r['handshakes_total']:2d} ({r['completion_pct']:6.2f}%) "
            f"| p50={r['p50_hs_ms']:6.2f} ms | p99={r['p99_hs_ms']:6.2f} ms "
            f"| pto/hs={r['mean_pto_per_handshake']:.2f} | 0rtt={r['server_zero_rtt_accepted']} | r_blk={r['server_retry_replays_blocked']}"
        )

    print("\n[4] Live Reordering & Duplication Recovery Sweep (tuple_idempotent, 8 clients x 4 HS)")
    reord_sweep = LossReorderRecoverySweepEvaluator.run_reorder_dup_sweep(
        reorder_dup_pairs=((0.0, 0.0), (0.10, 0.05), (0.25, 0.10), (0.40, 0.15), (0.50, 0.20)),
        num_clients=8,
        handshakes_per_client=4,
        max_pto_retries=6,
        anti_replay_mode="tuple_idempotent",
    )
    for r in reord_sweep:
        ps = r["proxy_stats"]
        print(
            f"  {r['profile']:17s} | hs={r['handshakes_completed']:2d}/{r['handshakes_total']:2d} ({r['completion_pct']:6.2f}%) "
            f"| p50={r['p50_hs_ms']:6.2f} ms | p99={r['p99_hs_ms']:6.2f} ms "
            f"| pto/hs={r['mean_pto_per_handshake']:.2f} | reord={ps['reordered_packets']:2d} dup={ps['duplicated_packets']:2d} "
            f"| 0rtt={r['server_zero_rtt_accepted']} | r_blk={r['server_retry_replays_blocked']}"
        )

    print("\n[5] Mid-Flight Token Rotation Recovery (16 clients over 127.0.0.1/127.0.0.2 UDP)")
    midflight = LossReorderRecoverySweepEvaluator.run_midflight_rotation_recovery(
        num_clients=16, grace_values=(0, 1, 2)
    )
    for r in midflight:
        print(
            f"  grace={r['grace_epochs']} | survived={r['first_try_survived']:2d}/{r['clients']:2d} "
            f"({r['first_try_survival_pct']:6.2f}%) | grace_ok={r['grace_accepts']} | evicted_drops={r['evicted_epoch_drops']}"
        )

    payload = {
        "stage": 3,
        "environment": env,
        "token_rotation_sweep": rotation,
        "rate_limit_evaluation": rl,
        "loss_rate_recovery_sweep_strict": loss_strict,
        "loss_rate_recovery_sweep_idempotent": loss_idempotent,
        "reorder_dup_recovery_sweep": reord_sweep,
        "midflight_rotation_recovery": midflight,
    }
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
        f.write("\n")
    print(f"\nSaved raw telemetry -> {out_path}")


if __name__ == "__main__":
    main()
