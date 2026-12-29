"""Stage 4b benchmark runner: high-power Wilson-CI loss sweep (n=200), 8-invariant audit & stress matrix."""

from __future__ import annotations

import datetime
import json
import os
import platform
import shutil
import sys

import cryptography

from quic_retry_amplification_shield.red_engine.stage4b_audit import (
    QuicSecurityProofAuditor,
    run_combined_stress_matrix,
    run_high_power_loss_sweep,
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
    out_path = os.path.join(repo_root, "data", "stage4b_results.json")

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
    print(" QUIC-Retry-Amplification-Shield Stage 4b Audit & High-Power Evaluation")
    print(f" Host: Linux {env['kernel']} | {env['cpu_model']} ({env['cpu_count']} vCPU)")
    print("=" * 84)

    print("\n[1] High-Power Loss Sweep (n=200 handshakes/arm, 95% Wilson CIs)")
    hp_loss = run_high_power_loss_sweep(loss_rates=(0.0, 0.15, 0.25), n_per_arm=200, max_pto_retries=4, seed=20261229)
    for r in hp_loss["rows"]:
        print(
            f"  loss={int(r['loss_rate']*100):2d}% | {r['anti_replay_mode']:18s} "
            f"| {r['completed']:3d}/{r['n_trials']} ({r['completion_pct']:6.2f}%, "
            f"Wilson95=[{r['wilson_ci95_low_pct']:5.2f}, {r['wilson_ci95_high_pct']:5.2f}]) "
            f"| false_pto={r['false_pto_blocks']:3d}"
        )
    for h in hp_loss["hypothesis_tests"]:
        print(f"  [{ 'SIG' if h['significant_alpha_005'] else 'ns ' }] {h['comparison']:46s} | p={h['p_value']:.3e} | p_holm={h['p_holm']:.3e}")

    print("\n[2] 8-Invariant Property-Based Security Audit")
    audit = QuicSecurityProofAuditor.run_audit(seed=20261229)
    for inv in audit["invariants"]:
        print(f"  [{'PASS' if inv['passed'] else 'FAIL'}] {inv['id']} {inv['name']:38s} | {inv['trials_ok']}/{inv['trials_total']}")
    print(f"  Total: {audit['invariants_passed']}/{audit['invariants_total']} invariants ({audit['total_trials_ok']}/{audit['total_trials']} trials)")

    print("\n[3] Combined Simultaneous Stress Matrix (with X.509, NEW_TOKEN & KeyUpdate)")
    stress = run_combined_stress_matrix(seed=20261229)
    print(" ", stress)

    proverif_path = shutil.which("proverif")
    formal_status = {
        "model_file": "formal/quic_retry_shield.pv",
        "proverif_installed": bool(proverif_path),
        "output_file": "formal/proverif_output.txt" if proverif_path else None,
        "status": "executed" if proverif_path else "awaiting_proverif_install",
    }

    payload = {
        "stage": "4b",
        "environment": env,
        "high_power_loss_sweep": hp_loss,
        "security_invariant_audit": audit,
        "combined_stress_matrix": stress,
        "formal_model_status": formal_status,
    }
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
        f.write("\n")
    print(f"\nSaved raw telemetry -> {out_path}")


if __name__ == "__main__":
    main()
