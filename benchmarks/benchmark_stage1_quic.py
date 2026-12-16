"""Stage 1 empirical benchmark suite for QUIC-Retry-Amplification-Shield."""

from __future__ import annotations

import json

from quic_retry_amplification_shield.red_engine.quic_adversary import QuicStage1Evaluator


def main() -> None:
    print("=" * 72)
    print(" QUIC-Retry-Amplification-Shield Stage 1 Empirical Benchmarks")
    print("=" * 72)

    micro = QuicStage1Evaluator.run_crypto_and_codec_microbenchmarks(iterations=5000)
    print("\n[1] RFC 9000/9001 Wire & Crypto Microbenchmarks (5,000 iterations)")
    for op, m in micro.items():
        print(
            f"  {op:30s} | mean={m['mean_us']:6.2f} us | p50={m['p50_us']:6.2f} us "
            f"| p99={m['p99_us']:6.2f} us | {m['ops_per_sec']:10.1f} ops/s"
        )

    amp = QuicStage1Evaluator.run_amplification_flood_evaluation(
        undersized_probes=200, padded_probes=200, legit_clients=40
    )
    print("\n[2] Spoofed-IP QUIC Initial Amplification Flood (200x64B + 200x1200B + 40 Legit)")
    for profile, m in amp.items():
        print(
            f"  {profile:24s} | in={m['flood_in_bytes']:7d} B | out={m['flood_out_bytes']:7d} B "
            f"| total={m['amplification_factor']:6.3f}x (under={m['undersized_amp_factor']:5.2f}x, pad={m['padded_amp_factor']:5.3f}x) "
            f"| legit={m['legit_completed']}/{m['legit_total']} "
            f"| eval={m['mean_eval_us']:5.2f} us (p99={m['p99_eval_us']:5.2f} us)"
        )

    z_mig = QuicStage1Evaluator.run_zero_rtt_and_migration_evaluation(
        unique_tickets=100, replays_per_ticket=5, migration_hijack_probes=100, legit_migrations=50
    )
    print("\n[3] 0-RTT Strike-Register Replay & Connection-Migration Hijack Evaluation")
    print(
        f"  0-RTT Fresh Accepted   : {z_mig['zero_rtt_fresh_accepted']}/{z_mig['zero_rtt_fresh_total']} "
        f"| Replays Blocked: {z_mig['zero_rtt_replays_blocked']}/{z_mig['zero_rtt_replays_total']} "
        f"| mean={z_mig['zero_rtt_mean_us']:.2f} us (p99={z_mig['zero_rtt_p99_us']:.2f} us)"
    )
    print(
        f"  Migration Hijack Block : {z_mig['migration_hijacks_blocked']}/{z_mig['migration_hijacks_total']} "
        f"| Legit Migrations: {z_mig['legit_migrations_completed']}/{z_mig['legit_migrations_total']}"
    )

    loop = QuicStage1Evaluator.run_isolated_loopback_udp_evaluation(
        flood_packets=100, legit_handshakes=25, replay_probes=50
    )
    print("\n[4] Live Isolated 127.0.0.1/127.0.0.2 Kernel UDP Socket Evaluation")
    print(
        f"  Loopback Flood Amp     : {loop['loopback_amp_factor']:.4f}x "
        f"({loop['loopback_flood_out_bytes']}/{loop['loopback_flood_in_bytes']} B in {loop['loopback_flood_ms']:.1f} ms)"
    )
    print(
        f"  Loopback Retry Handsh. : {loop['loopback_handshakes_ok']}/{loop['loopback_handshakes_total']} "
        f"| Live 0-RTT Fresh={loop['live_zero_rtt_fresh_ok']} "
        f"| Live Replays Blocked={loop['live_zero_rtt_replays_blocked']}/{loop['live_zero_rtt_replays_total']}"
    )

    summary = {
        "microbenchmarks": micro,
        "amplification": amp,
        "zero_rtt_and_migration": z_mig,
        "loopback": loop,
    }
    print("\nJSON_SUMMARY_START")
    print(json.dumps(summary, indent=2))
    print("JSON_SUMMARY_END")


if __name__ == "__main__":
    main()
