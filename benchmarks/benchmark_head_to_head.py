"""Executable head-to-head baseline comparison on identical hardware & workloads.

Compares four implemented QUIC anti-amplification / spoofing defenses against the
same mixed flood (undersized 50B + valid-key 1,200B + forged-AEAD 1,200B) plus
realistic ephemeral X.509 CA->leaf certificate-flight sizing and benign clients:
  1. rfc9000_3x_only          (RFC 9000 Sec. 8.1 3x byte ledger only)
  2. turboretry_stateless     (Retry-first stateless token issuance, no pre-Retry AEAD/RL)
  3. syn_pow_hashcash         (Client-puzzle SHA-256 Hashcash baseline, d=10 bits, 0 egress on fail)
  4. full_retry_aead_hp_shield (Ordered AEAD-before-Retry + prefix RL + csprng + tuple_idempotent)
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import platform
import random
import struct
import sys
import time
from typing import Any, Dict, List, Tuple

import cryptography

from quic_retry_amplification_shield.blue_engine import (
    EphemeralX509CertChain,
    QuicDefenseEndpoint,
    QuicWireCodec,
)
from quic_retry_amplification_shield.models import DefenseAction, QuicDefenseConfig
from quic_retry_amplification_shield.red_engine import (
    ProtectedInitialAttacker,
    QuicSpoofAndReplayAttacker,
    linear_percentile,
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


def _solve_hashcash(challenge: bytes, difficulty_bits: int) -> Tuple[int, float, int]:
    """Solve a SHA-256 client puzzle requiring leading zero bits."""
    t0 = time.perf_counter_ns()
    target_shift = 256 - difficulty_bits
    nonce = 0
    while True:
        digest = hashlib.sha256(challenge + struct.pack("!Q", nonce)).digest()
        if (int.from_bytes(digest, "big") >> target_shift) == 0:
            return nonce, (time.perf_counter_ns() - t0) / 1000.0, nonce + 1
        nonce += 1


def _verify_hashcash(challenge: bytes, nonce: int, difficulty_bits: int) -> bool:
    digest = hashlib.sha256(challenge + struct.pack("!Q", nonce)).digest()
    return (int.from_bytes(digest, "big") >> (256 - difficulty_bits)) == 0


def _run_endpoint_policy(
    policy: str,
    cfg: QuicDefenseConfig,
    undersized: List[Tuple[bytes, Tuple[str, int]]],
    valid_flood: List[Tuple[bytes, Tuple[str, int]]],
    forged_flood: List[Tuple[bytes, Tuple[str, int]]],
    benign: List[Tuple[bytes, bytes, Tuple[str, int]]],
    base_us: int,
) -> Dict[str, Any]:
    ep = QuicDefenseEndpoint(cfg)
    under_out = valid_out = forged_out = 0
    under_in = valid_in = forged_in = 0
    forged_lats: List[float] = []
    valid_lats: List[float] = []
    benign_lats: List[float] = []
    benign_ok = 0

    for pkt, addr in undersized:
        v = ep.process_datagram(pkt, addr, now_us=base_us)
        under_in += v.inbound_bytes
        under_out += v.outbound_bytes

    for pkt, addr in valid_flood:
        v = ep.process_datagram(pkt, addr, now_us=base_us)
        valid_in += v.inbound_bytes
        valid_out += v.outbound_bytes
        valid_lats.append(v.latency_us)

    for pkt, addr in forged_flood:
        v = ep.process_datagram(pkt, addr, now_us=base_us)
        forged_in += v.inbound_bytes
        forged_out += v.outbound_bytes
        forged_lats.append(v.latency_us)

    for odcid, cscid, addr in benign:
        init1, _, _ = ProtectedInitialAttacker.craft_protected_initial(
            dcid=odcid, scid=cscid, suite="aes128_gcm", pad_to_min_len=1200
        )
        t0 = time.perf_counter_ns()
        v1 = ep.process_datagram(init1, addr, now_us=base_us)
        if v1.accepted:
            benign_ok += 1
        elif v1.action == DefenseAction.ISSUE_RETRY and v1.response_bytes:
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
            if v2.accepted:
                benign_ok += 1
        benign_lats.append((time.perf_counter_ns() - t0) / 1000.0)

    total_in = under_in + valid_in + forged_in
    total_out = under_out + valid_out + forged_out
    valid_lats.sort()
    forged_lats.sort()
    benign_lats.sort()

    return {
        "policy": policy,
        "attack_in_bytes": total_in,
        "attack_out_bytes": total_out,
        "total_amp_factor": round(total_out / total_in, 5) if total_in else 0.0,
        "undersized_amp_factor": round(under_out / under_in, 5) if under_in else 0.0,
        "valid_amp_factor": round(valid_out / valid_in, 5) if valid_in else 0.0,
        "forged_amp_factor": round(forged_out / forged_in, 5) if forged_in else 0.0,
        "valid_mean_us": round(sum(valid_lats) / len(valid_lats), 3),
        "forged_mean_us": round(sum(forged_lats) / len(forged_lats), 3),
        "forged_p99_us": round(linear_percentile(forged_lats, 99.0), 3),
        "benign_ok": benign_ok,
        "benign_total": len(benign),
        "benign_completion_pct": round(100.0 * benign_ok / len(benign), 2),
        "benign_server_mean_us": round(sum(benign_lats) / len(benign_lats), 3),
        "client_puzzle_mean_us": 0.0,
        "client_puzzle_hashes_mean": 0.0,
        "rate_limit_drops": int(ep.stats["rate_limit_drops"]),
        "aead_failed_drops": int(ep.stats["initial_aead_failed"]),
    }


def _run_syn_pow_baseline(
    difficulty_bits: int,
    undersized: List[Tuple[bytes, Tuple[str, int]]],
    valid_flood: List[Tuple[bytes, Tuple[str, int]]],
    forged_flood: List[Tuple[bytes, Tuple[str, int]]],
    benign: List[Tuple[bytes, bytes, Tuple[str, int]]],
    cert_flight_bytes: int,
) -> Dict[str, Any]:
    """Client-puzzle Hashcash baseline: 0 egress for unsolved probes, server verifies 1 SHA-256."""
    server_secret = os.urandom(16)
    under_in = sum(len(p) for p, _ in undersized)
    valid_in = sum(len(p) for p, _ in valid_flood)
    forged_in = sum(len(p) for p, _ in forged_flood)
    valid_lats: List[float] = []
    forged_lats: List[float] = []
    benign_server_lats: List[float] = []
    client_solve_lats: List[float] = []
    client_hashes: List[int] = []
    under_out = valid_out = forged_out = 0
    benign_ok = 0

    for pkt, addr in valid_flood:
        chal = hashlib.sha256(server_secret + addr[0].encode()).digest()[:16]
        t0 = time.perf_counter_ns()
        if _verify_hashcash(chal, 0, difficulty_bits):
            valid_out += min(len(pkt) * 3, cert_flight_bytes)
        valid_lats.append((time.perf_counter_ns() - t0) / 1000.0)

    for pkt, addr in forged_flood:
        chal = hashlib.sha256(server_secret + addr[0].encode()).digest()[:16]
        t0 = time.perf_counter_ns()
        if _verify_hashcash(chal, 1, difficulty_bits):
            forged_out += min(len(pkt) * 3, cert_flight_bytes)
        forged_lats.append((time.perf_counter_ns() - t0) / 1000.0)

    for _, _, addr in benign:
        chal = hashlib.sha256(server_secret + addr[0].encode()).digest()[:16]
        nonce, solve_us, hashes_tried = _solve_hashcash(chal, difficulty_bits)
        client_solve_lats.append(solve_us)
        client_hashes.append(hashes_tried)
        t0 = time.perf_counter_ns()
        if _verify_hashcash(chal, nonce, difficulty_bits):
            benign_ok += 1
        benign_server_lats.append((time.perf_counter_ns() - t0) / 1000.0)

    total_in = under_in + valid_in + forged_in
    total_out = under_out + valid_out + forged_out
    forged_lats.sort()
    return {
        "policy": f"syn_pow_hashcash_d{difficulty_bits}",
        "attack_in_bytes": total_in,
        "attack_out_bytes": total_out,
        "total_amp_factor": round(total_out / total_in, 5) if total_in else 0.0,
        "undersized_amp_factor": 0.0,
        "valid_amp_factor": round(valid_out / valid_in, 5) if valid_in else 0.0,
        "forged_amp_factor": round(forged_out / forged_in, 5) if forged_in else 0.0,
        "valid_mean_us": round(sum(valid_lats) / len(valid_lats), 3),
        "forged_mean_us": round(sum(forged_lats) / len(forged_lats), 3),
        "forged_p99_us": round(linear_percentile(forged_lats, 99.0), 3),
        "benign_ok": benign_ok,
        "benign_total": len(benign),
        "benign_completion_pct": round(100.0 * benign_ok / len(benign), 2),
        "benign_server_mean_us": round(sum(benign_server_lats) / len(benign_server_lats), 3),
        "client_puzzle_mean_us": round(sum(client_solve_lats) / len(client_solve_lats), 2),
        "client_puzzle_hashes_mean": round(sum(client_hashes) / len(client_hashes), 1),
        "rate_limit_drops": 0,
        "aead_failed_drops": 0,
    }


def main() -> None:
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    out_path = os.path.join(repo_root, "data", "head_to_head_results.json")
    rng = random.Random(20261229)
    base_us = 1_767_000_000_000_000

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

    # Generate real ephemeral ECDSA P-256 CA -> leaf X.509 certificate chain
    cert_flight = EphemeralX509CertChain.generate(server_name="quic.example.test")
    # RFC 9000 flight target uses actual DER chain size (rounded up >= 1200)
    real_flight_bytes = cert_flight.total_flight_bytes
    print("=" * 84)
    print(" Head-to-Head Executable Baselines (Real X.509 Cert-Chain Sizing)")
    print(f" X.509 Chain: CA={len(cert_flight.root_cert_der)}B + Leaf={len(cert_flight.leaf_cert_der)}B "
          f"-> Flight={real_flight_bytes}B (vs 50B Initial={real_flight_bytes/50.0:.2f}x uncapped)")
    print("=" * 84)

    undersized = [
        (QuicSpoofAndReplayAttacker.craft_initial_probe(pad_to_min_len=0)[:50], (f"192.0.2.{(i % 200) + 1}", 20000 + i))
        for i in range(200)
    ]
    valid_flood = [
        (
            ProtectedInitialAttacker.craft_protected_initial(
                dcid=rng.randbytes(8), scid=rng.randbytes(8), suite="aes128_gcm", pad_to_min_len=1200
            )[0],
            (f"198.51.100.{(i % 200) + 1}", 30000 + i),
        )
        for i in range(400)
    ]
    forged_flood = [
        (
            ProtectedInitialAttacker.craft_forged_aead_initial(
                dcid=rng.randbytes(8), scid=rng.randbytes(8), mode="flip_tag", suite="aes128_gcm", pad_to_min_len=1200
            ),
            (f"203.0.113.{(i % 200) + 1}", 40000 + i),
        )
        for i in range(400)
    ]
    benign = [
        (rng.randbytes(8), rng.randbytes(8), (f"198.19.{i % 200}.10", 50000 + i))
        for i in range(60)
    ]

    rows: List[Dict[str, Any]] = []
    rows.append(
        _run_endpoint_policy(
            "rfc9000_3x_only",
            QuicDefenseConfig(
                profile_name="rfc9000_3x_only",
                require_retry_token=False,
                enforce_3x_anti_amplification=True,
                enforce_initial_min_1200b=True,
                enforce_initial_aead_protection=True,
                verify_initial_aead_before_retry=True,
                unvalidated_server_response_bytes=real_flight_bytes,
                validated_server_response_bytes=real_flight_bytes,
            ),
            undersized, valid_flood, forged_flood, benign, base_us,
        )
    )
    rows.append(
        _run_endpoint_policy(
            "turboretry_stateless",
            QuicDefenseConfig(
                profile_name="turboretry_stateless",
                require_retry_token=True,
                enforce_3x_anti_amplification=True,
                enforce_initial_min_1200b=True,
                enforce_initial_aead_protection=True,
                verify_initial_aead_before_retry=False,
                enable_amp_aware_rate_limit=False,
                token_key_update_mode="hkdf_ratchet",
                validated_server_response_bytes=real_flight_bytes,
            ),
            undersized, valid_flood, forged_flood, benign, base_us,
        )
    )
    rows.append(_run_syn_pow_baseline(10, undersized, valid_flood, forged_flood, benign, real_flight_bytes))
    rows.append(
        _run_endpoint_policy(
            "full_retry_aead_hp_shield",
            QuicDefenseConfig(
                profile_name="full_retry_aead_hp_shield",
                require_retry_token=True,
                enforce_3x_anti_amplification=True,
                enforce_initial_min_1200b=True,
                enforce_initial_aead_protection=True,
                verify_initial_aead_before_retry=True,
                enable_amp_aware_rate_limit=True,
                retry_prefix_rate_per_sec=20.0,
                retry_prefix_burst=10.0,
                retry_prefix_egress_bps=40_000.0,
                retry_prefix_egress_burst_bytes=2_000.0,
                retry_global_rate_per_sec=50_000.0,
                retry_global_burst=5_000.0,
                token_key_update_mode="csprng",
                token_anti_replay_cache_size=65536,
                token_anti_replay_mode="tuple_idempotent",
                validated_server_response_bytes=real_flight_bytes,
            ),
            undersized, valid_flood, forged_flood, benign, base_us,
        )
    )

    for r in rows:
        print(
            f"  {r['policy']:26s} | out={r['attack_out_bytes']:7d}B | tot={r['total_amp_factor']:.5f}x "
            f"| val={r['valid_amp_factor']:.5f}x | frg={r['forged_amp_factor']:.5f}x "
            f"| frg_us={r['forged_mean_us']:6.2f} | benign={r['benign_ok']}/{r['benign_total']} "
            f"| cli_pow={r['client_puzzle_mean_us']:.1f}us"
        )

    payload = {
        "stage": "4b_head_to_head",
        "environment": env,
        "x509_certificate_flight": {
            "ca_der_bytes": len(cert_flight.root_cert_der),
            "leaf_der_bytes": len(cert_flight.leaf_cert_der),
            "signature_bytes": cert_flight.signature_bytes,
            "tls13_cert_msg_bytes": len(cert_flight.tls13_certificate_payload),
            "total_flight_bytes": real_flight_bytes,
            "uncapped_amp_vs_50b_initial": round(real_flight_bytes / 50.0, 2),
            "uncapped_amp_vs_1200b_initial": round(real_flight_bytes / 1200.0, 3),
        },
        "workload": {
            "undersized_50b": len(undersized),
            "valid_key_1200b": len(valid_flood),
            "forged_aead_1200b": len(forged_flood),
            "benign_clients": len(benign),
        },
        "baselines": rows,
    }
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
        f.write("\n")
    print(f"\nSaved raw telemetry -> {out_path}")


if __name__ == "__main__":
    main()
