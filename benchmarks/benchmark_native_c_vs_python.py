"""Compare native C11/OpenSSL 3 hot-path primitives against CPython single-thread & 4-thread RLock."""

from __future__ import annotations

import datetime
import json
import os
import platform
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Dict, List, Tuple

import cryptography
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

from quic_retry_amplification_shield.blue_engine import (
    QuicWireCodec,
    derive_initial_keys_v1,
)
from quic_retry_amplification_shield.red_engine import linear_percentile, student_t_crit_95


def _detect_cpu_model() -> str:
    try:
        with open("/proc/cpuinfo", encoding="utf-8") as f:
            for line in f:
                if line.startswith("model name"):
                    return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or "unknown"


def _time_py(fn: Callable[[int], Any], trials: int, samples: int, warmup: int) -> Dict[str, Any]:
    for i in range(warmup):
        fn(i)
    all_s: List[float] = []
    t_means: List[float] = []
    c = warmup
    for _ in range(trials):
        ts = 0.0
        for _s in range(samples):
            t0 = time.perf_counter_ns()
            fn(c)
            dt = (time.perf_counter_ns() - t0) / 1000.0
            all_s.append(dt)
            ts += dt
            c += 1
        t_means.append(ts / samples)
    all_s.sort()
    mean = sum(all_s) / len(all_s)
    tm = sum(t_means) / len(t_means)
    tvar = sum((x - tm) ** 2 for x in t_means) / max(1, len(t_means) - 1)
    tstd = tvar ** 0.5
    hw = student_t_crit_95(len(t_means) - 1) * tstd / (len(t_means) ** 0.5)
    return {
        "trials": trials,
        "samples_per_trial": samples,
        "mean_us": round(mean, 4),
        "ci95_t_low_us": round(tm - hw, 4),
        "ci95_t_high_us": round(tm + hw, 4),
        "p50_us": round(linear_percentile(all_s, 50.0), 4),
        "p95_us": round(linear_percentile(all_s, 95.0), 4),
        "p99_us": round(linear_percentile(all_s, 99.0), 4),
        "throughput_ops_s": round(1_000_000.0 / mean, 1) if mean > 0 else 0.0,
    }


def _time_py_mt_rlock(fn: Callable[[int], Any], workers: int, total_ops: int) -> Dict[str, Any]:
    rlock = threading.RLock()

    def _run_chunk(idx: int) -> float:
        t0 = time.perf_counter_ns()
        with rlock:
            fn(idx)
        return (time.perf_counter_ns() - t0) / 1000.0

    t_wall0 = time.perf_counter_ns()
    with ThreadPoolExecutor(max_workers=workers) as ex:
        lats = list(ex.map(_run_chunk, range(total_ops)))
    wall_ms = (time.perf_counter_ns() - t_wall0) / 1_000_000.0
    lats.sort()
    mean = sum(lats) / len(lats)
    return {
        "workers": workers,
        "total_ops": total_ops,
        "wall_ms": round(wall_ms, 3),
        "mean_us": round(mean, 4),
        "p50_us": round(linear_percentile(lats, 50.0), 4),
        "p99_us": round(linear_percentile(lats, 99.0), 4),
        "throughput_ops_s": round(total_ops / (wall_ms / 1000.0), 1) if wall_ms > 0 else 0.0,
    }


def main() -> None:
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    c_src = os.path.join(repo_root, "native", "quic_crypto_bench.c")
    c_bin = os.path.join(repo_root, "native", "quic_crypto_bench")
    out_path = os.path.join(repo_root, "data", "native_c_vs_python.json")

    trials, samples, warmup = 20, 1000, 100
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
    print(" Native C11/OpenSSL 3 vs. CPython Single-Thread & 4-Thread RLock Benchmark")
    print(f" Host: Linux {env['kernel']} | {env['cpu_model']} ({env['cpu_count']} vCPU)")
    print("=" * 84)

    subprocess.run(
        ["gcc", "-O3", "-Wall", "-Wextra", "-std=c11", c_src, "-lcrypto", "-lm", "-o", c_bin],
        check=True,
    )
    proc = subprocess.run([c_bin, str(trials), str(samples), str(warmup)], check=True, capture_output=True, text=True)
    native_payload = json.loads(proc.stdout)

    key16 = b"\x42" * 16
    key32 = b"\x42" * 32
    aad = b"\xaa" * 32
    pt = b"\x55" * 1200
    nonce_base = b"\x11" * 11
    nonce_fixed = b"\x11" * 11 + b"\x77"
    dcid = bytes.fromhex("8394c8f03e515708")
    scid = b"\x01" * 8
    rscid = b"\x02" * 8
    retry_pkt = QuicWireCodec.encode_retry(scid, rscid, b"T" * 48, dcid)

    aes128 = AESGCM(key16)
    aes256 = AESGCM(key32)
    chacha = ChaCha20Poly1305(key32)
    ct128 = aes128.encrypt(nonce_fixed, pt, aad)
    ct256 = aes256.encrypt(nonce_fixed, pt, aad)
    ctcha = chacha.encrypt(nonce_fixed, pt, aad)

    ops: List[Tuple[str, str, Callable[[int], Any]]] = [
        ("aead_seal_1200b", "aes128_gcm", lambda i: aes128.encrypt(nonce_base + bytes([i & 0xFF]), pt, aad)),
        ("aead_open_1200b", "aes128_gcm", lambda _: aes128.decrypt(nonce_fixed, ct128, aad)),
        ("aead_seal_1200b", "aes256_gcm", lambda i: aes256.encrypt(nonce_base + bytes([i & 0xFF]), pt, aad)),
        ("aead_open_1200b", "aes256_gcm", lambda _: aes256.decrypt(nonce_fixed, ct256, aad)),
        ("aead_seal_1200b", "chacha20_poly1305", lambda i: chacha.encrypt(nonce_base + bytes([i & 0xFF]), pt, aad)),
        ("aead_open_1200b", "chacha20_poly1305", lambda _: chacha.decrypt(nonce_fixed, ctcha, aad)),
        ("retry_tag_verify", "aes128_gcm", lambda _: QuicWireCodec.verify_retry_integrity_tag(dcid, retry_pkt)),
        ("derive_initial_keys", "hkdf_sha256", lambda _: derive_initial_keys_v1(dcid, suite="aes128_gcm")),
    ]

    native_map = {(r["operation"], r["suite"]): r for r in native_payload["results"]}
    comparisons: List[Dict[str, Any]] = []
    for op_name, suite_name, fn in ops:
        py_st = _time_py(fn, trials=trials, samples=samples, warmup=warmup)
        py_mt4 = _time_py_mt_rlock(fn, workers=4, total_ops=4000)
        c_row = native_map[(op_name, suite_name)]
        speedup_vs_st = py_st["mean_us"] / c_row["mean_us"] if c_row["mean_us"] > 0 else 0.0
        speedup_vs_mt4 = (c_row["throughput_ops_s"] / py_mt4["throughput_ops_s"]) if py_mt4["throughput_ops_s"] > 0 else 0.0
        comparisons.append(
            {
                "operation": op_name,
                "suite": suite_name,
                "native_c_openssl": c_row,
                "cpython_single_thread": py_st,
                "cpython_4thread_rlock": py_mt4,
                "native_speedup_vs_py_st": round(speedup_vs_st, 2),
                "native_throughput_ratio_vs_py_mt4": round(speedup_vs_mt4, 2),
            }
        )
        print(
            f"  {op_name:20s} | {suite_name:18s} | C={c_row['mean_us']:6.3f} us "
            f"| PyST={py_st['mean_us']:6.3f} us ({speedup_vs_st:5.2f}x) "
            f"| PyMT4={py_mt4['throughput_ops_s']:9.1f} ops/s ({speedup_vs_mt4:5.2f}x)"
        )

    payload = {
        "stage": "4b_native",
        "environment": env,
        "openssl_version": native_payload["openssl_version"],
        "compiler": native_payload["compiler"],
        "payload_bytes": native_payload["payload_bytes"],
        "comparisons": comparisons,
    }
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
        f.write("\n")
    print(f"\nSaved raw telemetry -> {out_path}")


if __name__ == "__main__":
    main()
