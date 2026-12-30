# QUIC-Retry-Amplification-Shield: RFC 9000/9001 Address Validation, Key-Updating Retry Rotation, Rate Limiting & Migration Defense

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25785314.svg)](https://doi.org/10.5281/zenodo.25785314)

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Python: 3.10+](https://img.shields.io/badge/Python-3.10%2B-brightgreen.svg)](https://www.python.org/)
[![Tests: 33 Passing](https://img.shields.io/badge/Tests-33_Passing-success.svg)](tests/)

**QUIC-Retry-Amplification-Shield** implements and benchmarks a Red/Blue QUIC transport security engine covering RFC 9000 wire framing, full RFC 9001 AEAD and Header Protection (`AES-128-GCM`, `AES-256-GCM`, `ChaCha20-Poly1305`), key-updating stateless `Retry` tokens, amplification-aware prefix rate limiting, TLS 1.3 `0-RTT` anti-replay, off-path `1-RTT` connection migration defense (bounded pending-challenge table), real ephemeral X.509 certificate-chain sizing, RFC 9000 `NEW_TOKEN`, and RFC 9001 Section 6 `KeyUpdate` over isolated `127.0.0.1`/`127.0.0.2` UDP and private `AF_UNIX` `SOCK_DGRAM` sockets.

```mermaid
flowchart LR
    A[Initial / 0-RTT / Migration Probe] --> B[1200B Floor]
    B --> C[Token Pre-Check]
    C --> D[RFC 9001 HP + AEAD]
    D --> E[Amp-Aware RL + 3x + Commit]
    E --> F[0-RTT Strike Register]
    F --> G[PATH_CHALLENGE Guard]
```

## Architecture

- **Blue Engine (`src/quic_retry_amplification_shield/blue_engine/`)**:
  - `QuicWireCodec` (`quic_codec.py`): Zero-dependency RFC 9000 `varint` + Long/Short Header codec, RFC 9001 `HKDF-Expand-Label` Initial key derivation, and RFC 9001 Section 5.8 `AES-128-GCM` Retry Integrity Tag signing/verification.
  - `QuicPacketProtection` (`packet_protection.py`): Full RFC 9001 Sections 5.1-5.4 AEAD sealing and Header Protection (`AES-ECB` / `ChaCha20`), RFC 9000 Appendix A.2/A.3 packet-number reconstruction, reserved-bit validation, and post-`Retry` `RSCID` re-keying (verified byte-for-byte against RFC 9001 Appendix A.1-A.5).
  - `KeyUpdatingRetryTokenEngine` & `AmplificationAwareRateLimiter` (`stage3_controls.py`): Manual/time/volume token rotation (`hkdf_ratchet` vs `csprng`), bounded zeroized grace rings, pre-AEAD token-burn resistance, `strict_single_use` vs `tuple_idempotent` Retry anti-replay, and penalty-weighted `/24`/`/48`/`AF_UNIX` LRU rate limiting.
  - `EphemeralX509CertChain`, `NewTokenEngine` & `KeyUpdateEngine` (`lifecycle.py`): Real ECDSA P-256 CA->leaf X.509 certificate chains, RFC 9000 `NEW_TOKEN` repeat-connection validation (with explicit plaintext length/UTF-8 guards), and RFC 9001 Section 6 `KeyUpdate` forward-secrecy zeroization.
  - `AntiAmplificationLedger`, `ZeroRttStrikeRegister`, `ConnectionMigrationGuard` & `QuicDefenseEndpoint` (`retry_shield.py`): Unified six-gate pipeline under fine-grained `RLock` synchronization, including TTL-pruned fail-closed candidate migration state (`max_pending=16384`).
- **Native Fast-Path & Formal Model**:
  - `native/quic_crypto_bench.c`: Standalone C11/OpenSSL 3 benchmark (`gcc -O3 -std=c11 -lcrypto -lm`).
  - `formal/quic_retry_shield.pv`: Dolev-Yao ProVerif symbolic model (7 queries; see [`formal/README.md`](formal/README.md)).
- **Red Engine (`src/quic_retry_amplification_shield/red_engine/`)**:
  - `QuicSpoofAndReplayAttacker`, `ProtectedInitialAttacker`, `IsolatedQuicTransportServer`, `NetworkImpairmentProxy`, `QuicStage1Evaluator`, `QuicStage2Evaluator`, Stage 3 evaluators, Stage 4a `QuicDispersionAndScalingAnalyzer`, and Stage 4b `QuicSecurityProofAuditor` (`stage4b_audit.py`).

## Empirical Highlights

Raw telemetry is archived in [`data/stage2_results.json`](data/stage2_results.json), [`data/stage3_results.json`](data/stage3_results.json), [`data/stage4a_results.json`](data/stage4a_results.json), [`data/native_c_vs_python.json`](data/native_c_vs_python.json), [`data/head_to_head_results.json`](data/head_to_head_results.json), and [`data/stage4b_results.json`](data/stage4b_results.json).

- **Native C11/OpenSSL 3 vs CPython (`data/native_c_vs_python.json`)**: Single-thread AEAD seal/open runs within `0.86x-1.37x` of raw C; native C leads `hkdf_sha256` (`11.33` vs `24.85 us`, `2.19x`) and `retry_tag_verify` (`0.77` vs `1.20 us`, `1.55x`), and outperforms 4-thread `RLock` CPython by **`7.7x-54.0x`**.
- **Executable Head-to-Head Baselines (`data/head_to_head_results.json`, real `1,055 B` X.509 flight)**: `full_retry_aead_hp_shield` emits **`1,141 B`** (`0.001x` total, `0.000x` forged, `60/60` benign, `0.0 us` client PoW) vs `422,000 B` (`rfc9000_3x_only`), `91,968 B` (`turboretry_stateless`), and `0 B` with `822.4 us` client PoW (`syn_pow_hashcash_d10`).
- **Stage 4b High-Power Loss Sweep & 8-Invariant Audit (`data/stage4b_results.json`)**: With `n=200/arm` and 95% Wilson CIs, `tuple_idempotent` eliminated all false PTO drops at 15% loss (`200/200` vs `177/200`, `p_holm=4.88e-7`) and 25% loss (`200/200` vs `143/200`, `p_holm=7.82e-19`). Property-based audit passed **`8/8` invariants (`304/304` trials)** and combined stress (ephemeral `1,054 B` X.509 flight) clamped `970,000 B` to `1,141 B` (`0.00118x`, `50/50` benign, `50/50` `NEW_TOKEN`, `50/50` `KeyUpdate`).

## Quick Start
```bash
pytest -v
PYTHONPATH=src python3 benchmarks/benchmark_native_c_vs_python.py
PYTHONPATH=src python3 benchmarks/benchmark_head_to_head.py
PYTHONPATH=src python3 benchmarks/benchmark_stage4a_quic.py
PYTHONPATH=src python3 benchmarks/benchmark_stage4b_quic.py
```

## Documentation
- Protocol specification: [`docs/protocol_architecture.md`](docs/protocol_architecture.md)
- IEEE manuscript: [`paper/paper.md`](paper/paper.md), [`paper/paper.tex`](paper/paper.tex), [`paper/figures.tex`](paper/figures.tex), and [`paper/paper.pdf`](paper/paper.pdf)

## Author
**Raman Tondro** (`RMNO21`, ORCID: `0009-0008-3052-1874`, `tondroraman83@gmail.com`)
