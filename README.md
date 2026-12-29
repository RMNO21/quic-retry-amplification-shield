# QUIC-Retry-Amplification-Shield: RFC 9000/9001 Address Validation, Key-Updating Retry Rotation, Rate Limiting & Migration Defense

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Python: 3.10+](https://img.shields.io/badge/Python-3.10%2B-brightgreen.svg)](https://www.python.org/)
[![Tests: 26 Passing](https://img.shields.io/badge/Tests-26_Passing-success.svg)](tests/)

**QUIC-Retry-Amplification-Shield** implements and benchmarks a Red/Blue QUIC transport security engine covering RFC 9000 wire framing, full RFC 9001 AEAD and Header Protection (`AES-128-GCM`, `AES-256-GCM`, `ChaCha20-Poly1305`), key-updating stateless `Retry` tokens, amplification-aware prefix rate limiting, TLS 1.3 `0-RTT` anti-replay, and off-path `1-RTT` connection migration defense over isolated `127.0.0.1`/`127.0.0.2` UDP and private `AF_UNIX` `SOCK_DGRAM` sockets.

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
  - `AntiAmplificationLedger`, `ZeroRttStrikeRegister`, `ConnectionMigrationGuard` & `QuicDefenseEndpoint` (`retry_shield.py`): Unified six-gate pipeline under fine-grained `RLock` synchronization.
- **Red Engine (`src/quic_retry_amplification_shield/red_engine/`)**:
  - `QuicSpoofAndReplayAttacker`, `ProtectedInitialAttacker`, `IsolatedQuicTransportServer`, `NetworkImpairmentProxy`, `QuicStage1Evaluator`, `QuicStage2Evaluator`, Stage 3 `TokenRotationSweepEvaluator`, `RateLimitingEvaluationHarness`, `LossReorderRecoverySweepEvaluator`, and Stage 4a `QuicDispersionAndScalingAnalyzer` (`stage4a_dispersion.py`).

## Empirical Highlights

Raw telemetry is archived in [`data/stage2_results.json`](data/stage2_results.json), [`data/stage3_results.json`](data/stage3_results.json), and [`data/stage4a_results.json`](data/stage4a_results.json).

- **Stage 1 Baseline (Linux 7.0.0-44-generic, Python 3.14.4)**: 400-packet spoofed `Initial` flood reduced from **5.760x** (`72.00x` undersized) and **2.880x** (`3x`-only) to **0.091x** (`22,755 B` egress, `40/40` legit); `500/500` `0-RTT` replays and `100/100` migration hijacks blocked.
- **Stage 2 Ordering Ablation (Linux 6.18.65, Xeon Platinum 8581C, Python 3.12.16)**: `aead_before_retry` halved mixed-flood egress (`45,110 B` / `0.0926x` -> **`22,755 B` / `0.0467x`**) and eliminated forged-AEAD reflection (`0.0931x` -> **`0.0000x`**) at `3.03x` higher drop CPU (`39.62 us` vs `13.05 us`). Live multi-client stress sustained `675.4 hs/s` (`loopback_udp`) and `707.7 hs/s` (`af_unix_dgram`) with `100.00%` completion up to 16 clients.
- **Stage 3 Key Rotation & Compromise Audit**: `csprng` rotation averaged `4.47-6.38 us` and blocked **`25/25`** epoch-2 forgeries from a leaked `K_1` (vs `25/25` accepted under `hkdf_ratchet`). Mid-flight live UDP rotation (`16` clients): `grace=0` survived `0/16`, while `grace=1` and `grace=2` survived **`16/16` (`100.00%`)**. Post-AEAD commit defeated pre-AEAD token-burn DoS.
- **Stage 3 Amplification-Aware Prefix Rate Limiting**: Clamped a `4,000`-packet distributed valid-key flood from `462,076 B` (`0.09627x`) down to **`9,180 B` (`0.00191x`, `98.00%` dropped, `40/40` benign preserved)**; cut `1,000`-packet forged-AEAD egress by **96.4%** (`112,460 B` -> `4,023 B`, `0.00335x` at `19.40 us`); live `127.0.0.1`/`127.0.0.2` UDP dropped `180/200` flood packets (`16/16` benign OK).
- **Stage 3 Loss & Reordering Recovery**: Switching Retry anti-replay from `strict_single_use` to `tuple_idempotent` eliminated every false PTO drop (`0` vs `20` at 25% loss), lifting 25%-loss completion from `78.12%` to **`96.88%`** (`100.00%` across `0%-20%` loss) and achieving **`32/32` (`100.00%`)** completion up to `50%` reordering / `20%` duplication with strictly `8/8` unique `0-RTT` accepts.
- **Stage 4a 20-Trial Dispersion, Hypothesis Tests & Contention Scaling**: 20-trial sweeps (`10,000` bootstrap resamples) confirmed `aes128_gcm`/`aes256_gcm` parity (`12.38` vs `12.39 us`, `p_holm=0.3507`), `csprng` rotation speedup (`4.20` vs `7.32 us`, `p_holm=4.75e-7`), pooled false-PTO elimination (`52/192` vs `0/192`, `p_holm=8.10e-17`), `160/160` benign and `80/80` `0-RTT` replay isolation across `w=1..16` threads (`0.00237x` attack amp.; `11,534.6` -> `8,226.0 dps`), and exact barrier-synchronized 16-thread token-race safety (`1/16` strict, `16/16` same-tuple idempotent, `0` cross-port).

## Quick Start
```bash
pytest -v
PYTHONPATH=src python3 benchmarks/benchmark_stage1_quic.py
PYTHONPATH=src python3 benchmarks/benchmark_stage2_quic.py
PYTHONPATH=src python3 benchmarks/benchmark_stage3_quic.py
PYTHONPATH=src python3 benchmarks/benchmark_stage4a_quic.py
```

## Documentation
- Protocol specification: [`docs/protocol_architecture.md`](docs/protocol_architecture.md)
- IEEE manuscript: [`paper/paper.md`](paper/paper.md), [`paper/paper.tex`](paper/paper.tex), [`paper/figures.tex`](paper/figures.tex), and [`paper/paper.pdf`](paper/paper.pdf)

## Author
**Raman Tondro** (`RMNO21`, ORCID: `0009-0008-3052-1874`, `tondroraman83@gmail.com`)
