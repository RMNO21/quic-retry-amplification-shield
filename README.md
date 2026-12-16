# QUIC-Retry-Amplification-Shield: RFC 9000/9001 Address Validation, 0-RTT Anti-Replay & Migration Defense

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Python: 3.10+](https://img.shields.io/badge/Python-3.10%2B-brightgreen.svg)](https://www.python.org/)
[![Tests: 7 Passing](https://img.shields.io/badge/Tests-7_Passing-success.svg)](tests/)

**QUIC-Retry-Amplification-Shield** implements and benchmarks a Red/Blue QUIC transport security engine against spoofed-IP `Initial` reflection amplification, forged RFC 9001 Retry Integrity Tags, TLS 1.3 `0-RTT` early-data replay storms, and off-path `1-RTT` connection migration hijacking over isolated `127.0.0.1`/`127.0.0.2` UDP loopback sockets.

```mermaid
flowchart LR
    A[Spoofed Initial / 0-RTT / Migration Probe] --> B[RFC 9000 1200B + 3x Ledger]
    B --> C[RFC 9001 AEAD Retry Token Gate]
    C --> D[Bounded 0-RTT Strike Register]
    D --> E[PATH_CHALLENGE Migration Guard]
```

## Architecture

- **Red Engine (`src/quic_retry_amplification_shield/red_engine/`)**:
  - `QuicSpoofAndReplayAttacker`: Crafts undersized (`50` B) and RFC-minimum (`1,200` B) spoofed-IP `Initial` floods, mutated RFC 9001 Retry Integrity Tags, `0-RTT` replay bursts, and off-path `1-RTT` `PATH_RESPONSE` migration hijack probes.
  - `QuicStage1Evaluator` & `IsolatedLoopbackQuicServer`: Executes microbenchmarks, amplification sweeps, `0-RTT` and migration evaluations, and live `127.0.0.1`/`127.0.0.2` kernel UDP loopback tests under strict `assert_isolated_loopback` safety guards.
- **Blue Engine (`src/quic_retry_amplification_shield/blue_engine/`)**:
  - `QuicWireCodec` & `derive_initial_secrets_v1`: Zero-dependency RFC 9000 `varint` + Long/Short Header codec, RFC 9001 Appendix A.1 `HKDF-Expand-Label` key derivation, and RFC 9001 Section 5.8 `AES-128-GCM` Retry Integrity Tag signing/verification.
  - `StatelessRetryTokenEngine`: `AES-256-GCM` and `ChaCha20-Poly1305` stateless Retry tokens binding `(epoch, issued_at_us, client_ip, original_dcid, retry_scid)` with dual-secret epoch rotation.
  - `AntiAmplificationLedger`, `ZeroRttStrikeRegister`, `ConnectionMigrationGuard` & `QuicDefenseEndpoint`: Enforces RFC 9000 `1,200` B minimum `Initial` padding, `3x` pre-validation byte budgets, fail-closed `BLAKE2b` `0-RTT` replay rejection, and `64`-bit CSPRNG `PATH_CHALLENGE`/`PATH_RESPONSE` migration validation.

## Stage 1 Empirical Results (Linux 7.0.0-44-generic / OpenSSL C)

| Defense Profile | Flood In / Out (B) | Total Amp. | Undersized (50 B) | Padded (1,200 B) | Legit Handshakes | Mean / P99 Eval |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `unprotected_open` | 250,000 / 1,440,000 | **5.760x** | **72.00x** | **3.000x** | 40/40 | 8.68 / 15.24 us |
| `amp_limit_3x_only` | 250,000 / 720,000 | **2.880x** | **0.00x** | **3.000x** | 40/40 | 6.68 / 15.12 us |
| `full_retry_0rtt_shield` | 250,000 / 22,755 | **0.091x** | **0.00x** | **0.095x** | 40/40 | 8.07 / 18.87 us |

- **Wire & Crypto Microbenchmarks (5,000 ops)**: RFC 9001 `AES-128-GCM` Retry Integrity Tag signed in **1.98 us** (`468,179.8 ops/s`) and verified in **1.41 us** (`640,195.0 ops/s`); `ZeroRttStrikeRegister` averaged **1.41 us** (`646,967.6 ops/s`); stateless Retry tokens verified in **4.82 us** (`AES-256-GCM`) and **4.66 us** (`ChaCha20-Poly1305`).
- **`0-RTT` Replay & Connection Migration**: Accepted **100/100** fresh `0-RTT` tickets and blocked **500/500** replays (`5.27 us` mean, `8.98 us` P99); blocked **100/100** off-path migration hijacks while completing **50/50** authenticated `PATH_CHALLENGE`/`PATH_RESPONSE` migrations.
- **Live Isolated `127.0.0.1` / `127.0.0.2` Kernel UDP Loopback**: Measured **0.0925x** amplification (`11,100 / 120,000 B` in `29.8 ms`), **25/25** verified Retry handshakes, and **50/50** live `0-RTT` replay rejections.

## Quick Start
```bash
pytest -v
PYTHONPATH=src python3 benchmarks/benchmark_stage1_quic.py
```

## Documentation
- Protocol specification: [`docs/protocol_architecture.md`](docs/protocol_architecture.md)
- IEEE manuscript: [`paper/paper.md`](paper/paper.md) and [`paper/paper.tex`](paper/paper.tex)

## Author
**Raman Tondro** (`RMNO21`, `tondroraman83@gmail.com`)
