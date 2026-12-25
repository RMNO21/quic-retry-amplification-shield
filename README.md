# QUIC-Retry-Amplification-Shield: RFC 9000/9001 Address Validation, Full Initial AEAD/HP, 0-RTT Anti-Replay & Migration Defense

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Python: 3.10+](https://img.shields.io/badge/Python-3.10%2B-brightgreen.svg)](https://www.python.org/)
[![Tests: 15 Passing](https://img.shields.io/badge/Tests-15_Passing-success.svg)](tests/)

**QUIC-Retry-Amplification-Shield** implements and benchmarks a Red/Blue QUIC transport security engine covering RFC 9000 wire framing, full RFC 9001 AEAD and Header Protection (`AES-128-GCM`, `AES-256-GCM`, `ChaCha20-Poly1305`), forged `Retry` Integrity Tags, TLS 1.3 `0-RTT` early-data replay storms, and off-path `1-RTT` connection migration hijacking over isolated `127.0.0.1`/`127.0.0.2` UDP and private `AF_UNIX` `SOCK_DGRAM` sockets.

```mermaid
flowchart LR
    A[Initial / 0-RTT / Migration Probe] --> B[RFC 9000 1200B Floor]
    B --> C[RFC 9001 HP + AEAD Gate]
    C --> D[AEAD Retry Token + 3x Ledger]
    D --> E[Bounded 0-RTT Strike Register]
    E --> F[PATH_CHALLENGE Migration Guard]
```

## Architecture

- **Blue Engine (`src/quic_retry_amplification_shield/blue_engine/`)**:
  - `QuicWireCodec` & `derive_initial_secrets_v1`: Zero-dependency RFC 9000 `varint` + Long/Short Header codec, RFC 9001 Appendix A.1 `HKDF-Expand-Label` key derivation, and RFC 9001 Section 5.8 `AES-128-GCM` Retry Integrity Tag signing/verification.
  - `QuicPacketProtection` (`packet_protection.py`): Full RFC 9001 Sections 5.1-5.4 AEAD sealing and Header Protection (`AES-ECB` / `ChaCha20`), RFC 9000 Appendix A.2/A.3 packet-number reconstruction, reserved-bit checks, and post-`Retry` `RSCID` re-keying (verified byte-for-byte against RFC 9001 Appendix A.2, A.3, A.4, and A.5).
  - `StatelessRetryTokenEngine`, `AntiAmplificationLedger`, `ZeroRttStrikeRegister`, `ConnectionMigrationGuard` & `QuicDefenseEndpoint`: Enforces RFC 9000 `1,200` B minimum `Initial` padding, `3x` pre-validation byte budgets, configurable `aead_before_retry` vs `retry_before_initial_aead` ordering, fail-closed `BLAKE2b` `0-RTT` replay rejection, and `64`-bit CSPRNG `PATH_CHALLENGE`/`PATH_RESPONSE` migration validation.
- **Red Engine (`src/quic_retry_amplification_shield/red_engine/`)**:
  - `QuicSpoofAndReplayAttacker` & `ProtectedInitialAttacker`: Crafts undersized (`50` B), valid-key (`1,200` B), and forged-AEAD/HP `Initial` floods (`flip_tag`, `flip_ciphertext`, `flip_hp_byte`, `random_body`, short HP sample), mutated Retry tags, `0-RTT` replay bursts, and off-path migration probes.
  - `IsolatedQuicTransportServer`, `NetworkImpairmentProxy`, `QuicStage1Evaluator` & `QuicStage2Evaluator`: Executes multi-client stress across `127.0.0.1` UDP and private `AF_UNIX` `SOCK_DGRAM` sockets plus seeded jitter, loss, reordering, and duplication sweeps under strict host-isolation guards.

## Stage 1 Empirical Results (Linux 7.0.0-44-generic, Python 3.14.4, OpenSSL C)

| Defense Profile | Flood In / Out (B) | Total Amp. | Undersized (50 B) | Padded (1,200 B) | Legit Handshakes | Mean / P99 Eval |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `unprotected_open` | 250,000 / 1,440,000 | **5.760x** | **72.00x** | **3.000x** | 40/40 | 8.68 / 15.24 us |
| `amp_limit_3x_only` | 250,000 / 720,000 | **2.880x** | **0.00x** | **3.000x** | 40/40 | 6.68 / 15.12 us |
| `full_retry_0rtt_shield` | 250,000 / 22,755 | **0.091x** | **0.00x** | **0.095x** | 40/40 | 8.07 / 18.87 us |

## Stage 2 Empirical Results (Linux 6.18.65, Xeon Platinum 8581C, Python 3.12.16)

Raw telemetry is archived in [`data/stage2_results.json`](data/stage2_results.json).

- **Full AEAD + HP Microbenchmarks (3,000 ops, 1,200 B)**: `aes128_gcm` `protect_initial` **12.10 us** (`81,240.6 ops/s`, `92.97 MiB/s`), `unprotect_initial` **15.34 us** (`64,267.9 ops/s`, `73.55 MiB/s`); `aes256_gcm` **11.72 / 15.16 us**; `chacha20_poly1305` **15.61 / 19.05 us**. `derive_initial_keys` averaged **22.36-23.77 us**.

| Policy Ordering (487,100 B Mixed Flood + 40 Legit) | Out (B) | Total Amp. | Valid-Key Amp. | Forged-AEAD Amp. | Legit | Forged Mean |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `unprotected_open` | 1,080,000 | **2.2172x** | **3.0000x** | 0.0000x | 40/40 | 40.90 us |
| `amp_limit_3x_only` | 720,000 | **1.4781x** | **3.0000x** | 0.0000x | 40/40 | 39.51 us |
| `retry_before_initial_aead` | 45,110 | **0.0926x** | 0.0948x | **0.0931x** | 40/40 | **13.05 us** |
| `aead_before_retry` | 22,755 | **0.0467x** | 0.0948x | **0.0000x** | 40/40 | 39.62 us |

- **Multi-Client Isolated Socket Stress (1-16 Clients, Mixed Attack Flood)**: **100.00%** handshake completion (`64/64` at 16 clients), **675.4 hs/s** (`loopback_udp`, `0.0414x` attack amp.) and **707.7 hs/s** (`af_unix_dgram`, `0.0470x` attack amp.), `14/14` forged-AEAD probes rejected, and 100% `0-RTT` replay rejection and migration completion.
- **Stochastic Jitter, Loss, Reorder & Dup Sweep (8 Clients x 4 HS)**: **32/32 (100.00%)** handshake completion across `clean`, `mobile_lte`, `congested_wifi`, and `severe_lossy` (12% loss, 25% reorder, 5% dup; `P50 29.21 ms / P99 125.67 ms`, `0.62 PTO/hs`), with strictly `8/8` unique server `0-RTT` accepts.

## Quick Start
```bash
pytest -v
PYTHONPATH=src python3 benchmarks/benchmark_stage1_quic.py
PYTHONPATH=src python3 benchmarks/benchmark_stage2_quic.py
```

## Documentation
- Protocol specification: [`docs/protocol_architecture.md`](docs/protocol_architecture.md)
- IEEE manuscript: [`paper/paper.md`](paper/paper.md), [`paper/paper.tex`](paper/paper.tex), and [`paper/figures.tex`](paper/figures.tex)

## Author
**Raman Tondro** (`RMNO21`, ORCID: `0009-0008-3052-1874`, `tondroraman83@gmail.com`)
