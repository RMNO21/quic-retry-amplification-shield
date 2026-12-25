# Stateless Address Validation, Full Initial AEAD/Header Protection, 0-RTT Anti-Replay, and Path-Challenge Migration Defense for QUIC

**Author**: Raman Tondro (RMNO21, ORCID: `0009-0008-3052-1874`) (`tondroraman83@gmail.com`)  
**Target Submission**: IEEE S&P / ACM CCS Workshop on Transport & Network Security

---

## Abstract
By decoupling connection establishment from TCP's three-way handshake, QUIC (RFC 9000) exposes servers to asymmetric UDP reflection amplification on unvalidated `Initial` packets, replay of TLS 1.3 `0-RTT` early-data payloads, and off-path `1-RTT` connection migration spoofing. Although RFC 9000 Section 8.1 caps unvalidated outbound traffic at three times the inbound byte count, padding `Initial` datagrams to the mandatory 1,200-byte floor still permits a full 3.00x reflection factor whenever servers respond directly with TLS certificate flights. We present **QUIC-Retry-Amplification-Shield**, a Red/Blue transport defense engine implementing an RFC 9000 wire codec, RFC 9001 full packet and header protection (`AEAD_AES_128_GCM`, `AEAD_AES_256_GCM`, and `AEAD_CHACHA20_POLY1305`, verified byte-for-byte against RFC 9001 Appendix A.1-A.5), `AES-128-GCM` Retry Integrity Tags, dual-secret stateless Retry tokens, a `3x` anti-amplification byte ledger, a bounded `0-RTT` strike register, and `PATH_CHALLENGE`/`PATH_RESPONSE` migration validation.

In Stage 1 evaluations on Linux `7.0.0-44-generic` (Python 3.14.4, OpenSSL C), enforcing stateless AEAD Retry cut 400-packet spoofed `Initial` flood amplification from **5.760x** total (**72.00x** undersized) and **2.880x** (`3x`-only) down to **0.091x** (a **98.42%** reduction) while completing `40/40` legitimate handshakes, blocking `500/500` `0-RTT` replays, and defeating `100/100` off-path migration hijacks. In Stage 2 evaluations on Linux `6.18.65` (`INTEL(R) XEON(R) PLATINUM 8581C @ 2.10GHz`, 4 vCPU, Python 3.12.16, `cryptography` 50.0.2; raw telemetry in `data/stage2_results.json`), full 1,200-byte `AES-128-GCM` `Initial` protection and unprotection averaged `12.10 us` and `15.34 us`. An ordering ablation quantified a direct security-versus-CPU boundary: validating AEAD before issuing `Retry` halved mixed-flood egress from `45,110 B` (`0.0926x`) to `22,755 B` (`0.0467x`) and eliminated forged-AEAD Retry reflection (`0.0931x` to `0.0000x`), at `3.03x` higher per-datagram CPU cost (`39.62 us` vs `13.05 us`). Live multi-client socket tests over isolated `127.0.0.1` UDP and private `AF_UNIX` `SOCK_DGRAM` sockets sustained **100.00%** handshake completion up to 16 concurrent clients (`675.4` and `707.7 hs/s`, `0.0414x` and `0.0470x` attack amplification), and stochastic impairment sweeps achieved `32/32` (**100.00%**) completion under 12% loss, 25% reordering, and 5% duplication.

---

## 1. Introduction & Threat Model
QUIC (RFC 9000) integrates TLS 1.3 key exchange (RFC 9001) over UDP to achieve 1-RTT connection setup, power HTTP/3 (RFC 9114), and support Connection-ID (CID) mobility across NAT rebindings. Loss detection relies on authenticated packet numbers (RFC 9002), and QUIC Version 2 (RFC 9369) preserves the same cryptographic design with distinct HKDF labels. Without prior source-address validation, servers answering spoofed `Initial` datagrams with multi-kilobyte certificate flights act as reflection amplifiers. Beyond amplification, stateless `0-RTT` resumption (RFC 8446 Section 8) remains exposed to replay storms, and unauthenticated `1-RTT` source-address changes risk off-path session hijacking.

We consider an off-path adversary $\mathcal{A}$ capable of:
1. Flooding a QUIC server with spoofed-source `Initial` packets (undersized 50 B probes and padded 1,200 B probes).
2. Injecting valid-key 1,200 B `Initial` packets derived from the public RFC 9001 salt, as well as forged 1,200 B packets carrying mutated AEAD tags, flipped ciphertext, altered header-protection bits, random bodies, or truncated `Length` fields below the 16 B HP sample floor.
3. Replaying captured `0-RTT` early-data packets across spoofed source addresses and network duplicates.
4. Forging `Retry` integrity tags, replaying stolen Retry tokens across source addresses, and probing `1-RTT` connections with guessed `PATH_RESPONSE` frames.

---

## 2. Protocol & Defense Architecture

### 2.1 Wire Codec & Full RFC 9001 Packet/Header Protection
`QuicWireCodec` (`quic_codec.py`) handles RFC 9000 Section 16 variable-length integers (`1/2/4/8` B), Long/Short Header framing, `PATH_CHALLENGE` (`0x1A`) / `PATH_RESPONSE` (`0x1B`) frames, RFC 9001 Section 5.2 `HKDF-Expand-Label` Initial key derivation, and RFC 9001 Section 5.8 `AES-128-GCM` Retry Integrity Tags.

`QuicPacketProtection` (`packet_protection.py`) implements full RFC 9001 Sections 5.1-5.4 AEAD sealing and Header Protection across `aes128_gcm` (mandatory for QUIC v1 `Initial`), `aes256_gcm`, and `chacha20_poly1305`. Packet numbers follow RFC 9000 Appendix A.2/A.3 truncation and reconstruction. Header protection samples 16 bytes at `pn_offset + 4`, computes a 5-byte mask via `AES-ECB` or raw `ChaCha20` (`sample[0..3]` LE counter + `sample[4..15]` nonce), masks `first_byte` (`0x0F` Long, `0x1F` Short) and truncated PN bytes, and validates reserved bits (`0x0C` Long, `0x18` Short) after unmasking. Pre-encryption `0x00` `PADDING` frames expand `Initial` packets to exactly 1,200 B, and post-`Retry` `Initial` exchanges re-key both directions under `RSCID`.

### 2.2 Stateful Defense Gates & Policy Ordering
`QuicDefenseEndpoint` coordinates five ordered controls under `RLock`:
1. **1,200-Byte Minimum Initial Floor** (RFC 9000 Sec. 14.1): drops undersized `Initial` datagrams with `0.00x` egress.
2. **Header Protection & AEAD Verification** (`parse_initial_header_bounds` + `unprotect_initial`): validates `Length` bounds before sampling and rejects tampered or reserved-bit-violating packets silently (`INITIAL_AEAD_AUTH_FAILED`). Controlled by `verify_initial_aead_before_retry`.
3. **3x Anti-Amplification Ledger & Stateless AEAD Retry Tokens** (`AntiAmplificationLedger`, `StatelessRetryTokenEngine`): bounds unvalidated egress to `3 * bytes_received` and mints compact `Retry` challenges (~111 B UDP, ~126 B `AF_UNIX`) binding `(epoch, issued_at_us, client_ip, original_dcid, retry_scid)` with dual-secret rotation.
4. **Fail-Closed `0-RTT` Strike Register** (`ZeroRttStrikeRegister`): stores 16 B `BLAKE2b` ticket digests in a bounded, epoch-pruned `OrderedDict`.
5. **Path-Challenge Migration Guard** (`ConnectionMigrationGuard`): freezes active `DCID -> addr` mappings on source changes until constant-time `PATH_RESPONSE` matches a 64-bit CSPRNG `PATH_CHALLENGE`.

---

## 3. Empirical Evaluation

Live socket experiments bind strictly to `127.0.0.1`/`127.0.0.2` via `assert_isolated_loopback` or private mode-`0700` `AF_UNIX` directories (`/tmp/qr_*`) removed on exit, leaving default host interfaces and `/etc/resolv.conf` untouched.

### 3.1 Stage 1 Baseline Summary (Linux `7.0.0-44-generic`, Python 3.14.4)
- **Microbenchmarks (5,000 ops)**: `encode_initial` (1,200 B) `2.69 us` (`350,053.6 ops/s`); `decode` `4.08 us` (`235,828.2 ops/s`); Retry tag sign/verify `1.98 / 1.41 us` (`640,195.0 ops/s` verify); token issue/verify `4.49 / 4.82 us` (`AES-256-GCM`) and `3.61 / 4.66 us` (`ChaCha20-Poly1305`); `ZeroRttStrikeRegister` `1.41 us` (`646,967.6 ops/s`).
- **400-Packet Spoofed Initial Flood (200x50 B + 200x1,200 B + 40 Legit)**: `unprotected_open` `1,440,000 B` (`5.760x` total, `72.00x` undersized, `3.000x` padded); `amp_limit_3x_only` `720,000 B` (`2.880x` total, `0.00x` undersized, `3.000x` padded); `full_retry_0rtt_shield` `22,755 B` (`0.091x` total, `0.00x` undersized, `0.095x` padded, `40/40` legit).
- **0-RTT, Migration & Loopback**: `100/100` fresh `0-RTT` accepted, `500/500` replays blocked (`5.27 us` mean); `100/100` migration hijacks blocked, `50/50` legit migrations completed; live `127.0.0.1`/`127.0.0.2` UDP measured `0.0925x` flood amplification (`11,100 / 120,000 B`), `25/25` Retry handshakes, and `50/50` live replay rejections.

### 3.2 Stage 2 AEAD + Header Protection Microbenchmarks (Linux `6.18.65`, Xeon 8581C, Python 3.12.16)
All 15/15 `pytest` tests passed, including byte-for-byte validation of RFC 9001 Appendix A.1, A.2, A.3, A.4, and A.5. Raw JSON telemetry is archived in `data/stage2_results.json`.

| Suite | Operation (3,000 ops, 1,200 B) | Mean (us) | P50 (us) | P99 (us) | Throughput (ops/s) | MiB/s |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `aes128_gcm` | `derive_initial_keys` | 22.95 | 21.78 | 45.57 | 43,105.3 | -- |
| `aes128_gcm` | `protect_initial_1200b` | 12.10 | 11.26 | 35.01 | 81,240.6 | 92.97 |
| `aes128_gcm` | `unprotect_initial_1200b` | 15.34 | 14.38 | 42.14 | 64,267.9 | 73.55 |
| `aes128_gcm` | `protect_short_1rtt_1200b` | 10.15 | 9.05 | 33.34 | 96,268.3 | 109.89 |
| `aes128_gcm` | `unprotect_short_1rtt_1200b` | 12.53 | 11.76 | 35.28 | 78,429.0 | 89.53 |
| `aes256_gcm` | `protect_initial_1200b` | 11.72 | 11.01 | 33.09 | 83,840.7 | 95.95 |
| `aes256_gcm` | `unprotect_initial_1200b` | 15.16 | 14.10 | 40.29 | 65,043.2 | 74.44 |
| `chacha20_poly1305` | `protect_initial_1200b` | 15.61 | 14.46 | 40.42 | 63,126.5 | 72.24 |
| `chacha20_poly1305` | `unprotect_initial_1200b` | 19.05 | 17.50 | 48.70 | 51,828.9 | 59.31 |
| `chacha20_poly1305` | `unprotect_short_1rtt_1200b` | 21.52 | 14.83 | 88.43 | 45,913.3 | 52.41 |

### 3.3 Initial AEAD vs. Retry Ordering Ablation (487,100 B Flood + 40 Legit)
Flood mix: 100 x 50 B undersized + 200 x 1,200 B valid-key + 200 x 1,200 B forged-AEAD (`flip_tag`, `flip_ciphertext`, `flip_hp_byte`, `random_body`).

| Policy | Flood Out (B) | Total Amp. | Under Amp. | Valid-Key Amp. | Forged-AEAD Amp. | Legit | Forged Mean (us) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `unprotected_open` | 1,080,000 | **2.2172x** | **50.70x** | **3.0000x** | 0.0000x | 40/40 | 40.90 |
| `amp_limit_3x_only` | 720,000 | **1.4781x** | 0.00x | **3.0000x** | 0.0000x | 40/40 | 39.51 |
| `retry_before_initial_aead` | 45,110 | **0.0926x** | 0.00x | 0.0948x | **0.0931x** | 40/40 | **13.05** |
| `aead_before_retry` | 22,755 | **0.0467x** | 0.00x | 0.0948x | **0.0000x** | 40/40 | 39.62 |

Running `aead_before_retry` drops all 200 forged-AEAD probes silently (`0.0000x`), cutting total egress by **49.6%** versus `retry_before_initial_aead` (`22,755 B` vs `45,110 B`) and **97.89%** versus `unprotected_open`, while costing `3.03x` more CPU per forged datagram (`39.62 us` vs `13.05 us`).

### 3.4 Multi-Client Isolated Socket Stress & Stochastic Jitter Sweeps
| Transport | Clients | HS OK | Throughput (hs/s) | P50 / P99 (ms) | Attack Amp. | AEAD Failed |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `loopback_udp` | 1 | 4/4 (100%) | 126.9 | 1.01 / 1.19 | 0.0414x | 7/7 |
| `loopback_udp` | 4 | 16/16 (100%) | 331.6 | 2.33 / 8.90 | 0.0414x | 14/14 |
| `loopback_udp` | 8 | 32/32 (100%) | 524.5 | 2.85 / 16.61 | 0.0414x | 14/14 |
| `loopback_udp` | 16 | 64/64 (100%) | 675.4 | 8.32 / 20.38 | 0.0414x | 14/14 |
| `af_unix_dgram` | 1 | 4/4 (100%) | 130.9 | 1.05 / 1.15 | 0.0470x | 7/7 |
| `af_unix_dgram` | 4 | 16/16 (100%) | 355.8 | 3.31 / 7.25 | 0.0470x | 14/14 |
| `af_unix_dgram` | 8 | 32/32 (100%) | 506.6 | 5.24 / 9.02 | 0.0470x | 14/14 |
| `af_unix_dgram` | 16 | 64/64 (100%) | 707.7 | 8.61 / 20.02 | 0.0470x | 14/14 |

| Impairment Profile | HS OK | P50 / P99 (ms) | Mean PTO/HS | Drops / Reorders / Dups | Server 0-RTT (Acc / Blk) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `clean` | 32/32 (100%) | 10.06 / 12.73 | 0.00 | 0 / 0 / 0 | 8 / 8 |
| `mobile_lte` | 32/32 (100%) | 7.34 / 59.02 | 0.09 | 6 / 10 / 0 | 8 / 7 |
| `congested_wifi` | 32/32 (100%) | 11.33 / 119.10 | 0.28 | 11 / 20 / 5 | 8 / 7 |
| `severe_lossy` | 32/32 (100%) | 29.21 / 125.67 | 0.62 | 24 / 36 / 12 | 8 / 8 |

Every client handshake, `0-RTT` uniqueness check (`server_zero_rtt_accepted == 8` across all impairment regimes), and authenticated migration succeeded. `af_unix_dgram` carried a slightly higher attack amplification factor (`0.0470x` vs `0.0414x`, 126 B vs 111 B per `Retry`) because the encrypted token embeds the peer Unix socket path string instead of a 9-byte IPv4 string.

---

## 4. Limitations & Conclusion
Current measurements reflect CPython userspace concurrency under a shared `RLock` on 4 vCPUs rather than kernel-bypass XDP/DPDK or C/Rust production stacks. Stage 3 and Stage 4 will add key-updating stateless token rotation, amplification-aware prefix rate limiting, 20-trial Student-$t$ confidence intervals, thread-contention scaling, and an 8-invariant property-based audit.

Combining RFC 9000 `1,200`-byte `Initial` floors, strict `3x` accounting, full RFC 9001 AEAD and header protection (Appendix A.1-A.5 verified), stateless `Retry` tokens, a fail-closed `0-RTT` strike register, and `PATH_CHALLENGE` migration checks compresses mixed-flood amplification to `0.0467x` (`aead_before_retry`) or `0.0926x` (`retry_before_initial_aead`), drops 100% of forged AEAD probes, `0-RTT` replays, and migration hijacks, and completes 100.00% of handshakes across isolated `127.0.0.1` UDP, `AF_UNIX`, and lossy/reordering impairment proxies.
