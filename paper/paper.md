# Stateless Address Validation, Key-Updating Retry Rotation, Amplification-Aware Rate Limiting, and Path-Challenge Defense for QUIC

**Author**: Raman Tondro (RMNO21, ORCID: `0009-0008-3052-1874`) (`tondroraman83@gmail.com`)  
**Target Submission**: IEEE S&P / ACM CCS Workshop on Transport & Network Security

---

## Abstract
By replacing TCP's three-way handshake with UDP datagrams carrying TLS 1.3 frames, QUIC (RFC 9000) exposes servers to asymmetric reflection amplification on unvalidated `Initial` packets, volumetric `Retry` exhaustion under distributed spoofing, replay of TLS 1.3 `0-RTT` early data, and off-path `1-RTT` connection-migration spoofing. Although RFC 9000 Section 8.1 caps unvalidated outbound traffic at three times the inbound byte count, padding `Initial` datagrams to the mandatory 1,200-byte floor still permits a full `3.00x` reflection factor whenever servers respond directly with certificate flights. We present **QUIC-Retry-Amplification-Shield**, a dual Red/Blue transport security engine implementing an RFC 9000 wire codec, full RFC 9001 packet and header protection (`AEAD_AES_128_GCM`, `AEAD_AES_256_GCM`, and `AEAD_CHACHA20_POLY1305`, verified byte-for-byte against RFC 9001 Appendix A.1-A.5), `AES-128-GCM` Retry Integrity Tags, key-updating stateless Retry tokens with bounded grace rings and zeroized eviction, amplification-aware prefix rate limiting, a fail-closed `BLAKE2b` `0-RTT` strike register, and `PATH_CHALLENGE`/`PATH_RESPONSE` migration authentication.

Across executed Stage 1-3 evaluations (raw telemetry archived in `data/stage2_results.json` and `data/stage3_results.json`), stateless Retry reduced 400-packet spoofed `Initial` flood amplification from **5.760x** total (**72.00x** undersized) and **2.880x** (`3x`-only) down to **0.091x**, while checking RFC 9001 AEAD before `Retry` eliminated forged-AEAD reflection (`0.0931x` to `0.0000x`) at `3.03x` higher drop latency (`39.62 us` vs `13.05 us`). Stage 3 evaluations on Linux `6.18.65` (`INTEL(R) XEON(R) PLATINUM 8581C @ 2.10GHz`, 4 vCPU, Python 3.12.16, `cryptography` 50.0.2) demonstrate that amplification-aware `/24` rate limiting clamps a 4,000-packet distributed valid-key flood to **9,180 B** egress (**0.00191x**, **98.00%** dropped, `40/40` benign handshakes preserved) versus `462,076 B` (`0.09627x`) unthrottled, and cuts forged-AEAD Retry egress by **96.4%** (`112,460 B` to `4,023 B`). Deferring single-use Retry consumption until after AEAD verification defeats pre-AEAD token-burn DoS, while switching from `strict_single_use` to `tuple_idempotent` Retry tracking lifts live UDP completion at 25% loss from **78.12%** (20 false PTO drops) to **96.88%** (0 false drops) and sustains `32/32` (**100.00%**) handshakes at 50% reordering and 20% duplication with strictly `8/8` unique `0-RTT` accepts.

---

## 1. Introduction & Threat Model
QUIC (RFC 9000) integrates TLS 1.3 (RFC 9001) over UDP to power HTTP/3 (RFC 9114) and DNS over QUIC (RFC 9250) with Connection-ID mobility across NAT rebindings. Unlike TCP (RFC 9293) with SYN cookies (RFC 4987), UDP lacks a built-in source-address return-routability check, turning unvalidated server responses into reflection amplifiers. We consider an adversary capable of: (T1) spoofed undersized (50 B) and padded (1,200 B) `Initial` reflection floods; (T2) forged 1,200 B AEAD/header-protection probes and short HP-sample `Length` fields; (T3) distributed valid-key `/24` `Retry` floods and shared-NAT spoofing; (T4) Retry tag forgery, cross-IP/port/PN replay, key-compromise prediction of future epochs, and pre-AEAD token-burn DoS; (T5) `0-RTT` early-data replay; and (T6) off-path `1-RTT` connection-migration hijacking.

---

## 2. System & Protocol Design

### 2.1 Wire Codec & Full RFC 9001 Protection
`QuicWireCodec` (`quic_codec.py`) handles RFC 9000 Section 16 variable-length integers (`1/2/4/8` B), Long/Short Header framing, `PATH_CHALLENGE` (`0x1A`) / `PATH_RESPONSE` (`0x1B`) frames, RFC 9001 Section 5.2 `HKDF-Expand-Label` Initial key derivation, and RFC 9001 Section 5.8 `AES-128-GCM` Retry Integrity Tags. `QuicPacketProtection` (`packet_protection.py`) implements full RFC 9001 Sections 5.1-5.4 AEAD sealing and header protection across `aes128_gcm`, `aes256_gcm`, and `chacha20_poly1305` (verified byte-for-byte against RFC 9001 Appendix A.1-A.5).

### 2.2 Key-Updating Stateless Retry Token Engine
`KeyUpdatingRetryTokenEngine` (`stage3_controls.py`) seals `(epoch, ts_us, ip, ODCID, RSCID)` with `AES-256-GCM` or `ChaCha20-Poly1305` and AAD `"QUIC_RETRY_TOKEN_V1" || epoch`, producing exact Retry lengths of `70 + |ip| + |ODCID| + |SCID| + 2*|RSCID|` bytes (111 B IPv4, 126 B short `AF_UNIX`). Rotation supports manual, time-interval, and volume triggers with a bounded `1 + grace_epochs` ring whose evicted `bytearray` buffers are zeroized in place. Two update modes capture the distributed-systems trade-off: `hkdf_ratchet` derives `K_{E+1}` deterministically for zero-RPC anycast sync (leaking `K_E` exposes future epochs), whereas `csprng` draws fresh OS entropy per epoch (blocking future forgery). Optional `BLAKE2b` anti-replay supports `strict_single_use` and `tuple_idempotent` (binding `(ip, port, RSCID, PN)` to preserve PTO retransmissions).

### 2.3 Amplification-Aware Prefix Rate Limiter & Six-Gate Pipeline
`AmplificationAwareRateLimiter` aggregates IPv4 `/24`, IPv6 `/48`, and `unix:<dir>` namespaces inside a bounded LRU table (`max_tracked_prefixes`). Prior to token sealing, it checks a global Retry packet bucket (refunded on prefix denial), a per-prefix packet bucket with optional validated-prefix reserve headroom, and a per-prefix egress byte bucket weighted by a `1.0x`-`4.0x` abuse penalty triggered by high AEAD failure ratios or poor Retry-to-validation conversion. Inside `QuicDefenseEndpoint`, present Retry tokens undergo read-only verification at Gate 2 and atomic replay commit at Gate 4 strictly after Gate 3 AEAD verification succeeds, defeating pre-AEAD token-burn DoS.

---

## 3. Empirical Evaluation

All live sockets bind strictly to `127.0.0.1`/`127.0.0.2` via `assert_isolated_loopback` or private mode-`0700` `/tmp/qr_*` `AF_UNIX` directories removed on exit. Stage 1 ran on Linux `7.0.0-44-generic` (Python 3.14.4); Stages 2 and 3 ran on Linux `6.18.65` (`Xeon Platinum 8581C`, 4 vCPU, Python 3.12.16, `cryptography` 50.0.2).

### 3.1 Stage 1 & Stage 2 Summary
- **Stage 1 Flood (200x50 B + 200x1,200 B + 40 Legit)**: `unprotected_open` `1,440,000 B` (`5.760x`, `72.00x` undersized); `amp_limit_3x_only` `720,000 B` (`2.880x`, `3.000x` padded); `full_retry_0rtt_shield` `22,755 B` (`0.091x`, `0.095x` padded, `40/40` legit). `ZeroRttStrikeRegister` blocked `500/500` replays (`5.27 us`); `ConnectionMigrationGuard` blocked `100/100` hijacks.
- **Stage 2 AEAD+HP Microbenchmarks (3,000 ops, 1,200 B)**: `aes128_gcm` `protect/unprotect_initial` `12.10 / 15.34 us` (`81,240.6 / 64,267.9 ops/s`); `aes256_gcm` `11.72 / 15.16 us`; `chacha20_poly1305` `15.61 / 19.05 us`; `derive_initial_keys` `22.36-23.77 us`.
- **Stage 2 Ordering Ablation (487,100 B Flood + 40 Legit)**: `retry_before_initial_aead` reflected `45,110 B` (`0.0926x` total, `0.0931x` forged) at `13.05 us` forged mean; `aead_before_retry` reflected `22,755 B` (`0.0467x` total, `0.0000x` forged) at `39.62 us` forged mean. Multi-client stress reached `675.4 hs/s` (`loopback_udp`, `0.0414x`) and `707.7 hs/s` (`af_unix_dgram`, `0.0470x`) with `64/64` handshakes at 16 clients.

### 3.2 Stage 3 Key-Updating Token Rotation & Compromise Audit (`data/stage3_results.json`)
| Suite / Mode | Grace | E-1 OK / Drop | Evicted Blocked | Issue / Verify Mean (us) | Rotate Mean (us) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `aes256_gcm` / `hkdf_ratchet` | 0 | 0/0 (drop 9) | 9/9 | 4.51 / 12.54 | 10.08 |
| `aes256_gcm` / `hkdf_ratchet` | 1 | 9/9 (drop 0) | 8/8 | 4.08 / 7.49 | 7.99 |
| `aes256_gcm` / `hkdf_ratchet` | 2 | 9/9 (drop 0) | 7/7 | 5.86 / 8.34 | 8.47 |
| `aes256_gcm` / `csprng` | 0 | 0/0 (drop 9) | 9/9 | 4.12 / 8.21 | 5.09 |
| `aes256_gcm` / `csprng` | 1 | 9/9 (drop 0) | 8/8 | 3.99 / 7.08 | 4.47 |
| `aes256_gcm` / `csprng` | 2 | 9/9 (drop 0) | 7/7 | 4.59 / 7.83 | 4.96 |
| `chacha20_poly1305` / `hkdf_ratchet` | 1 | 9/9 (drop 0) | 8/8 | 5.79 / 10.93 | 9.57 |
| `chacha20_poly1305` / `csprng` | 1 | 9/9 (drop 0) | 8/8 | 6.05 / 9.49 | 6.38 |

- **Compromise audit**: leaked `K_1` forged `25/25` epoch-2 tokens under `hkdf_ratchet` vs **`0/25`** under `csprng`.
- **Mid-flight live UDP rotation (16 clients)**: `grace=0` survived `0/16` (`0.00%`, 16 evicted drops); `grace=1` and `grace=2` survived **`16/16` (`100.00%`)**.
- **Token-burn DoS audit**: corrupted AEAD probe carrying stolen valid Retry token dropped silently (`INITIAL_AEAD_AUTH_FAILED`) without burning the token; authentic `Initial #2` succeeded and immediate replay failed (`RETRY_TOKEN_REPLAYED`).

### 3.3 Stage 3 Amplification-Aware Prefix Rate Limiting
| Scenario / Policy | Attack Out (B) | Amp. Factor | RL Drop | Benign OK | Mean Lat. (us) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Dist. 4,000 pkts / `retry_no_rl` | 462,076 | 0.09627x | 0.00% | 40/40 | 12.95 |
| Dist. 4,000 pkts / `retry_plus_amp_rl` | **9,180** | **0.00191x** | **98.00%** | 40/40 | 22.69 |
| Dist. 4,000 pkts / `aead_plus_amp_rl` | **9,180** | **0.00191x** | **98.00%** | 40/40 | 76.52 |
| Shared `/24` / `no_rate_limit` | 22,984 | 0.09577x | 0 | 20/20 (100%) | -- |
| Shared `/24` / `strict_prefix_24` | 1,028 | 0.00428x | 191 | **0/20 (0%)** | -- |
| Shared `/24` / `reserve_prefix_24_2x` | 1,601 | 0.00667x | 185 | 1/20 (5%) | -- |
| Shared `/24` / `per_ip_32` | 22,984 | 0.09577x | 0 | 20/20 (100%) | -- |
| Forged 1,000 pkts / `retry_first_no_rl` | 112,460 | 0.09372x | 0 | -- | 12.67 |
| Forged 1,000 pkts / `retry_first_plus_rl` | **4,023** | **0.00335x** | 964 | -- | 19.40 |
| Forged 1,000 pkts / `aead_first_plus_rl` | **0** | **0.00000x** | 0 | -- | 74.89 |

Live `127.0.0.1`/`127.0.0.2` UDP rate limiting dropped `180/200` flood packets (at most 15 Retry replies, `0.00694x` upper bound) while preserving `16/16` (`100.00%`) benign handshakes. The shared-`/24` test candidly confirms that prefix throttling cannot separate spoofed attackers from benign clients sharing an exact NAT subnet.

### 3.4 Stage 3 Loss, Reordering & Duplication Recovery Sweeps
| Loss Rate | `strict_single_use` HS OK (Blocks) | `tuple_idempotent` HS OK (Blocks) | `tuple_idempotent` P50 / P99 (ms) |
| :--- | :--- | :--- | :--- |
| 0% | 32/32, 100.00% (3) | 32/32, 100.00% (0) | 13.05 / 18.48 |
| 5% | 32/32, 100.00% (1) | 32/32, 100.00% (0) | 11.13 / 87.63 |
| 10% | 30/32, 93.75% (11) | **32/32, 100.00% (0)** | 7.72 / 166.01 |
| 15% | 27/32, 84.38% (17) | **32/32, 100.00% (0)** | 84.30 / 492.30 |
| 20% | 32/32, 100.00% (0) | **32/32, 100.00% (0)** | 86.43 / 327.79 |
| 25% | 25/32, 78.12% (20) | **31/32, 96.88% (0)** | 90.29 / 407.88 |

Under escalating reordering/duplication (`0/0` through `50%` reorder / `20%` dup, 4% baseline loss), `tuple_idempotent` completed `32/32` (**100.00%**) handshakes across all five regimes (`P50 17.00 ms / P99 98.62 ms` at `50/20`, 90 reorders, 39 duplicates) with zero false Retry blocks and strictly `8/8` unique server `0-RTT` accepts.

---

## 4. Limitations & Conclusion
Current results represent single-run CPython userspace scheduling under a shared `RLock` on 4 vCPUs rather than kernel-bypass XDP/DPDK or C/Rust production stacks. Stage 4 will add 20-trial Student-$t$ 95% confidence intervals, multi-thread contention scaling, and an automated 8-invariant property-based security proof audit prior to tagging `v1.0.0`.

Combining RFC 9000 `1,200`-byte `Initial` floors, strict `3x` accounting, verified RFC 9001 AEAD/HP protection, `csprng` key-updating Retry rotation (`grace_epochs=1`), amplification-aware prefix rate limiting, post-AEAD token consumption, and `tuple_idempotent` tracking suppresses distributed valid-key floods to `0.00191x` and forged-AEAD floods to `0.00335x` (`retry_first_plus_rl`) or `0.00000x` (`aead_first_plus_rl`), blocks post-compromise epoch forgery and token-burn DoS, and maintains `96.88%-100.00%` completion across lossy, reordered, and duplicated UDP links.
