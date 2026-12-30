# Stateless Address Validation, Key-Updating Retry Rotation, Amplification-Aware Rate Limiting, and Path-Challenge Defense for QUIC

**Author**: Raman Tondro (RMNO21, ORCID: `0009-0008-3052-1874`) (`tondroraman83@gmail.com`)  
**Target Submission**: IEEE S&P / ACM CCS Workshop on Transport & Network Security

---

## Abstract
By replacing TCP's three-way handshake with UDP datagrams carrying TLS 1.3 frames, QUIC (RFC 9000) exposes servers to asymmetric reflection amplification on unvalidated `Initial` packets, volumetric `Retry` exhaustion under distributed spoofing, replay of TLS 1.3 `0-RTT` early data, and off-path `1-RTT` connection-migration spoofing. Although RFC 9000 Section 8.1 caps unvalidated outbound traffic at three times the inbound byte count, padding `Initial` datagrams to the mandatory 1,200-byte floor still permits a full `3.00x` reflection factor whenever servers respond directly with certificate flights. We present **QUIC-Retry-Amplification-Shield**, a dual Red/Blue transport security engine implementing an RFC 9000 wire codec, full RFC 9001 packet and header protection (`AEAD_AES_128_GCM`, `AEAD_AES_256_GCM`, and `AEAD_CHACHA20_POLY1305`, verified byte-for-byte against RFC 9001 Appendix A.1-A.5), `AES-128-GCM` Retry Integrity Tags, key-updating stateless Retry tokens with bounded grace rings and zeroized eviction, amplification-aware prefix rate limiting, a fail-closed `BLAKE2b` `0-RTT` strike register, and `PATH_CHALLENGE`/`PATH_RESPONSE` migration authentication.

Across executed Stage 1-4b evaluations (raw telemetry archived in `data/stage2_results.json`, `data/stage3_results.json`, `data/stage4a_results.json`, `data/native_c_vs_python.json`, `data/head_to_head_results.json`, and `data/stage4b_results.json`), stateless Retry reduced 400-packet spoofed `Initial` flood amplification from **5.760x** total (**72.00x** undersized) and **2.880x** (`3x`-only) down to **0.091x**, while checking RFC 9001 AEAD before `Retry` eliminated forged-AEAD reflection (`0.0931x` to `0.0000x`). Stage 3 evaluations on Linux `6.18.65` (`INTEL(R) XEON(R) PLATINUM 8581C @ 2.10GHz`, 4 vCPU, Python 3.12.16, `cryptography` 50.0.2) demonstrate that amplification-aware `/24` rate limiting clamps a 4,000-packet distributed valid-key flood to **9,180 B** egress (**0.00191x**, **98.00%** dropped, `40/40` benign handshakes preserved) versus `462,076 B` (`0.09627x`) unthrottled, and cuts forged-AEAD Retry egress by **96.4%** (`112,460 B` to `4,023 B`). Stage 4a 20-trial dispersion sweeps confirm AES-NI parity between `aes128_gcm` and `aes256_gcm` (`p_holm=0.3507`) and `csprng` rotation speedup (`4.20` vs `7.32 us`, `p_holm=4.75e-7`). Stage 4b head-to-head baselines using real ephemeral ECDSA P-256 X.509 flights (`1,055 B`) cut egress **369.8x** below `rfc9000_3x_only` and **80.6x** below `turboretry_stateless` with zero client PoW; high-power `n=200/arm` loss sweeps eliminate all false PTO drops at 25% loss (`200/200` vs `143/200`, `p_holm=7.82e-19`); and the 8-invariant audit passes `304/304` randomized trials.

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

All live sockets bind strictly to `127.0.0.1`/`127.0.0.2` via `assert_isolated_loopback` or private mode-`0700` `/tmp/qr_*` `AF_UNIX` directories removed on exit. Stage 1 ran on Linux `7.0.0-44-generic` (Python 3.14.4); Stages 2, 3, 4a, and 4b ran on Linux `6.18.65` (`Xeon Platinum 8581C`, 4 vCPU, Python 3.12.16, `cryptography` 50.0.2).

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

### 3.5 Stage 4a 20-Trial Dispersion, Hypothesis Tests & Multi-Thread Contention (`data/stage4a_results.json`)
20-trial post-warmup sweeps (`200` samples/trial, `50` warmup, `10,000` bootstrap resamples, seed `20261229`) on Linux `6.18.65` (`Xeon Platinum 8581C`, 4 vCPU, Python `3.12.16`, `cryptography` `50.0.2`):

| Operation | Suite / Variant | Mean [Boot 95% CI] (us) | P50 (IQR) (us) | P99 (us) | CV | ops/s |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `retry_tag_verify` | `aes128_gcm` | 1.16 [1.14, 1.20] | 1.11 (0.04) | 1.56 | 0.724 | 860,095.2 |
| `zero_rtt_strike_check` | `blake2b_16b` | 1.36 [1.30, 1.43] | 1.20 (0.07) | 3.36 | 1.719 | 736,019.9 |
| `retry_token_issue` | `aes256_gcm_csprng` | 3.75 [3.71, 3.79] | 3.57 (0.11) | 8.87 | 0.443 | 266,510.2 |
| `retry_token_rotate` | `csprng` | 4.20 [4.15, 4.25] | 3.95 (0.15) | 10.03 | 0.413 | 238,255.8 |
| `retry_token_rotate` | `hkdf_ratchet` | 7.32 [7.16, 7.50] | 6.67 (0.23) | 25.44 | 0.706 | 136,596.5 |
| `retry_token_verify_idemp` | `aes256_gcm_csprng` | 8.27 [7.49, 9.47] | 6.75 (0.28) | 29.54 | 4.091 | 120,941.1 |
| `rate_limit_allow_check` | `prefix_24_lru` | 11.20 [11.13, 11.29] | 10.56 (0.36) | 31.59 | 0.285 | 89,251.8 |
| `protect_initial_1200b` | `aes128_gcm` | 12.38 [12.19, 12.61] | 11.40 (0.38) | 37.28 | 0.417 | 80,755.7 |
| `protect_initial_1200b` | `aes256_gcm` | 12.39 [12.29, 12.49] | 11.53 (0.34) | 35.05 | 0.304 | 80,704.6 |
| `forged_aead_drop` | `retry_before_aead` | 14.22 [14.02, 14.50] | 13.16 (0.67) | 37.66 | 0.490 | 70,338.3 |
| `unprotect_initial_1200b` | `aes128_gcm` | 15.91 [15.75, 16.09] | 14.84 (0.67) | 41.30 | 0.271 | 62,843.3 |
| `unprotect_initial_1200b` | `aes256_gcm` | 15.93 [15.81, 16.06] | 14.89 (0.57) | 41.98 | 0.281 | 62,758.6 |
| `protect_initial_1200b` | `chacha20_poly1305` | 16.45 [16.24, 16.66] | 14.76 (1.09) | 49.45 | 0.409 | 60,781.6 |
| `unprotect_initial_1200b` | `chacha20_poly1305` | 20.59 [19.50, 22.03] | 17.75 (1.16) | 52.68 | 2.140 | 48,559.1 |
| `derive_initial_keys` | `aes128_gcm` | 24.00 [23.81, 24.19] | 22.78 (0.85) | 50.57 | 0.229 | 41,663.0 |
| `forged_aead_drop` | `aead_before_retry` | 50.04 [49.45, 50.67] | 46.76 (4.86) | 87.95 | 0.221 | 19,985.0 |

- **Holm-Bonferroni nonparametric tests (11 comparisons)**:
  - `aes128_gcm` vs `chacha20_poly1305` protect/unprotect: `U=0.0`, `p_holm=4.75e-7`, Cliff's `delta=-1.0`.
  - `aes128_gcm` vs `aes256_gcm` protect: `U=165.0`, `p=0.3507`, `p_holm=0.3507`, `delta=-0.175` (not significant).
  - `csprng` vs `hkdf_ratchet` rotation: `U=0.0`, `p_holm=4.75e-7`, `delta=-1.0` (`42.6%` faster).
  - `aead_before_retry` vs `retry_before_aead` forged drop: `U=0.0`, `p_holm=4.75e-7`, `delta=+1.0` (`3.52x` CPU cost).
  - Fisher exact tests: epoch-2 forgery (`hkdf` 25/25 vs `csprng` 0/25, `p_holm=1.42e-13`), mid-flight survival (`grace=1` 16/16 vs `grace=0` 0/16, `p_holm=2.66e-8`), `loss_15pct` (`p=0.0528, p_holm=0.1585`, n.s.) and `loss_25pct` (`p=0.0534, p_holm=0.1585`, n.s.) individually at `n=32`, pooled false PTO blocks (`52/192` vs `0/192`, `p_holm=8.10e-17`, `OR=143.86`), and 4,000-packet flood drops (`3,920/4,000` vs `0/4,000`, `p < 1e-300`).
- **Multi-thread shared-`RLock`/GIL contention (`w=1..16`, 800 valid + 800 forged + 160 legit + 160 `0-RTT`)**: All worker counts preserved `160/160` benign handshakes, `80/80` unique `0-RTT` accepts, `80/80` replays blocked, and `0.00237x` (`aead_plus_amp_rl`) / `0.00357x` (`retry_first_plus_rl`) attack amplification. Throughput declined from `11,534.6` to `8,226.0 dps` (`-28.7%`) under `aead_plus_amp_rl` (with a `15,662.88 us` P99 preemption spike at `w=8`) and from `22,239.6` to `14,066.0 dps` (`-36.8%`) under `retry_first_plus_rl`, motivating shard-per-core `SO_REUSEPORT` deployment.
- **Barrier-synchronized 16-thread Retry token replay race**: `strict_single_use` accepted strictly `1/16` (`15` blocked); `tuple_idempotent` accepted `16/16` same-tuple; both blocked cross-port reuse (`RETRY_TOKEN_REPLAYED`).

### 3.6 Stage 4b Native C/OpenSSL, Head-to-Head Baselines, Lifecycle & 8-Invariant Audit
- **Native C11/OpenSSL 3 vs CPython (`data/native_c_vs_python.json`)**: Compiled `native/quic_crypto_bench.c` with `gcc -O3 -std=c11 -lcrypto -lm` (zero warnings; 20x1,000 samples). Single-thread AEAD seal/open runs within `0.86x-1.37x` of raw C (`aes128_gcm` seal `0.855` vs `1.041 us`, open `0.905` vs `0.776 us`). Native C dominates `hkdf_sha256` Initial key derivation (`11.328` vs `24.846 us`, `2.19x`) and `retry_tag_verify` (`0.771` vs `1.199 us`, `1.55x`). Under 4-thread `RLock` contention, CPython falls `7.69x-54.02x` behind single-threaded native C.
- **Executable Head-to-Head Baselines (`data/head_to_head_results.json`)**: Using real ephemeral ECDSA P-256 X.509 CA (`381 B` DER) -> leaf (`375 B` DER) chains (`1,055 B` flight, `21.10x` uncapped vs `50 B` Initial) over 200x50 B + 400 valid-key + 400 forged-AEAD + 60 benign clients: `rfc9000_3x_only` `422,000 B` (`0.435x`), `turboretry_stateless` `91,968 B` (`0.095x`, `12.46 us` forged drop), `syn_pow_hashcash_d10` `0 B` (`0.000x`, `822.4 us` client PoW per benign client), and `full_retry_aead_hp_shield` **`1,141 B` (`0.001x` total, `0.000x` forged, `60/60` benign, `0.0 us` client PoW)**.
- **High-Power Loss Sweep (`n=200/arm`, 95% Wilson CIs, `data/stage4b_results.json`)**: At `15%` loss, `strict_single_use` completed `177/200` (`88.50%`, Wilson `[83.34, 92.21]`, 23 false PTO blocks) vs `tuple_idempotent` **`200/200` (`100.00%`, Wilson `[98.12, 100.00]`, 0 blocks, `p_holm=4.88e-7`)**. At `25%` loss, `strict_single_use` completed `143/200` (`71.50%`, `[64.88, 77.30]`, 57 blocks) vs `tuple_idempotent` **`200/200` (`100.00%`, `[98.12, 100.00]`, 0 blocks, `p_holm=7.82e-19`)**.
- **8-Invariant Property-Based Audit & Combined Stress**: Passed `8/8` invariants (`304/304` trials including RFC 9000 `NEW_TOKEN` and RFC 9001 Sec. 6 `KeyUpdate`). Simultaneous stress matrix (ephemeral `1,054 B` X.509 flight due to ECDSA DER signature padding) clamped `970,000 B` attack to `1,141 B` (`0.00118x`) with `50/50` benign OK, `50/50` `NEW_TOKEN` repeats, `50/50` token-burn blocks, `50/50` retired `KeyUpdate` blocks, and `50/50` unique `0-RTT` accepts / `50/50` replay blocks.
- **Symbolic Formal Model**: `formal/quic_retry_shield.pv` defines 7 ProVerif Dolev-Yao queries (refined in Stage 5 with explicit packet-number nonces and public RFC 9001 `init_key_of(dcid)` derivations; kept unexecuted with no fabricated output because `proverif` is not installed on this Ubuntu 24.04 host; see `formal/README.md`).

---

## 4. Limitations & Conclusion
We position this work honestly as rigorous reference engineering, reproducible measurement, and defense composition rather than live-Internet CVE discovery. `proverif` execution of `formal/quic_retry_shield.pv` awaits an environment with ProVerif installed, and live socket harnesses remain userspace loopback/`AF_UNIX` simulations rather than WAN/DPDK production stacks.

Combining RFC 9000 `1,200`-byte floors, strict `3x` accounting, verified RFC 9001 AEAD/HP, `csprng` key rotation (`grace_epochs=1`), amplification-aware prefix rate limiting, post-AEAD commit, `tuple_idempotent` tracking, bounded `PATH_CHALLENGE` migration state (`max_pending=16384`), real X.509 sizing, `NEW_TOKEN`, and `KeyUpdate` suppresses mixed-flood egress 369.8x below `rfc9000_3x_only` and 80.6x below `turboretry_stateless`, eliminates all false PTO blocks (`57/200` to `0/200` at 25% loss, `p_holm=7.82e-19`), passes `8/8` property invariants (`304/304` trials) plus `33/33` pytest cases, and documents native C/OpenSSL vs CPython scaling trade-offs cleanly in v1.0.0.
