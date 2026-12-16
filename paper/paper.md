# Stateless Address Validation, 0-RTT Strike-Register Anti-Replay, and Path-Challenge Migration Defense for QUIC

**Author**: Raman Tondro (RMNO21) (`tondroraman83@gmail.com`)  
**Target Submission**: IEEE S&P / ACM CCS Workshop on Transport & Network Security

---

## Abstract
By decoupling connection establishment from TCP's three-way handshake, QUIC (RFC 9000) exposes servers to asymmetric UDP reflection amplification on unvalidated `Initial` packets, replay of TLS 1.3 `0-RTT` early-data payloads, and off-path `1-RTT` connection migration spoofing. Although RFC 9000 Section 8.1 caps unvalidated outbound traffic at three times the inbound byte count, padding `Initial` datagrams to the mandatory 1,200-byte floor still permits a full 3.00x reflection factor whenever servers respond directly with TLS certificate flights. We present **QUIC-Retry-Amplification-Shield**, a Red/Blue protocol defense engine implementing a zero-dependency RFC 9000 wire codec, RFC 9001 `AES-128-GCM` Retry Integrity Tag authentication, `AES-256-GCM` and `ChaCha20-Poly1305` stateless Retry tokens with dual-secret epoch rotation, a `3x` anti-amplification byte ledger, a bounded `0-RTT` strike register, and `PATH_CHALLENGE`/`PATH_RESPONSE` migration validation. Evaluated on Linux `7.0.0-44-generic` (Python 3.14.4, OpenSSL C) across synthetic floods and isolated `127.0.0.1`/`127.0.0.2` loopback UDP sockets without modifying host interfaces, RFC 9001 Retry tag generation and verification execute in 1.98 $\mu$s and 1.41 $\mu$s (640,195.0 ops/s), while `0-RTT` strike-register checks average 1.41 $\mu$s (646,967.6 ops/s). Under a 400-packet spoofed-IP `Initial` flood (`200 x 50 B` undersized + `200 x 1,200 B` padded), an unprotected server amplified traffic by **5.76x** total (**72.00x** on undersized probes) and a `3x`-budget-only server still amplified padded probes by **3.00x** (`720,000 B` outbound). Enforcing stateless AEAD Retry cut outbound flood volume to `22,755 B` (**0.091x** total, a **98.42%** reduction) while completing `40/40` legitimate handshakes, blocking `500/500` `0-RTT` replays (`5.27` $\mu$s mean), and defeating `100/100` off-path migration hijacks while permitting `50/50` authenticated path migrations.

---

## 1. Introduction & Threat Model
QUIC (RFC 9000) integrates TLS 1.3 key exchange (RFC 9001) directly over UDP to achieve one-round-trip (`1-RTT`) handshake establishment and connection-ID-based mobility across NAT rebindings. Because UDP provides no implicit source-IP reachability proof, off-path adversaries can exploit server handshake flights as reflection amplifiers. Sending undersized `Initial` packets against non-compliant responders produces extreme amplification (`>50x`), while even RFC 9000 compliant `1,200`-byte `Initial` packets allow `3.0x` amplification if a server transmits its multi-kilobyte `ServerHello` + `Certificate` flight prior to validating the client's IP address. Beyond amplification, stateless `0-RTT` early-data resumption (RFC 8446 Section 8) remains vulnerable to replay attacks, and unauthenticated `1-RTT` source-address changes risk off-path path hijacking.

We consider an off-path adversary $\mathcal{A}$ capable of:
1. Flooding a QUIC server with spoofed-source `Initial` packets (both undersized `50`-byte probes and RFC-minimum `1,200`-byte padded probes).
2. Replaying captured `0-RTT` early-data packets across multiple epochs and spoofed source addresses.
3. Injecting forged `Retry` integrity tags, replaying harvested Retry tokens from distinct IP addresses, and probing `1-RTT` connections with spoofed source addresses and guessed `PATH_RESPONSE` values.

---

## 2. Protocol & Defense Architecture

### 2.1 RFC 9000 Wire Codec & RFC 9001 Cryptographic Primitives
`QuicWireCodec` implements zero-dependency serialization and parsing for RFC 9000 Section 16 variable-length integers (`1/2/4/8` bytes), Long Header packets (`Initial`, `0-RTT`, `Handshake`, `Retry`), Short Header `1-RTT` packets, and `PATH_CHALLENGE` (`0x1A`) / `PATH_RESPONSE` (`0x1B`) frames. Key derivation (`derive_initial_secrets_v1`) implements RFC 9001 Section 5.2 `HKDF-Extract` (`INITIAL_SALT_V1`) and `HKDF-Expand-Label`, matching RFC 9001 Appendix A.1 test vectors byte-for-byte. `Retry` packets append and verify the 16-byte `AES-128-GCM` Retry Integrity Tag over the RFC 9001 Section 5.8 Retry Pseudo-Packet (`ODCID_Len || ODCID || Retry_Without_Tag`).

### 2.2 Stateful Defense Gates (`QuicDefenseEndpoint`)
`QuicDefenseEndpoint` protects server state under `RLock` synchronization through five ordered controls:
1. **RFC 9000 Sec. 14.1 Minimum Initial Enforcement**: Drops `Initial` UDP datagrams below `1,200` bytes (`INITIAL_UNDERSIZED_DROP`) with zero outbound bytes.
2. **RFC 9000 Sec. 8.1 `3x` Anti-Amplification Ledger**: `AntiAmplificationLedger` tracks `(bytes_received, bytes_sent, validated)` per `(ip, port)` and rejects outbound responses exceeding `3 * bytes_received` before address validation.
3. **Stateless AEAD Retry Token Engine**: `StatelessRetryTokenEngine` issues compact `~111`-byte `Retry` challenges containing an `AES-256-GCM` or `ChaCha20-Poly1305` encrypted token binding `(epoch, issued_at_us, client_ip, original_dcid, retry_scid)`. Dual-secret epoch rotation retains `_prev_secret` for `E-1` grace while rejecting cross-IP, wrong-`RSCID`, expired, and `E-2` tokens silently.
4. **Fail-Closed `0-RTT` Strike Register**: `ZeroRttStrikeRegister` tracks `16`-byte `BLAKE2b` ticket digests in a bounded, epoch-pruned `OrderedDict`, dropping replays (`ZERO_RTT_REPLAY_DETECTED`) and failing closed on bucket saturation (`ZERO_RTT_REGISTER_SATURATED`).
5. **RFC 9000 Sec. 8.2 Path Validation**: `ConnectionMigrationGuard` freezes the active `DCID -> addr` binding upon source-address change and emits a `64`-bit CSPRNG `PATH_CHALLENGE` (`0x1A`), migrating only after constant-time (`secrets.compare_digest`) `PATH_RESPONSE` (`0x1B`) verification.

---

## 3. Empirical Evaluation

All experiments executed on Linux `7.0.0-44-generic` (Python 3.14.4, OpenSSL C via `cryptography`). Live UDP socket tests bound strictly to `127.0.0.1` and `127.0.0.2` via `assert_isolated_loopback`, leaving host interface `wlo1` and `/etc/resolv.conf` untouched.

### 3.1 Wire Codec & Cryptographic Microbenchmarks
| Operation (5,000 Iterations) | Mean ($\mu$s) | P50 ($\mu$s) | P99 ($\mu$s) | Throughput (ops/s) |
| :--- | :--- | :--- | :--- | :--- |
| `QuicWireCodec.encode_initial` (1,200 B) | 2.69 | 2.65 | 5.26 | 350,053.6 |
| `QuicWireCodec.decode` (1,200 B `Initial`) | 4.08 | 3.80 | 5.14 | 235,828.2 |
| `Retry` Integrity Tag Sign (`AES-128-GCM`) | 1.98 | 1.95 | 2.38 | 468,179.8 |
| `Retry` Integrity Tag Verify (`AES-128-GCM`) | 1.41 | 1.39 | 1.61 | 640,195.0 |
| Stateless Retry Token Issue (`AES-256-GCM`) | 4.49 | 4.42 | 5.15 | 214,989.9 |
| Stateless Retry Token Verify (`AES-256-GCM`) | 4.82 | 4.65 | 6.08 | 202,029.3 |
| Stateless Retry Token Issue (`ChaCha20-Poly1305`) | 3.61 | 3.54 | 4.21 | 268,022.6 |
| Stateless Retry Token Verify (`ChaCha20-Poly1305`) | 4.66 | 4.61 | 5.19 | 208,602.4 |
| `ZeroRttStrikeRegister.check_and_record` | 1.41 | 1.27 | 3.36 | 646,967.6 |

OpenSSL C-backed RFC 9001 `AES-128-GCM` Retry Integrity Tag verification sustained `640,195.0 ops/s` (`1.41` $\mu$s mean), and `ZeroRttStrikeRegister` lookups averaged `1.41` $\mu$s (`646,967.6 ops/s`). Both `AES-256-GCM` and `ChaCha20-Poly1305` Retry token verification stayed under `4.85` $\mu$s mean (`>200,000 ops/s`).

### 3.2 Spoofed-IP Initial Amplification Floods
| Defense Profile | Flood In / Out (B) | Total Amp. | Undersized (50 B) Amp. | Padded (1,200 B) Amp. | Legit Handshakes | Mean / P99 Eval ($\mu$s) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `unprotected_open` | 250,000 / 1,440,000 | **5.760x** | **72.00x** | **3.000x** | 40/40 | 8.68 / 15.24 |
| `amp_limit_3x_only` | 250,000 / 720,000 | **2.880x** | **0.00x** | **3.000x** | 40/40 | 6.68 / 15.12 |
| `full_retry_0rtt_shield` | 250,000 / 22,755 | **0.091x** | **0.00x** | **0.095x** | 40/40 | 8.07 / 18.87 |

Enforcing only the RFC 9000 1,200-byte minimum and `3x` ledger (`amp_limit_3x_only`) eliminated undersized `72.00x` amplification (`0.00x`) but still leaked `720,000 B` (`3.000x`) against padded `1,200`-byte `Initial` floods. Requiring stateless AEAD Retry validation (`full_retry_0rtt_shield`) cut outbound flood traffic to `22,755 B` (**0.091x** total, **0.095x** on padded probes), reducing reflection volume by **98.42%** relative to `unprotected_open` and **96.84%** relative to `amp_limit_3x_only` while preserving `40/40` legitimate handshakes at `8.07` $\mu$s mean processing latency.

### 3.3 `0-RTT` Replay Storms, Path Migration & Isolated Loopback UDP Races
- **0-RTT Strike Register (`100` fresh tickets, `5` replays/ticket)**: Accepted **100/100 (100.0%)** fresh early-data tickets and blocked **500/500 (100.0%)** replay attempts (`5.27` $\mu$s mean, `8.98` $\mu$s P99).
- **Connection-ID Migration Guard**: Blocked **100/100 (100.0%)** off-path `1-RTT` source-IP hijack attempts with guessed `PATH_RESPONSE` values while authenticating **50/50 (100.0%)** legitimate `PATH_CHALLENGE`/`PATH_RESPONSE` client migrations.
- **Isolated `127.0.0.1` / `127.0.0.2` Kernel UDP Loopback (`100` flooded `1,200`-B Initials + `25` Retry handshakes + `50` live `0-RTT` replays)**: Sustained **0.0925x** amplification (`11,100 B` outbound vs `120,000 B` inbound in `29.8 ms`), completed **25/25** full Retry handshakes with verified RFC 9001 Integrity Tags, accepted the live fresh `0-RTT` packet, and blocked **50/50** live UDP replays.

---

## 4. Conclusion
Combining RFC 9000 `1,200`-byte minimum `Initial` enforcement, strict `3x` per-address accounting, stateless AEAD Retry tokens with RFC 9001 `AES-128-GCM` Integrity Tags, a fail-closed `0-RTT` strike register, and `PATH_CHALLENGE`/`PATH_RESPONSE` migration verification reduces QUIC `Initial` reflection amplification from `72.00x`/`3.000x` down to `0.091x`, blocks `100%` of `0-RTT` replays and off-path migration hijacks, and operates at sub-`9` $\mu$s mean per-datagram latency over live isolated loopback UDP sockets.
