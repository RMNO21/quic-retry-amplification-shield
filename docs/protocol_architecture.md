# QUIC-Retry-Amplification-Shield Protocol & Defense Architecture

## Threat Model: Spoofed-IP Amplification, Forged Initials, Token Lifecycle, 0-RTT Replay & Path Hijacking
QUIC (RFC 9000) transports TLS 1.3 (RFC 9001) directly over UDP. Without return-routability checks prior to handshake processing, servers face six threat classes:
1. **Asymmetric Initial Reflection Amplification**: Spoofed undersized (`50` B) or RFC-floor (`1,200` B) `Initial` datagrams eliciting multi-kilobyte server flights (`3.0x`-`72.0x`).
2. **Forged AEAD/HP Initial Probes**: 1,200-byte `Initial` packets carrying corrupted AEAD tags, mutated ciphertext, flipped header-protection bits, random bodies, or `Length` fields below the 16-byte HP sample minimum.
3. **Distributed Valid-Key Retry Exhaustion**: High-rate valid-key `Initial` floods across spoofed `/24` prefixes exhausting compact `Retry` egress and HKDF/AEAD CPU budgets.
4. **Retry Token Forgery, Replay & Token-Burn DoS**: Cross-IP/port/PN token replay, epoch-key compromise predicting future epochs, or copying a stolen valid token into a corrupted `Initial` ciphertext to burn it before authentication.
5. **0-RTT Early-Data Replay**: Replaying captured TLS 1.3 `0-RTT` payloads across peers or network duplicates.
6. **Off-Path Connection-ID Migration Spoofing**: Spoofing source addresses on `1-RTT` packets carrying an active `DCID` with guessed `PATH_RESPONSE` frames.

## Wire Framing & Full RFC 9001 Protection (`quic_codec.py`, `packet_protection.py`)
- `QuicWireCodec`: Zero-dependency RFC 9000 Section 16 `1/2/4/8`-byte `varint` codec, Long/Short Headers, `PATH_CHALLENGE` (`0x1A`) / `PATH_RESPONSE` (`0x1B`) frames, RFC 9001 Section 5.2 `HKDF-Expand-Label` Initial key derivation, and RFC 9001 Section 5.8 `AES-128-GCM` Retry Integrity Tags.
- `QuicPacketProtection`: Full RFC 9001 Sections 5.1-5.4 AEAD sealing and header protection (`AES-ECB` / raw `ChaCha20`), RFC 9000 Appendix A.2/A.3 packet-number reconstruction, reserved-bit validation, pre-encryption 1,200 B padding, and post-`Retry` `RSCID` re-keying (verified byte-for-byte against RFC 9001 Appendix A.1-A.5).

## Key-Updating Stateless Retry Tokens & Amplification-Aware Rate Limiting (`stage3_controls.py`)
- **`KeyUpdatingRetryTokenEngine`**:
  - Seals `(epoch, issued_at_us, client_ip, original_dcid, retry_scid)` using `AES-256-GCM` or `ChaCha20-Poly1305` with AAD `"QUIC_RETRY_TOKEN_V1" || epoch` (exact Retry wire length: `70 + |ip| + |ODCID| + |SCID| + 2*|RSCID|`).
  - Supports manual, time-based (`token_rotation_interval_s`), and volume-based (`token_max_issues_per_epoch`) rotation across a bounded `1 + grace_epochs` ring. Evicted `bytearray` key buffers are overwritten with zeros prior to removal (note: transient immutable `bytes` copies passed to `cryptography` remain governed by CPython GC).
  - Key-update schedules:
    - `hkdf_ratchet`: `K_{E+1} = HKDF-Expand-Label(K_E, "quic retry key", E+1, 32)` for zero-RPC anycast fleet synchronization (single-epoch compromise exposes future epochs).
    - `csprng`: fresh `os.urandom(32)` per epoch, blocking forward key prediction after single-epoch compromise (`0/25` forged epoch-2 accepts).
  - Optional `BLAKE2b` Retry token anti-replay cache supporting `strict_single_use` and `tuple_idempotent` (`(ip, port, RSCID, PN)` binding so legitimate PTO retransmissions under loss are not falsely dropped).
- **`AmplificationAwareRateLimiter`**:
  - Aggregates IPv4 `/24`, IPv6 `/48`, and `unix:<dir>` namespaces inside a bounded LRU table (`max_tracked_prefixes`).
  - Enforces a global Retry packet bucket (refunded on prefix drops), a per-prefix packet bucket (with optional validated-prefix reserve headroom), and a per-prefix egress byte bucket weighted by a `1.0x`-`4.0x` abuse penalty scaled by AEAD failure ratios and Retry-to-validation conversion.
  - Evaluated prior to `os.urandom` and AEAD token sealing inside `_issue_retry_response` to avoid spending cryptographic cycles on throttled flood packets.

## Ordered Six-Gate Defense Pipeline (`retry_shield.py`)
1. **Gate 1 (1,200-Byte Initial Floor, RFC 9000 Sec. 14.1)**: Drops undersized `Initial` datagrams silently (`0.00x`).
2. **Gate 2 (Read-Only Token Pre-Check)**: When a Retry token is present, validates epoch ring (active or grace), AEAD tag, IP, `RSCID`, and TTL with `consume_replay=False` before AEAD decryption so forged tokens skip HKDF/AEAD and stolen tokens cannot be burned by tampered ciphertexts.
3. **Gate 3 (HP + AEAD Verification, RFC 9001 Sec. 5.4)**: Validates `Length` bounds (`>= 20` B sample), removes header protection, enforces zero reserved bits, and verifies AEAD tag. Failures increment `rate_limiter.record_aead_failure`. Toggleable with `verify_initial_aead_before_retry`.
4. **Gate 4 (Rate Limiter, 3x Ledger & Post-AEAD Replay Commit)**: Empty-token `Initial` packets pass `AmplificationAwareRateLimiter` and `AntiAmplificationLedger` before minting a compact `Retry` (`111` B IPv4, `126` B short `AF_UNIX`). Valid token handshakes commit the replay digest atomically with `peer_tuple` only after Gate 3 succeeds.
5. **Gate 5 (Fail-Closed 0-RTT Strike Register)**: Records 16-byte `BLAKE2b` digests in a bounded, epoch-pruned `OrderedDict`, rejecting replays and failing closed on saturation.
6. **Gate 6 (Path-Challenge Migration Guard, RFC 9000 Sec. 8.2)**: Holds existing validated paths until a matching `PATH_RESPONSE` answers a 64-bit CSPRNG `PATH_CHALLENGE` under `secrets.compare_digest`. Pending candidate challenges are stored in an `OrderedDict` with TTL pruning and a fail-closed cap (`max_pending=16384`, returning `MIGRATION_PENDING_FULL`) to prevent spoofed `1-RTT` memory exhaustion.

## Lifecycle Primitives, Native Benchmark & Symbolic Model
- **`lifecycle.py`**: Provides `EphemeralX509CertChain` (real ECDSA P-256 Root CA -> leaf DER certificate chains, `1,054-1,055` B TLS 1.3 flight depending on DER signature padding), `NewTokenEngine` (RFC 9000 Sec. 8.1.3 single-use IP-bound tokens with explicit plaintext length and UTF-8 checks), and `KeyUpdateEngine` (RFC 9001 Sec. 6 `quic ku` HKDF ratchet with key-phase toggle and grace zeroization).
- **`native/quic_crypto_bench.c`**: Standalone C11/OpenSSL 3 benchmark comparing native `EVP` seal/open/HKDF/tag timings against CPython single-thread and 4-thread `RLock` execution (`data/native_c_vs_python.json`).
- **`formal/quic_retry_shield.pv`**: Dolev-Yao ProVerif model covering 7 queries with explicit nonces and public RFC 9001 Initial keys (see `formal/README.md`; kept unexecuted because `proverif` is absent on this host).

## Isolated Harnesses (`quic_adversary.py`, `multi_client_harness.py`, `stage3_evaluators.py`, `stage4a_dispersion.py`, `stage4b_audit.py`)
- `assert_isolated_loopback` restricts UDP binds to `127.0.0.0/8` or `::1`; `AF_UNIX` uses private mode-`0700` `/tmp/qr_*` directories cleaned up on shutdown. Default host interfaces and `/etc/resolv.conf` are never modified.
- `TokenRotationSweepEvaluator`, `RateLimitingEvaluationHarness`, and `LossReorderRecoverySweepEvaluator` produce deterministic raw JSON telemetry under `data/stage3_results.json`.
- `QuicDispersionAndScalingAnalyzer` (`stage4a_dispersion.py`) provides pure-stdlib 20-trial quantile dispersion (`P25/P50/P75/P95/P99`, IQR, CV, Student-$t$ and 10,000-resample percentile bootstrap 95% CIs), tie-corrected Mann-Whitney U and two-sided exact Fisher tests with Holm-Bonferroni correction, `w=1..16` shared-`RLock`/GIL contention sweeps across RFC 5737 / RFC 2544 prefixes, and barrier-synchronized 16-thread Retry token replay races archived in `data/stage4a_results.json`.
- `QuicSecurityProofAuditor` (`stage4b_audit.py`) executes high-power `n=200/arm` loss sweeps with 95% Wilson CIs, the 8-invariant (`INV-1` through `INV-8`, `304/304` trials) property-based audit, and the combined simultaneous stress matrix archived in `data/stage4b_results.json`.
