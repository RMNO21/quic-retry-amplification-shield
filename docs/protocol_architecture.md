# QUIC-Retry-Amplification-Shield Protocol & Defense Architecture

## Threat Model: Spoofed-IP Amplification, 0-RTT Replay, and Path Hijacking
QUIC (RFC 9000) eliminates the TCP 3-way handshake by transporting TLS 1.3 (RFC 9001) inside UDP datagrams. Because UDP lacks a built-in source-IP return-routability check prior to application payload processing, unauthenticated `Initial` packets expose servers to three distinct off-path and reflection vectors:
1. **Asymmetric Initial Reflection Amplification**: An off-path attacker spoofs the victim IP on small `Initial` datagrams (or RFC-minimum 1,200-byte padded `Initial` datagrams) to trigger multi-kilobyte server TLS `ServerHello` / `Certificate` flights (`3.0x` to `72.0x`).
2. **0-RTT Early-Data Replay**: Replaying captured TLS 1.3 `0-RTT` packets against non-idempotent endpoints duplicates state-changing requests unless single-use ticket tracking is enforced.
3. **Off-Path Connection-ID Migration Spoofing**: Spoofing the source IP of a `1-RTT` Short Header packet carrying an active Destination Connection ID (`DCID`) attempts to redirect server traffic toward a victim or hijack the connection path without proving reachability.

## Wire Framing & Cryptographic Primitives (`quic_codec.py`)
1. **RFC 9000 Variable-Length Integers & Header Codec**: `QuicWireCodec` encodes and decodes RFC 9000 Section 16 `1/2/4/8`-byte `varint` fields, Long Header packets (`Initial`, `0-RTT`, `Handshake`, `Retry`), Short Header `1-RTT` packets, and `PATH_CHALLENGE` (`0x1A`) / `PATH_RESPONSE` (`0x1B`) frames.
2. **RFC 9001 Section 5.2 Initial Key Derivation**: `derive_initial_secrets_v1` derives `client in` and `server in` secrets, `quic key`, `quic iv`, and `quic hp` via `HKDF-Extract` (using `INITIAL_SALT_V1`) and `HKDF-Expand-Label` (`tls13 ` prefix), verified against RFC 9001 Appendix A.1.
3. **RFC 9001 Section 5.8 Retry Integrity Tag**: `compute_retry_integrity_tag` and `verify_retry_integrity_tag` compute and verify the 16-byte `AES-128-GCM` Retry Integrity Tag over the RFC 9001 Retry Pseudo-Packet (`ODCID_Len || ODCID || Retry_Without_Tag`) using the fixed QUIC v1 key and nonce.

## Stateful Defense Pipeline (`retry_shield.py`)
`QuicDefenseEndpoint` processes incoming UDP datagrams under `RLock` synchronization through ordered gates:
1. **Fixed-Bit & Initial 1,200-Byte Minimum (RFC 9000 Sec. 14.1)**: Rejects frames lacking Fixed Bit `0x40` and silently drops `Initial` UDP datagrams smaller than `1,200` bytes (`INITIAL_UNDERSIZED_DROP`).
2. **RFC 9000 Sec. 8.1 `3x` Anti-Amplification Ledger (`AntiAmplificationLedger`)**: Tracks `(bytes_received, bytes_sent, validated)` per `(ip, port)` and blocks outbound responses whenever `bytes_sent + planned > 3 * bytes_received` prior to address validation.
3. **Stateless AEAD Retry Token Engine (`StatelessRetryTokenEngine`)**: Issues `~111`-byte `Retry` packets carrying an `AES-256-GCM` or `ChaCha20-Poly1305` encrypted token binding `(epoch, issued_at_us, client_ip, original_dcid, retry_scid)`. Dual-secret epoch rotation (`rotate_secret`) retains `_prev_secret` for zero-downtime `E-1` grace while rejecting cross-IP, wrong-`RSCID`, expired, and `E-2` tokens with zero outbound bytes.
4. **Bounded 0-RTT Strike Register (`ZeroRttStrikeRegister`)**: Records `16`-byte `BLAKE2b` digests of accepted `0-RTT` tickets inside a bounded, epoch-pruned `OrderedDict`. Duplicate submissions are dropped (`ZERO_RTT_REPLAY_DETECTED`), and bucket saturation fails closed (`ZERO_RTT_REGISTER_SATURATED`) rather than evicting live entries.
5. **Authenticated Connection Migration (`ConnectionMigrationGuard`)**: On any `1-RTT` source address change for an active `DCID`, holds the existing validated path and emits a `64`-bit CSPRNG `PATH_CHALLENGE` (`0x1A`) bounded by the `3x` candidate-path budget until a matching `PATH_RESPONSE` (`0x1B`) arrives (`secrets.compare_digest`).

## Host Network Safety (`quic_adversary.py`)
`assert_isolated_loopback` restricts all live socket bindings (`IsolatedLoopbackQuicServer`) to `127.0.0.0/8` or `::1`, leaving host wireless interfaces (`wlo1`), default gateways, and `/etc/resolv.conf` untouched.
