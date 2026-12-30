# Symbolic Formal Model (`ProVerif`)

This directory holds [`quic_retry_shield.pv`](quic_retry_shield.pv), a Dolev-Yao symbolic model of the QUIC-Retry-Amplification-Shield protocol covering:

1. Post-compromise secrecy of `K2_csprng` when `K1_csprng` is leaked.
2. Contrast reachability of `hkdf_next(K1_ratchet, E2)` when `K1_ratchet` is leaked.
3. Secrecy of `1-RTT` payloads encrypted under the `KeyUpdate` ratcheted secret `ku_next(S_KU0)`.
4. Injective correspondence for `0-RTT` strike-register anti-replay.
5. `tuple_idempotent` Retry binding across `(ip, port, rscid, pn)`.
6. Off-path `PATH_CHALLENGE`/`PATH_RESPONSE` migration authenticity.
7. Pre-AEAD token-burn resistance (`ServerBurnToken` occurs strictly after Gate 3 AEAD verification).

## Modeling Note
Following the Stage 5 audit, `quic_retry_shield.pv` passes explicit packet-number nonces (`n1`, `n2`, `tn`) alongside ciphertexts so the server process executes cleanly rather than blocking on mismatched fresh nonces, and models RFC 9001 Initial keys via the public function `init_key_of(dcid)`. Because Initial keys are publicly derivable, an on-path attacker who observes a valid Retry token can re-wrap it with an altered packet number inside a syntactically valid Initial packet; the token itself remains unforgeable and corrupted ciphertexts fail Gate 3 without triggering `ServerBurnToken`.

## Verification Status
`proverif` is not packaged in the default Ubuntu 24.04 environment used for Stage 4b/5 execution (nor was OCaml/`opam` installed). Per our strict empirical integrity policy, no verification output file is fabricated or checked in here.

To execute locally on a host with ProVerif installed and capture verbatim output:

```bash
proverif formal/quic_retry_shield.pv | tee formal/proverif_output.txt
```
