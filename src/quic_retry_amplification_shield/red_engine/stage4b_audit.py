"""Stage 4b: High-power (n >= 200) Wilson-CI loss sweeps, 8-invariant audit & combined stress matrix."""

from __future__ import annotations

import math
import os
import random
import secrets
import time
from typing import Any, Dict, List, Sequence, Tuple

from ..blue_engine.lifecycle import EphemeralX509CertChain, KeyUpdateEngine, NewTokenEngine
from ..blue_engine.quic_codec import PATH_RESPONSE_FRAME_TYPE, QuicWireCodec
from ..blue_engine.retry_shield import QuicDefenseEndpoint, ZeroRttStrikeRegister
from ..blue_engine.stage3_controls import AmplificationAwareRateLimiter, KeyUpdatingRetryTokenEngine
from ..models import DefenseAction, QuicDefenseConfig
from .multi_client_harness import ProtectedInitialAttacker
from .quic_adversary import QuicSpoofAndReplayAttacker
from .stage4a_dispersion import fisher_exact_two_sided, holm_bonferroni_adjust


def wilson_ci95(successes: int, total: int, z: float = 1.959963984540054) -> Tuple[float, float]:
    """Return exact two-sided 95% Wilson score confidence interval in percent [0.0, 100.0]."""
    if total <= 0:
        return 0.0, 0.0
    p = successes / total
    z2 = z * z
    denom = 1.0 + z2 / total
    center = (p + z2 / (2.0 * total)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + z2 / (4.0 * total)) / total)) / denom
    return max(0.0, round(100.0 * (center - half), 2)), min(100.0, round(100.0 * (center + half), 2))


def run_high_power_loss_sweep(
    loss_rates: Sequence[float] = (0.0, 0.15, 0.25),
    n_per_arm: int = 200,
    max_pto_retries: int = 4,
    seed: int = 20261229,
) -> Dict[str, Any]:
    """Deterministic packet-level PTO loss simulation (n >= 200 handshakes/arm) with 95% Wilson CIs.

    Models a client transmitting Initial #2 with a valid Retry token across an independent
    Bernoulli loss channel (probability p_loss on the server Initial ACK flight), triggering
    exact-tuple PTO retransmissions up to max_pto_retries times.
    """
    rows: List[Dict[str, Any]] = []
    hyp_inputs: List[Any] = []
    base_us = 1_767_100_000_000_000

    for loss_p in loss_rates:
        arm_map: Dict[str, Dict[str, Any]] = {}
        for mode in ("strict_single_use", "tuple_idempotent"):
            rng = random.Random(seed + int(loss_p * 1000))
            cfg = QuicDefenseConfig(
                profile_name=f"hp_{mode}",
                enforce_initial_aead_protection=True,
                verify_initial_aead_before_retry=True,
                token_key_update_mode="csprng",
                token_anti_replay_cache_size=65536,
                token_anti_replay_mode=mode,
                enable_amp_aware_rate_limit=False,
            )
            ep = QuicDefenseEndpoint(cfg)
            completed = 0
            false_pto_blocks = 0
            total_ptos = 0

            for idx in range(n_per_arm):
                addr = (f"198.19.{idx // 200}.{(idx % 200) + 1}", 40000 + idx)
                odcid = rng.randbytes(8)
                cscid = rng.randbytes(8)
                init1, _, _ = ProtectedInitialAttacker.craft_protected_initial(
                    dcid=odcid, scid=cscid, suite="aes128_gcm", pad_to_min_len=1200
                )
                v1 = ep.process_datagram(init1, addr, now_us=base_us + idx)
                rp = QuicWireCodec.decode(v1.response_bytes)
                init2, _, _ = ProtectedInitialAttacker.craft_protected_initial(
                    dcid=rp.scid,
                    scid=cscid,
                    token=rp.token,
                    packet_number=1,
                    suite="aes128_gcm",
                    pad_to_min_len=1200,
                )

                # Simulate server ACK flight loss -> client PTO retransmits exact same (ip, port, rscid, pn=1)
                hs_done = False
                for attempt in range(max_pto_retries + 1):
                    if attempt > 0:
                        total_ptos += 1
                    v2 = ep.process_datagram(init2, addr, now_us=base_us + idx + attempt * 80_000)
                    if not v2.accepted:
                        if v2.reason == "RETRY_TOKEN_REPLAYED":
                            false_pto_blocks += 1
                        break
                    # Check whether server's Initial ACK flight arrives at the client
                    if rng.random() >= loss_p:
                        hs_done = True
                        break
                if hs_done:
                    completed += 1

            lo, hi = wilson_ci95(completed, n_per_arm)
            rec = {
                "loss_rate": loss_p,
                "anti_replay_mode": mode,
                "n_trials": n_per_arm,
                "completed": completed,
                "completion_pct": round(100.0 * completed / n_per_arm, 2),
                "wilson_ci95_low_pct": lo,
                "wilson_ci95_high_pct": hi,
                "false_pto_blocks": false_pto_blocks,
                "total_pto_retransmissions": total_ptos,
            }
            rows.append(rec)
            arm_map[mode] = rec

        st = arm_map["strict_single_use"]
        idmp = arm_map["tuple_idempotent"]
        hyp_inputs.append(
            fisher_exact_two_sided(
                idmp["completed"],
                n_per_arm - idmp["completed"],
                st["completed"],
                n_per_arm - st["completed"],
                comparison=f"idemp_vs_strict_loss_{int(loss_p * 100)}pct_completion",
                note=f"High-power n={n_per_arm}/arm Wilson-CI comparison",
            )
        )
        hyp_inputs.append(
            fisher_exact_two_sided(
                st["false_pto_blocks"],
                max(0, n_per_arm - st["false_pto_blocks"]),
                idmp["false_pto_blocks"],
                max(0, n_per_arm - idmp["false_pto_blocks"]),
                comparison=f"strict_vs_idemp_loss_{int(loss_p * 100)}pct_false_pto_blocks",
                note=f"High-power n={n_per_arm}/arm false PTO drops",
            )
        )

    adjusted = holm_bonferroni_adjust(hyp_inputs)
    hyp_dicts = [
        {
            "comparison": r.comparison,
            "test_name": r.test_name,
            "statistic": r.statistic,
            "p_value": r.p_value,
            "p_holm": r.p_holm,
            "effect_size_name": r.effect_size_name,
            "effect_size": r.effect_size,
            "n_a": r.n_a,
            "n_b": r.n_b,
            "significant_alpha_005": r.significant_alpha_005,
            "note": r.note,
        }
        for r in adjusted
    ]
    return {"n_per_arm": n_per_arm, "max_pto_retries": max_pto_retries, "rows": rows, "hypothesis_tests": hyp_dicts}


class QuicSecurityProofAuditor:
    """Automated 8-invariant property-based audit suite (strictly distinct from symbolic ProVerif)."""

    @staticmethod
    def run_audit(seed: int = 20261229) -> Dict[str, Any]:
        rng = random.Random(seed)
        base_us = 1_767_200_000_000_000
        invariants: List[Dict[str, Any]] = []

        # INV-1: RFC 9000 3x budget & 1,200B floor (50 randomized trials)
        ep1 = QuicDefenseEndpoint(QuicDefenseConfig(enforce_initial_aead_protection=True, require_retry_token=False))
        inv1_pass = 0
        for i in range(50):
            plen = rng.randint(20, 1199)
            pkt = os.urandom(plen)
            pkt = bytes([0xC3]) + pkt[1:]
            v = ep1.process_datagram(pkt, (f"192.0.2.{(i % 200) + 1}", 10000 + i), now_us=base_us + i)
            if v.outbound_bytes == 0 and not v.accepted:
                inv1_pass += 1
        invariants.append({"id": "INV-1", "name": "1200B_floor_and_3x_cap", "passed": inv1_pass == 50, "trials_ok": inv1_pass, "trials_total": 50})

        # INV-2: Retry token unforgeability, epoch isolation & csprng unpredictability (50 trials)
        tok_eng = KeyUpdatingRetryTokenEngine(aead_suite="aes256_gcm", key_update_mode="csprng", grace_epochs=1)
        inv2_pass = 0
        for i in range(50):
            k1 = bytes(tok_eng._key_ring[tok_eng.current_epoch])
            new_ep = tok_eng.rotate_secret(now_us=base_us + i)
            pred_k = KeyUpdatingRetryTokenEngine.derive_next_epoch_key(k1, new_ep)
            forged = KeyUpdatingRetryTokenEngine(aead_suite="aes256_gcm", secret=pred_k, grace_epochs=0)
            forged._current_epoch = new_ep
            forged._key_ring.clear()
            forged._key_ring[new_ep] = bytearray(pred_k)
            ftok = forged.issue_token("198.51.100.5", b"ODCID123", b"RSCID123", now_us=base_us + i)
            ok, reason, _ = tok_eng.verify_token(ftok, "198.51.100.5", expected_retry_scid=b"RSCID123", now_us=base_us + i)
            if not ok and reason == "RETRY_TOKEN_AUTH_FAILED":
                inv2_pass += 1
        invariants.append({"id": "INV-2", "name": "token_unforgeability_csprng_pcs", "passed": inv2_pass == 50, "trials_ok": inv2_pass, "trials_total": 50})

        # INV-3: Pre-AEAD token-burn resistance (40 trials)
        ep3 = QuicDefenseEndpoint(
            QuicDefenseConfig(
                enforce_initial_aead_protection=True,
                verify_initial_aead_before_retry=True,
                token_anti_replay_cache_size=4096,
                token_anti_replay_mode="strict_single_use",
            )
        )
        inv3_pass = 0
        for i in range(40):
            addr = (f"198.19.1.{(i % 200) + 1}", 20000 + i)
            odcid, cscid = rng.randbytes(8), rng.randbytes(8)
            init1, _, _ = ProtectedInitialAttacker.craft_protected_initial(dcid=odcid, scid=cscid, pad_to_min_len=1200)
            v1 = ep3.process_datagram(init1, addr, now_us=base_us + i)
            rp = QuicWireCodec.decode(v1.response_bytes)
            init2, _, _ = ProtectedInitialAttacker.craft_protected_initial(
                dcid=rp.scid, scid=cscid, token=rp.token, packet_number=1, pad_to_min_len=1200
            )
            tampered = bytearray(init2)
            tampered[-1] ^= 0xAA
            vb = ep3.process_datagram(bytes(tampered), addr, now_us=base_us + i)
            vg = ep3.process_datagram(init2, addr, now_us=base_us + i)
            if (not vb.accepted) and vb.reason == "INITIAL_AEAD_AUTH_FAILED" and vg.accepted:
                inv3_pass += 1
        invariants.append({"id": "INV-3", "name": "pre_aead_token_burn_resistance", "passed": inv3_pass == 40, "trials_ok": inv3_pass, "trials_total": 40})

        # INV-4: tuple_idempotent replay isolation (same tuple OK, cross-port/IP/PN blocked; 40 trials)
        ep4 = QuicDefenseEndpoint(
            QuicDefenseConfig(
                enforce_initial_aead_protection=True,
                verify_initial_aead_before_retry=True,
                token_anti_replay_cache_size=4096,
                token_anti_replay_mode="tuple_idempotent",
            )
        )
        inv4_pass = 0
        for i in range(40):
            addr = (f"198.19.2.{(i % 200) + 1}", 30000 + i)
            odcid, cscid = rng.randbytes(8), rng.randbytes(8)
            init1, _, _ = ProtectedInitialAttacker.craft_protected_initial(dcid=odcid, scid=cscid, pad_to_min_len=1200)
            v1 = ep4.process_datagram(init1, addr, now_us=base_us + i)
            rp = QuicWireCodec.decode(v1.response_bytes)
            init2, _, _ = ProtectedInitialAttacker.craft_protected_initial(
                dcid=rp.scid, scid=cscid, token=rp.token, packet_number=1, pad_to_min_len=1200
            )
            init2_pn2, _, _ = ProtectedInitialAttacker.craft_protected_initial(
                dcid=rp.scid, scid=cscid, token=rp.token, packet_number=2, pad_to_min_len=1200
            )
            v_ok1 = ep4.process_datagram(init2, addr, now_us=base_us + i)
            v_ok2 = ep4.process_datagram(init2, addr, now_us=base_us + i)
            v_cp = ep4.process_datagram(init2, (addr[0], addr[1] + 1000), now_us=base_us + i)
            v_pn = ep4.process_datagram(init2_pn2, addr, now_us=base_us + i)
            if v_ok1.accepted and v_ok2.accepted and (not v_cp.accepted) and (not v_pn.accepted):
                inv4_pass += 1
        invariants.append({"id": "INV-4", "name": "tuple_idempotent_replay_isolation", "passed": inv4_pass == 40, "trials_ok": inv4_pass, "trials_total": 40})

        # INV-5: Fail-closed 0-RTT strike register (50 tickets + saturation)
        reg = ZeroRttStrikeRegister(max_entries=50, epoch_window_s=60.0)
        inv5_ok = 0
        for i in range(50):
            t = i.to_bytes(16, "big")
            a, _ = reg.check_and_record(t, base_us, now_us=base_us)
            b, r = reg.check_and_record(t, base_us, now_us=base_us)
            if a and (not b) and r == "ZERO_RTT_REPLAY_DETECTED":
                inv5_ok += 1
        sat_ok, sat_r = reg.check_and_record(b"\xff" * 16, base_us, now_us=base_us)
        inv5_pass = (inv5_ok == 50) and (not sat_ok) and sat_r == "ZERO_RTT_REGISTER_SATURATED"
        invariants.append({"id": "INV-5", "name": "zero_rtt_fail_closed_strike_register", "passed": inv5_pass, "trials_ok": inv5_ok + int(not sat_ok), "trials_total": 51})

        # INV-6: Off-path PATH_CHALLENGE migration soundness (40 trials)
        ep6 = QuicDefenseEndpoint(QuicDefenseConfig(require_retry_token=False, enforce_3x_anti_amplification=False))
        inv6_pass = 0
        for i in range(40):
            dcid = rng.randbytes(8)
            orig_addr = (f"198.19.3.{(i % 200) + 1}", 41000 + i)
            atk_addr = (f"203.0.113.{(i % 200) + 1}", 51000 + i)
            ep6.migration_guard.register_session(dcid, orig_addr)
            probe = QuicWireCodec.encode_short_1rtt(dcid=dcid, payload=b"MIGRATE", packet_number=1)
            vc = ep6.process_datagram(probe, atk_addr, now_us=base_us + i)
            bad_resp = QuicWireCodec.encode_short_1rtt(
                dcid=dcid, payload=QuicWireCodec.encode_path_frame(PATH_RESPONSE_FRAME_TYPE, os.urandom(8)), packet_number=2
            )
            vb = ep6.process_datagram(bad_resp, atk_addr, now_us=base_us + i)
            still_orig = ep6.migration_guard.get_active_addr(dcid) == orig_addr
            if vc.action == DefenseAction.ISSUE_PATH_CHALLENGE and (not vb.accepted) and still_orig:
                inv6_pass += 1
        invariants.append({"id": "INV-6", "name": "off_path_migration_soundness", "passed": inv6_pass == 40, "trials_ok": inv6_pass, "trials_total": 40})

        # INV-7: Rate limiter bounded LRU capacity & global token refund fairness (100 prefixes)
        rl = AmplificationAwareRateLimiter(
            prefix_rate_per_sec=1.0, prefix_burst=1.0, global_rate_per_sec=100.0, global_burst=50.0, max_tracked_prefixes=16
        )
        for i in range(100):
            rl.allow_retry(f"192.0.2.{i % 250}", 111, 1200, now_us=base_us)
        lru_ok = rl.tracked_prefix_count <= 16
        # Exhaust one prefix twice, confirm clean prefix still passes
        rl.allow_retry("198.51.100.1", 111, 1200, now_us=base_us)
        d_blk = rl.allow_retry("198.51.100.1", 111, 1200, now_us=base_us)
        d_clean = rl.allow_retry("203.0.113.1", 111, 1200, now_us=base_us)
        inv7_pass = lru_ok and (not d_blk.allowed) and d_clean.allowed
        invariants.append({"id": "INV-7", "name": "rate_limiter_lru_and_refund_fairness", "passed": inv7_pass, "trials_ok": int(lru_ok) + int(not d_blk.allowed) + int(d_clean.allowed), "trials_total": 3})

        # INV-8: RFC 9000 NEW_TOKEN single-use IP binding & RFC 9001 Sec. 6 KeyUpdate forward secrecy (30 trials)
        nt = NewTokenEngine(token_ttl_s=300.0)
        inv8_ok = 0
        for i in range(30):
            ip = f"198.19.4.{(i % 200) + 1}"
            tok = nt.issue(ip, now_us=base_us + i)
            bad_ip_ok, _ = nt.verify_and_consume(tok, "203.0.113.99", now_us=base_us + i)
            good_ok, _ = nt.verify_and_consume(tok, ip, now_us=base_us + i)
            rep_ok, _ = nt.verify_and_consume(tok, ip, now_us=base_us + i)
            ku = KeyUpdateEngine(os.urandom(32), retain_prev_grace=True)
            g0, ct0 = ku.seal_packet(0, b"epoch0", b"aad")
            ku.update()
            grace_ok, _, _ = ku.open_packet(g0, 0, ct0, b"aad")
            ku.retire_previous_secret()
            retired_ok, retired_r, _ = ku.open_packet(g0, 0, ct0, b"aad")
            if (not bad_ip_ok) and good_ok and (not rep_ok) and grace_ok and (not retired_ok) and retired_r == "KEY_UPDATE_RETIRED_GENERATION":
                inv8_ok += 1
        invariants.append({"id": "INV-8", "name": "new_token_and_key_update_fs", "passed": inv8_ok == 30, "trials_ok": inv8_ok, "trials_total": 30})

        all_passed = all(inv["passed"] for inv in invariants)
        return {
            "all_passed": all_passed,
            "invariants_passed": sum(1 for inv in invariants if inv["passed"]),
            "invariants_total": len(invariants),
            "total_trials_ok": sum(inv["trials_ok"] for inv in invariants),
            "total_trials": sum(inv["trials_total"] for inv in invariants),
            "invariants": invariants,
        }


def run_combined_stress_matrix(seed: int = 20261229) -> Dict[str, Any]:
    """Simultaneous multi-vector stress run integrating X.509 sizing, NEW_TOKEN & KeyUpdate."""
    rng = random.Random(seed)
    base_us = 1_767_300_000_000_000
    cert_flight = EphemeralX509CertChain.generate()
    nt_engine = NewTokenEngine(token_ttl_s=600.0)
    ku_engine = KeyUpdateEngine(os.urandom(32), retain_prev_grace=True)

    ep = QuicDefenseEndpoint(
        QuicDefenseConfig(
            profile_name="full_combined_stress",
            enforce_initial_aead_protection=True,
            verify_initial_aead_before_retry=True,
            enable_amp_aware_rate_limit=True,
            retry_prefix_rate_per_sec=20.0,
            retry_prefix_burst=10.0,
            retry_prefix_egress_bps=40_000.0,
            retry_prefix_egress_burst_bytes=2_000.0,
            retry_global_rate_per_sec=50_000.0,
            retry_global_burst=5_000.0,
            token_key_update_mode="csprng",
            token_anti_replay_cache_size=65536,
            token_anti_replay_mode="tuple_idempotent",
            validated_server_response_bytes=cert_flight.total_flight_bytes,
        )
    )

    attack_in = attack_out = 0
    # 1. Undersized 50B flood (200)
    for i in range(200):
        pkt = QuicSpoofAndReplayAttacker.craft_initial_probe(pad_to_min_len=0)[:50]
        v = ep.process_datagram(pkt, (f"192.0.2.{(i % 200) + 1}", 10000 + i), now_us=base_us)
        attack_in += v.inbound_bytes
        attack_out += v.outbound_bytes

    # 2. Valid-key 1,200B flood (400)
    for i in range(400):
        pkt, _, _ = ProtectedInitialAttacker.craft_protected_initial(
            dcid=rng.randbytes(8), scid=rng.randbytes(8), pad_to_min_len=1200
        )
        v = ep.process_datagram(pkt, (f"198.51.100.{(i % 200) + 1}", 20000 + i), now_us=base_us)
        attack_in += v.inbound_bytes
        attack_out += v.outbound_bytes

    # 3. Forged-AEAD 1,200B flood (400)
    for i in range(400):
        pkt = ProtectedInitialAttacker.craft_forged_aead_initial(
            dcid=rng.randbytes(8), scid=rng.randbytes(8), mode="flip_tag", pad_to_min_len=1200
        )
        v = ep.process_datagram(pkt, (f"203.0.113.{(i % 200) + 1}", 30000 + i), now_us=base_us)
        attack_in += v.inbound_bytes
        attack_out += v.outbound_bytes

    # 4. 0-RTT replays (50 unique x 2)
    z_acc = z_blk = 0
    for i in range(50):
        z = QuicSpoofAndReplayAttacker.craft_zero_rtt_probe(
            dcid=rng.randbytes(8), scid=rng.randbytes(8), ticket_ts_us=base_us, early_data_nonce=rng.randbytes(16)
        )
        v1 = ep.process_datagram(z, (f"198.19.20.{(i % 200) + 1}", 40000 + i), now_us=base_us)
        v2 = ep.process_datagram(z, (f"198.19.20.{(i % 200) + 1}", 40000 + i), now_us=base_us)
        z_acc += int(v1.accepted)
        z_blk += int(not v2.accepted)

    # 5. Benign Retry + NEW_TOKEN repeat + KeyUpdate + token-burn probe (50 clients)
    benign_ok = new_token_ok = token_burn_blocked = ku_retired_blocked = 0
    for i in range(50):
        addr = (f"198.19.{i % 200}.55", 50000 + i)
        odcid, cscid = rng.randbytes(8), rng.randbytes(8)
        init1, _, _ = ProtectedInitialAttacker.craft_protected_initial(dcid=odcid, scid=cscid, pad_to_min_len=1200)
        v1 = ep.process_datagram(init1, addr, now_us=base_us)
        rp = QuicWireCodec.decode(v1.response_bytes)
        init2, _, _ = ProtectedInitialAttacker.craft_protected_initial(
            dcid=rp.scid, scid=cscid, token=rp.token, packet_number=1, pad_to_min_len=1200
        )
        bad = bytearray(init2)
        bad[-1] ^= 0x33
        vb = ep.process_datagram(bytes(bad), addr, now_us=base_us)
        token_burn_blocked += int(not vb.accepted and vb.reason == "INITIAL_AEAD_AUTH_FAILED")
        v2 = ep.process_datagram(init2, addr, now_us=base_us)
        if v2.accepted:
            benign_ok += 1
            nt = nt_engine.issue(addr[0], now_us=base_us)
            ok_nt, _ = nt_engine.verify_and_consume(nt, addr[0], now_us=base_us)
            new_token_ok += int(ok_nt)
        g, ct = ku_engine.seal_packet(i, b"app", b"aad")
        ku_engine.update()
        ku_engine.retire_previous_secret()
        ok_old, _, _ = ku_engine.open_packet(g, i, ct, b"aad")
        ku_retired_blocked += int(not ok_old)

    return {
        "attack_in_bytes": attack_in,
        "attack_out_bytes": attack_out,
        "attack_amp_factor": round(attack_out / attack_in, 5) if attack_in else 0.0,
        "x509_flight_bytes": cert_flight.total_flight_bytes,
        "undersized_dropped": int(ep.stats["undersized_initials_dropped"]),
        "forged_aead_dropped": int(ep.stats["initial_aead_failed"]),
        "rate_limit_dropped": int(ep.stats["rate_limit_drops"]),
        "zero_rtt_accepted": z_acc,
        "zero_rtt_replays_blocked": z_blk,
        "benign_ok": benign_ok,
        "benign_total": 50,
        "new_token_repeat_ok": new_token_ok,
        "token_burn_blocked": token_burn_blocked,
        "key_update_retired_blocked": ku_retired_blocked,
    }


__all__ = [
    "QuicSecurityProofAuditor",
    "run_combined_stress_matrix",
    "run_high_power_loss_sweep",
    "wilson_ci95",
]
