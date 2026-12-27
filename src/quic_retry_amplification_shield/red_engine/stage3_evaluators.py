"""Stage 3 Red Engine evaluators: token rotation sweeps, rate-limiting stress, and loss/reorder recovery."""

from __future__ import annotations

import os
import socket
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List, Sequence, Tuple

from ..blue_engine.packet_protection import (
    InvalidTag,
    QuicPacketProtection,
    derive_initial_keys_v1,
)
from ..blue_engine.quic_codec import QuicWireCodec
from ..blue_engine.retry_shield import QuicDefenseEndpoint
from ..blue_engine.stage3_controls import KeyUpdatingRetryTokenEngine
from ..models import (
    DefenseAction,
    JitterProfile,
    PacketType,
    QuicDefenseConfig,
    TransportMode,
)
from .multi_client_harness import (
    IsolatedQuicTransportServer,
    NetworkImpairmentProxy,
    ProtectedInitialAttacker,
    QuicStage2Evaluator,
)
from .quic_adversary import _percentile, assert_isolated_loopback


class TokenRotationSweepEvaluator:
    """Empirical sweep over key-updating Retry token modes, grace epochs, replay & compromise models."""

    @staticmethod
    def run_rotation_sweep(
        num_epochs: int = 10,
        grace_values: Sequence[int] = (0, 1, 2),
        modes: Sequence[str] = ("hkdf_ratchet", "csprng"),
        suites: Sequence[str] = ("aes256_gcm", "chacha20_poly1305"),
    ) -> Dict[str, Any]:
        """Sweep epoch rotations measuring grace recovery, eviction, replay, and key-compromise behavior."""
        sweep_rows: List[Dict[str, Any]] = []
        base_us = 1_766_800_000_000_000  # deterministic synthetic clock base

        for suite in suites:
            for mode in modes:
                for grace in grace_values:
                    root = os.urandom(32)
                    engine = KeyUpdatingRetryTokenEngine(
                        aead_suite=suite,
                        token_ttl_s=300.0,
                        secret=root,
                        grace_epochs=grace,
                        key_update_mode=mode,
                        anti_replay_cache_size=4096,
                    )
                    # Warm up OpenSSL AEAD/HKDF path to eliminate cold-start skew on first row
                    _w_eng = KeyUpdatingRetryTokenEngine(aead_suite=suite, secret=root, grace_epochs=grace, key_update_mode=mode)
                    for _ in range(5):
                        _wt = _w_eng.issue_token("192.0.2.1", b"WARMODCI", b"WARMRSCI", now_us=base_us)
                        _w_eng.verify_token(_wt, "192.0.2.1", expected_retry_scid=b"WARMRSCI", now_us=base_us)
                        _w_eng.rotate_secret(now_us=base_us)
                    now_us = base_us
                    issued_history: List[Tuple[int, str, bytes, bytes, bytes]] = []
                    issue_lats: List[float] = []
                    verify_lats: List[float] = []
                    rotate_lats: List[float] = []

                    active_ok = 0
                    active_total = 0
                    grace_ok = 0
                    grace_expected = 0
                    grace_dropped = 0
                    evicted_blocked = 0
                    evicted_total = 0
                    future_blocked = 0
                    future_total = 0
                    ip_mismatch_blocked = 0
                    rscid_mismatch_blocked = 0
                    expired_blocked = 0
                    replay_blocked = 0
                    replay_total = 0

                    for ep_idx in range(num_epochs):
                        ip = f"203.0.113.{(ep_idx % 200) + 1}"
                        odcid = os.urandom(8)
                        rscid = os.urandom(8)
                        t0 = time.perf_counter_ns()
                        tok = engine.issue_token(ip, odcid, rscid, now_us=now_us)
                        issue_lats.append((time.perf_counter_ns() - t0) / 1000.0)
                        issued_history.append((engine.current_epoch, ip, odcid, rscid, tok))

                        # Verify active token
                        active_total += 1
                        t0 = time.perf_counter_ns()
                        ok, reason, _ = engine.verify_token(tok, ip, expected_retry_scid=rscid, now_us=now_us)
                        verify_lats.append((time.perf_counter_ns() - t0) / 1000.0)
                        if ok and reason == "RETRY_TOKEN_VALID":
                            active_ok += 1

                        # Replay active token immediately
                        replay_total += 1
                        r_ok, r_reason, _ = engine.verify_token(tok, ip, expected_retry_scid=rscid, now_us=now_us)
                        if not r_ok and r_reason == "RETRY_TOKEN_REPLAYED":
                            replay_blocked += 1

                        # Negative probes against freshly issued token (dry-run so not consumed)
                        tok_probe = engine.issue_token(ip, odcid, rscid, now_us=now_us)
                        bad_ip_ok, bad_ip_r, _ = engine.verify_token(
                            tok_probe, "198.51.100.99", expected_retry_scid=rscid, now_us=now_us, consume_replay=False
                        )
                        if not bad_ip_ok and bad_ip_r == "RETRY_TOKEN_IP_MISMATCH":
                            ip_mismatch_blocked += 1
                        bad_cid_ok, bad_cid_r, _ = engine.verify_token(
                            tok_probe, ip, expected_retry_scid=os.urandom(8), now_us=now_us, consume_replay=False
                        )
                        if not bad_cid_ok and bad_cid_r == "RETRY_TOKEN_RSCID_MISMATCH":
                            rscid_mismatch_blocked += 1
                        exp_ok, exp_r, _ = engine.verify_token(
                            tok_probe, ip, expected_retry_scid=rscid, now_us=now_us + 301_000_000, consume_replay=False
                        )
                        if not exp_ok and exp_r == "RETRY_TOKEN_EXPIRED":
                            expired_blocked += 1

                        # Rotate epoch
                        if ep_idx < num_epochs - 1:
                            t0 = time.perf_counter_ns()
                            engine.rotate_secret(trigger="manual", now_us=now_us + 1_000_000)
                            rotate_lats.append((time.perf_counter_ns() - t0) / 1000.0)
                            now_us += 1_000_000

                            # Re-test an unconsumed in-flight token from E-1 right after rotation
                            ok_prev, r_prev, _ = engine.verify_token(
                                tok_probe, ip, expected_retry_scid=rscid, now_us=now_us, consume_replay=True
                            )
                            if grace >= 1:
                                grace_expected += 1
                                if ok_prev and r_prev == "RETRY_TOKEN_VALID_GRACE":
                                    grace_ok += 1
                            else:
                                if not ok_prev and r_prev == "RETRY_TOKEN_EVICTED_EPOCH":
                                    grace_dropped += 1

                            # Test evicted epoch (E - grace - 1) if issued
                            evicted_epoch = engine.current_epoch - grace - 1
                            if evicted_epoch >= 1:
                                ev_ip, ev_odcid, ev_rscid = "192.0.2.7", os.urandom(8), os.urandom(8)
                                ev_tok = engine.issue_token(ev_ip, ev_odcid, ev_rscid, now_us=now_us)
                                # Find the genuine historic token for evicted_epoch
                                hist_ep, h_ip, h_odcid, h_rscid, h_tok = issued_history[evicted_epoch - 1]
                                assert hist_ep == evicted_epoch
                                evicted_total += 1
                                ev_ok, ev_r, _ = engine.verify_token(
                                    h_tok, h_ip, expected_retry_scid=h_rscid, now_us=now_us, consume_replay=False
                                )
                                if not ev_ok and ev_r == "RETRY_TOKEN_EVICTED_EPOCH":
                                    evicted_blocked += 1
                                del ev_tok

                            # Test forged future epoch (E + 1)
                            future_total += 1
                            fake_future = (engine.current_epoch + 1).to_bytes(4, "big") + os.urandom(50)
                            f_ok, f_r, _ = engine.verify_token(
                                fake_future, ip, expected_retry_scid=rscid, now_us=now_us, consume_replay=False
                            )
                            if not f_ok and f_r == "RETRY_TOKEN_FUTURE_EPOCH":
                                future_blocked += 1

                    # Note: if grace == 2, verify E-2 also succeeds
                    e_minus_2_ok = None
                    if grace == 2:
                        ep2 = KeyUpdatingRetryTokenEngine(
                            aead_suite=suite,
                            token_ttl_s=300.0,
                            grace_epochs=2,
                            key_update_mode=mode,
                        )
                        t_e1 = ep2.issue_token("203.0.113.10", b"12345678", b"87654321", now_us=base_us)
                        ep2.rotate_secret(now_us=base_us + 1_000_000)
                        ep2.rotate_secret(now_us=base_us + 2_000_000)
                        ok2, r2, _ = ep2.verify_token(
                            t_e1, "203.0.113.10", expected_retry_scid=b"87654321", now_us=base_us + 2_000_000
                        )
                        e_minus_2_ok = bool(ok2 and r2 == "RETRY_TOKEN_VALID_GRACE")

                    issue_lats.sort()
                    verify_lats.sort()
                    rotate_lats.sort()
                    sweep_rows.append(
                        {
                            "aead_suite": suite,
                            "key_update_mode": mode,
                            "grace_epochs": grace,
                            "num_epochs": num_epochs,
                            "active_ok": active_ok,
                            "active_total": active_total,
                            "grace_e1_ok": grace_ok,
                            "grace_e1_expected": grace_expected,
                            "grace_e1_dropped_no_grace": grace_dropped,
                            "grace_e2_verified": e_minus_2_ok,
                            "evicted_blocked": evicted_blocked,
                            "evicted_total": evicted_total,
                            "future_blocked": future_blocked,
                            "future_total": future_total,
                            "ip_mismatch_blocked": ip_mismatch_blocked,
                            "rscid_mismatch_blocked": rscid_mismatch_blocked,
                            "expired_blocked": expired_blocked,
                            "replay_blocked": replay_blocked,
                            "replay_total": replay_total,
                            "issue_mean_us": round(sum(issue_lats) / len(issue_lats), 3),
                            "issue_p99_us": round(_percentile(issue_lats, 99.0), 3),
                            "verify_mean_us": round(sum(verify_lats) / len(verify_lats), 3),
                            "verify_p99_us": round(_percentile(verify_lats, 99.0), 3),
                            "rotate_mean_us": round(sum(rotate_lats) / len(rotate_lats), 3),
                            "rotate_p99_us": round(_percentile(rotate_lats, 99.0), 3),
                        }
                    )

        # Compromise-model audit: leaked K_E -> can adversary forge K_{E+1} tokens?
        compromise_audit: Dict[str, Dict[str, Any]] = {}
        for mode in modes:
            root = os.urandom(32)
            srv = KeyUpdatingRetryTokenEngine(
                aead_suite="aes256_gcm",
                token_ttl_s=300.0,
                secret=root,
                grace_epochs=1,
                key_update_mode=mode,
            )
            leaked_k1 = bytes(srv._key_ring[1])
            srv.rotate_secret(now_us=base_us + 1_000_000)  # server advances to epoch 2
            predicted_k2 = KeyUpdatingRetryTokenEngine.derive_next_epoch_key(leaked_k1, 2)
            forged_eng = KeyUpdatingRetryTokenEngine(
                aead_suite="aes256_gcm",
                token_ttl_s=300.0,
                secret=predicted_k2,
                grace_epochs=0,
                key_update_mode="csprng",
            )
            forged_eng._current_epoch = 2
            forged_eng._key_ring.clear()
            forged_eng._key_ring[2] = bytearray(predicted_k2)
            forged_tok = forged_eng.issue_token(
                "198.51.100.5", b"ODCID123", b"RSCID123", now_us=base_us + 1_000_000
            )
            accepted_cnt = 0
            for _ in range(25):
                ok_f, _, _ = srv.verify_token(
                    forged_tok,
                    "198.51.100.5",
                    expected_retry_scid=b"RSCID123",
                    now_us=base_us + 1_000_000,
                    consume_replay=False,
                )
                if ok_f:
                    accepted_cnt += 1
            compromise_audit[mode] = {
                "forged_e2_accepted_from_leaked_e1": accepted_cnt,
                "forged_e2_attempts": 25,
                "stateless_fleet_sync_without_kms": mode == "hkdf_ratchet",
                "post_compromise_unpredictable": accepted_cnt == 0,
            }

        # Pre-AEAD token-burn DoS test
        ep = QuicDefenseEndpoint(
            QuicDefenseConfig(
                enforce_initial_aead_protection=True,
                verify_initial_aead_before_retry=True,
                token_anti_replay_cache_size=1024,
            )
        )
        cli_addr = ("203.0.113.42", 49152)
        init1, odcid, scid = ProtectedInitialAttacker.craft_protected_initial(pad_to_min_len=1200)
        v1 = ep.process_datagram(init1, cli_addr, now_us=base_us)
        retry_pkt = QuicWireCodec.decode(v1.response_bytes)
        # Attacker steals token from Retry packet and injects corrupted AEAD Initial #2
        bad_init2 = QuicPacketProtection.protect_initial(
            dcid=retry_pkt.scid,
            scid=scid,
            payload_plaintext=b"\x06\x00\x0aATTACKDATA",
            token=retry_pkt.token,
            packet_number=1,
            pad_to_min_len=1200,
            suite="aes128_gcm",
        )
        bad_buf = bytearray(bad_init2)
        bad_buf[-1] ^= 0xFF
        v_burn = ep.process_datagram(bytes(bad_buf), cli_addr, now_us=base_us + 500)
        # Legitimate client now sends authentic Initial #2 with the exact same Retry token
        good_init2, _, _ = ProtectedInitialAttacker.craft_protected_initial(
            dcid=retry_pkt.scid,
            scid=scid,
            token=retry_pkt.token,
            pad_to_min_len=1200,
            packet_number=1,
        )
        v_good = ep.process_datagram(good_init2, cli_addr, now_us=base_us + 1000)
        # Subsequent replay of authentic Initial #2 must be blocked
        v_replay = ep.process_datagram(good_init2, cli_addr, now_us=base_us + 1500)
        token_burn_audit = {
            "corrupted_probe_action": v_burn.action.value,
            "corrupted_probe_reason": v_burn.reason,
            "legit_after_burn_accepted": v_good.accepted,
            "replay_after_legit_blocked": (not v_replay.accepted and v_replay.reason == "RETRY_TOKEN_REPLAYED"),
        }

        return {
            "rotation_sweep": sweep_rows,
            "compromise_model_audit": compromise_audit,
            "token_burn_dos_audit": token_burn_audit,
        }


class RateLimitingEvaluationHarness:
    """Evaluates amplification-aware Retry rate limiting across distributed, shared-NAT & live UDP floods."""

    @staticmethod
    def run_rate_limit_evaluation(
        flood_per_prefix_levels: Sequence[int] = (50, 200, 500, 1000),
        attacker_prefixes: int = 4,
        benign_clients: int = 40,
    ) -> Dict[str, Any]:
        base_us = 1_766_800_000_000_000
        distributed_rows: List[Dict[str, Any]] = []

        # Pre-generate 1,200 B Initial probes to avoid charging attacker generation time to server
        valid_probes = [
            ProtectedInitialAttacker.craft_protected_initial(pad_to_min_len=1200, packet_number=i)[0]
            for i in range(64)
        ]

        policy_defs = (
            ("retry_no_rl", False, False, 1.0),
            ("retry_plus_amp_rl", False, True, 1.0),
            ("aead_plus_amp_rl", True, True, 1.0),
        )

        for flood_per_pfx in flood_per_prefix_levels:
            for policy_name, aead_first, enable_rl, val_mult in policy_defs:
                cfg = QuicDefenseConfig(
                    profile_name=policy_name,
                    require_retry_token=True,
                    enforce_3x_anti_amplification=True,
                    enforce_initial_min_1200b=True,
                    enforce_initial_aead_protection=True,
                    verify_initial_aead_before_retry=aead_first,
                    enable_amp_aware_rate_limit=enable_rl,
                    retry_prefix_rate_per_sec=40.0,
                    retry_prefix_burst=16.0,
                    retry_prefix_egress_bps=10_000.0,
                    retry_prefix_egress_burst_bytes=2_500.0,
                    retry_global_rate_per_sec=1_500.0,
                    retry_global_burst=120.0,
                    validated_prefix_rate_multiplier=val_mult,
                    rate_limit_ipv4_prefix_len=24,
                    validated_server_response_bytes=3600,
                )
                ep = QuicDefenseEndpoint(cfg)
                in_bytes = out_bytes = atk_drops = 0
                now_us = base_us
                atk_lats: List[float] = []
                total_atk = flood_per_pfx * attacker_prefixes

                t_wall0 = time.perf_counter_ns()
                # Interleave spoofed attacker burst across 4 distinct /24 prefixes (198.51.{p}.x) over 250 ms
                step_us = max(1, 250_000 // max(1, total_atk))
                for idx in range(total_atk):
                    pfx_id = idx % attacker_prefixes
                    host_id = ((idx // attacker_prefixes) % 240) + 1
                    addr = (f"198.51.{100 + pfx_id}.{host_id}", 30000 + (idx % 20000))
                    v = ep.process_datagram(valid_probes[idx % len(valid_probes)], addr, now_us=now_us)
                    in_bytes += v.inbound_bytes
                    out_bytes += v.outbound_bytes
                    atk_lats.append(v.latency_us)
                    if v.action == DefenseAction.DROP_RATE_LIMIT:
                        atk_drops += 1
                    now_us += step_us
                wall_ms = (time.perf_counter_ns() - t_wall0) / 1e6

                # Benign clients arrive from clean /24 prefixes (203.0.{10+i}.1)
                benign_ok = 0
                for b_idx in range(benign_clients):
                    b_addr = (f"203.0.{10 + (b_idx % 200)}.{(b_idx % 50) + 1}", 45000 + b_idx)
                    init1, odcid, scid = ProtectedInitialAttacker.craft_protected_initial(
                        pad_to_min_len=1200, packet_number=0
                    )
                    v1 = ep.process_datagram(init1, b_addr, now_us=now_us + b_idx * 1000)
                    if v1.action == DefenseAction.ISSUE_RETRY:
                        retry_pkt = QuicWireCodec.decode(v1.response_bytes)
                        if QuicWireCodec.verify_retry_integrity_tag(odcid, retry_pkt):
                            init2, _, _ = ProtectedInitialAttacker.craft_protected_initial(
                                dcid=retry_pkt.scid,
                                scid=scid,
                                token=retry_pkt.token,
                                pad_to_min_len=1200,
                                packet_number=1,
                            )
                            v2 = ep.process_datagram(init2, b_addr, now_us=now_us + b_idx * 1000 + 200)
                            if v2.accepted and v2.action == DefenseAction.ACCEPT_HANDSHAKE:
                                benign_ok += 1

                atk_lats.sort()
                distributed_rows.append(
                    {
                        "flood_per_prefix": flood_per_pfx,
                        "attacker_prefixes": attacker_prefixes,
                        "total_attack_packets": total_atk,
                        "policy": policy_name,
                        "attack_in_bytes": in_bytes,
                        "attack_out_bytes": out_bytes,
                        "attack_amp_factor": round(out_bytes / in_bytes, 5) if in_bytes else 0.0,
                        "rate_limit_drops": atk_drops,
                        "drop_ratio_pct": round((100.0 * atk_drops / total_atk), 2) if total_atk else 0.0,
                        "retries_issued_attack": ep.stats["retries_issued"] - benign_ok,
                        "benign_ok": benign_ok,
                        "benign_total": benign_clients,
                        "benign_pct": round(100.0 * benign_ok / benign_clients, 2),
                        "attack_wall_ms": round(wall_ms, 2),
                        "attack_mean_us": round(sum(atk_lats) / len(atk_lats), 3),
                        "attack_p99_us": round(_percentile(atk_lats, 99.0), 3),
                        "max_penalty_seen": round(ep.rate_limiter.max_penalty_seen, 2),
                    }
                )

        # Scenario B: Shared-NAT collateral impact (attacker & benign clients share 198.51.100.0/24)
        shared_nat_rows: List[Dict[str, Any]] = []
        nat_policies = (
            ("no_rate_limit", False, 24, 1.0),
            ("strict_prefix_24", True, 24, 1.0),
            ("reserve_prefix_24_2x", True, 24, 2.0),
            ("per_ip_32", True, 32, 1.0),
        )
        for p_name, enable_rl, pfx_len, val_mult in nat_policies:
            cfg = QuicDefenseConfig(
                profile_name=p_name,
                require_retry_token=True,
                enforce_3x_anti_amplification=True,
                enforce_initial_min_1200b=True,
                enforce_initial_aead_protection=True,
                verify_initial_aead_before_retry=False,
                enable_amp_aware_rate_limit=enable_rl,
                retry_prefix_rate_per_sec=20.0,
                retry_prefix_burst=8.0,
                retry_prefix_egress_bps=6_000.0,
                retry_prefix_egress_burst_bytes=2_000.0,
                validated_prefix_rate_multiplier=val_mult,
                rate_limit_ipv4_prefix_len=pfx_len,
            )
            ep = QuicDefenseEndpoint(cfg)
            now_us = base_us
            # Warm up 1 benign client inside 198.51.100.0/24 before attack starts
            warm_addr = ("198.51.100.250", 40001)
            w_init1, w_odcid, w_scid = ProtectedInitialAttacker.craft_protected_initial(pad_to_min_len=1200)
            w_v1 = ep.process_datagram(w_init1, warm_addr, now_us=now_us)
            w_retry = QuicWireCodec.decode(w_v1.response_bytes)
            w_init2, _, _ = ProtectedInitialAttacker.craft_protected_initial(
                dcid=w_retry.scid, scid=w_scid, token=w_retry.token, pad_to_min_len=1200, packet_number=1
            )
            ep.process_datagram(w_init2, warm_addr, now_us=now_us + 100)
            now_us += 5_000

            # Flood 200 spoofed packets from 198.51.100.1..100 over 100 ms, interleaving 20 benign IPs 198.51.100.201..220
            atk_out = atk_in = 0
            benign_ok = 0
            benign_total = 20
            for idx in range(200):
                a_addr = (f"198.51.100.{(idx % 100) + 1}", 32000 + idx)
                va = ep.process_datagram(valid_probes[idx % len(valid_probes)], a_addr, now_us=now_us)
                atk_in += va.inbound_bytes
                atk_out += va.outbound_bytes
                if (idx + 1) % 10 == 0:
                    b_i = (idx + 1) // 10 - 1
                    b_addr = (f"198.51.100.{201 + b_i}", 46000 + b_i)
                    bi1, bodcid, bscid = ProtectedInitialAttacker.craft_protected_initial(pad_to_min_len=1200)
                    bv1 = ep.process_datagram(bi1, b_addr, now_us=now_us + 100)
                    if bv1.action == DefenseAction.ISSUE_RETRY:
                        br = QuicWireCodec.decode(bv1.response_bytes)
                        if QuicWireCodec.verify_retry_integrity_tag(bodcid, br):
                            bi2, _, _ = ProtectedInitialAttacker.craft_protected_initial(
                                dcid=br.scid, scid=bscid, token=br.token, pad_to_min_len=1200, packet_number=1
                            )
                            bv2 = ep.process_datagram(bi2, b_addr, now_us=now_us + 250)
                            if bv2.accepted:
                                benign_ok += 1
                now_us += 500
            shared_nat_rows.append(
                {
                    "policy": p_name,
                    "prefix_len": pfx_len,
                    "validated_reserve_mult": val_mult,
                    "attack_in_bytes": atk_in,
                    "attack_out_bytes": atk_out,
                    "attack_amp_factor": round(atk_out / atk_in, 5) if atk_in else 0.0,
                    "benign_ok": benign_ok,
                    "benign_total": benign_total,
                    "benign_completion_pct": round(100.0 * benign_ok / benign_total, 2),
                    "rate_limit_drops": ep.stats["rate_limit_drops"],
                }
            )

        # Scenario C: Forged-AEAD flood (1,000 packets across 2 /24 prefixes) comparing ordering + RL
        forged_modes = ("flip_tag", "flip_ciphertext", "flip_hp_byte", "random_body")
        forged_probes = [
            ProtectedInitialAttacker.craft_forged_aead_initial(mode=forged_modes[i % 4], pad_to_min_len=1200)
            for i in range(64)
        ]
        forged_rows: List[Dict[str, Any]] = []
        for policy_name, aead_first, enable_rl in (
            ("retry_first_no_rl", False, False),
            ("retry_first_plus_rl", False, True),
            ("aead_first_plus_rl", True, True),
        ):
            ep = QuicDefenseEndpoint(
                QuicDefenseConfig(
                    profile_name=policy_name,
                    require_retry_token=True,
                    enforce_3x_anti_amplification=True,
                    enforce_initial_min_1200b=True,
                    enforce_initial_aead_protection=True,
                    verify_initial_aead_before_retry=aead_first,
                    enable_amp_aware_rate_limit=enable_rl,
                    retry_prefix_rate_per_sec=30.0,
                    retry_prefix_burst=12.0,
                    retry_prefix_egress_bps=8_000.0,
                    retry_prefix_egress_burst_bytes=2_000.0,
                    rate_limit_ipv4_prefix_len=24,
                )
            )
            now_us = base_us
            f_in = f_out = 0
            f_lats: List[float] = []
            for idx in range(1000):
                addr = (f"192.0.{2 + (idx % 2)}.{(idx % 200) + 1}", 35000 + idx)
                v = ep.process_datagram(forged_probes[idx % len(forged_probes)], addr, now_us=now_us)
                f_in += v.inbound_bytes
                f_out += v.outbound_bytes
                f_lats.append(v.latency_us)
                now_us += 250
            f_lats.sort()
            forged_rows.append(
                {
                    "policy": policy_name,
                    "forged_in_bytes": f_in,
                    "forged_out_bytes": f_out,
                    "forged_amp_factor": round(f_out / f_in, 5) if f_in else 0.0,
                    "rate_limit_drops": ep.stats["rate_limit_drops"],
                    "aead_failed": ep.stats["initial_aead_failed"],
                    "retries_issued": ep.stats["retries_issued"],
                    "mean_us": round(sum(f_lats) / len(f_lats), 3),
                    "p99_us": round(_percentile(f_lats, 99.0), 3),
                    "max_penalty_seen": round(ep.rate_limiter.max_penalty_seen, 2),
                }
            )

        # Scenario D: Live isolated 127.0.0.1 / 127.0.0.2 UDP rate-limiting check
        live_udp = RateLimitingEvaluationHarness._run_live_loopback_rl_check()

        return {
            "distributed_prefix_flood": distributed_rows,
            "shared_nat_collateral": shared_nat_rows,
            "forged_aead_flood_rl": forged_rows,
            "live_loopback_udp_rl": live_udp,
        }

    @staticmethod
    def _run_live_loopback_rl_check(attack_packets: int = 200, legit_handshakes: int = 16) -> Dict[str, Any]:
        assert_isolated_loopback("127.0.0.1")
        assert_isolated_loopback("127.0.0.2")
        cfg = QuicDefenseConfig(
            profile_name="live_amp_rl",
            require_retry_token=True,
            enforce_3x_anti_amplification=True,
            enforce_initial_min_1200b=True,
            enforce_initial_aead_protection=True,
            verify_initial_aead_before_retry=False,
            enable_amp_aware_rate_limit=True,
            retry_prefix_rate_per_sec=40.0,
            retry_prefix_burst=20.0,
            retry_prefix_egress_bps=8_000.0,
            retry_prefix_egress_burst_bytes=2_500.0,
            rate_limit_ipv4_prefix_len=32,  # isolate 127.0.0.1 attacker vs 127.0.0.2 benign client
        )
        ep = QuicDefenseEndpoint(cfg)
        srv = IsolatedQuicTransportServer(ep, mode=TransportMode.LOOPBACK_UDP, host="127.0.0.1")
        srv.start()
        try:
            atk_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            atk_sock.bind(("127.0.0.1", 0))
            atk_sock.settimeout(0.01)
            ben_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            ben_sock.bind(("127.0.0.2", 0))
            ben_sock.settimeout(0.15)
            probe, _, _ = ProtectedInitialAttacker.craft_protected_initial(pad_to_min_len=1200)
            for _ in range(attack_packets):
                atk_sock.sendto(probe, srv.address)
            atk_replies = 0
            deadline = time.perf_counter() + 0.08
            while time.perf_counter() < deadline:
                try:
                    data, _ = atk_sock.recvfrom(4096)
                    if data:
                        atk_replies += 1
                except socket.timeout:
                    break

            benign_ok = 0
            for idx in range(legit_handshakes):
                init1, odcid, scid = ProtectedInitialAttacker.craft_protected_initial(
                    pad_to_min_len=1200, packet_number=0
                )
                ben_sock.sendto(init1, srv.address)
                try:
                    resp, _ = ben_sock.recvfrom(4096)
                    cand = QuicWireCodec.decode(resp)
                    if cand.packet_type == PacketType.RETRY and QuicWireCodec.verify_retry_integrity_tag(odcid, cand):
                        init2, rscid, _ = ProtectedInitialAttacker.craft_protected_initial(
                            dcid=cand.scid,
                            scid=scid,
                            token=cand.token,
                            pad_to_min_len=1200,
                            packet_number=1,
                        )
                        ben_sock.sendto(init2, srv.address)
                        resp2, _ = ben_sock.recvfrom(4096)
                        srv_keys = derive_initial_keys_v1(rscid, suite="aes128_gcm")["server"]
                        dec = QuicPacketProtection.unprotect_initial(
                            resp2, keys=srv_keys, suite="aes128_gcm", direction="server"
                        )
                        if dec.packet_type == PacketType.INITIAL:
                            benign_ok += 1
                except (socket.timeout, ValueError, InvalidTag):
                    pass
                time.sleep(0.002)

            atk_sock.close()
            ben_sock.close()
            return {
                "attack_packets_sent": attack_packets,
                "attack_retries_received": atk_replies,
                "server_rate_limit_drops": ep.stats["rate_limit_drops"],
                "attack_amp_factor_upper": round((atk_replies * 111.0) / (attack_packets * 1200.0), 5),
                "legit_handshakes_ok": benign_ok,
                "legit_handshakes_total": legit_handshakes,
            }
        finally:
            srv.stop()


class LossReorderRecoverySweepEvaluator:
    """Parameterized live-socket loss, reordering, duplication & mid-flight token-rotation sweeps."""

    @staticmethod
    def run_loss_rate_sweep(
        loss_rates: Sequence[float] = (0.0, 0.05, 0.10, 0.15, 0.20, 0.25),
        num_clients: int = 8,
        handshakes_per_client: int = 4,
        max_pto_retries: int = 6,
        anti_replay_mode: str = "strict_single_use",
    ) -> List[Dict[str, Any]]:
        profiles = tuple(
            JitterProfile(
                name=f"loss_{int(round(lr * 100)):02d}pct",
                mean_delay_ms=0.5,
                jitter_std_ms=1.0,
                loss_rate=lr,
                reorder_rate=0.10,
                dup_rate=0.02,
                seed=500 + idx,
            )
            for idx, lr in enumerate(loss_rates)
        )
        return LossReorderRecoverySweepEvaluator._run_profiles_with_replay_guard(
            profiles=profiles,
            num_clients=num_clients,
            handshakes_per_client=handshakes_per_client,
            max_pto_retries=max_pto_retries,
            anti_replay_mode=anti_replay_mode,
        )

    @staticmethod
    def run_reorder_dup_sweep(
        reorder_dup_pairs: Sequence[Tuple[float, float]] = (
            (0.0, 0.0),
            (0.10, 0.05),
            (0.25, 0.10),
            (0.40, 0.15),
            (0.50, 0.20),
        ),
        num_clients: int = 8,
        handshakes_per_client: int = 4,
        max_pto_retries: int = 6,
        anti_replay_mode: str = "tuple_idempotent",
    ) -> List[Dict[str, Any]]:
        profiles = tuple(
            JitterProfile(
                name=f"reord_{int(round(rr * 100)):02d}_dup_{int(round(dr * 100)):02d}",
                mean_delay_ms=0.6,
                jitter_std_ms=1.5,
                loss_rate=0.04,
                reorder_rate=rr,
                dup_rate=dr,
                seed=700 + idx,
            )
            for idx, (rr, dr) in enumerate(reorder_dup_pairs)
        )
        return LossReorderRecoverySweepEvaluator._run_profiles_with_replay_guard(
            profiles=profiles,
            num_clients=num_clients,
            handshakes_per_client=handshakes_per_client,
            max_pto_retries=max_pto_retries,
            anti_replay_mode=anti_replay_mode,
        )

    @staticmethod
    def _run_profiles_with_replay_guard(
        profiles: Sequence[JitterProfile],
        num_clients: int,
        handshakes_per_client: int,
        max_pto_retries: int,
        anti_replay_mode: str = "strict_single_use",
    ) -> List[Dict[str, Any]]:
        rows: List[Dict[str, Any]] = []
        for prof in profiles:
            ep = QuicDefenseEndpoint(
                QuicDefenseConfig(
                    profile_name=f"stage3_{prof.name}",
                    require_retry_token=True,
                    enforce_3x_anti_amplification=True,
                    enforce_initial_min_1200b=True,
                    enforce_initial_aead_protection=True,
                    verify_initial_aead_before_retry=True,
                    token_anti_replay_cache_size=4096,
                    token_anti_replay_mode=anti_replay_mode,
                    token_grace_epochs=1,
                )
            )
            srv = IsolatedQuicTransportServer(ep, mode=TransportMode.LOOPBACK_UDP, host="127.0.0.1")
            srv.start()
            proxy = NetworkImpairmentProxy(upstream_addr=srv.address, profile=prof, host="127.0.0.1")
            proxy.start()
            try:
                t0 = time.perf_counter_ns()
                with ThreadPoolExecutor(max_workers=num_clients) as pool:
                    futs = [
                        pool.submit(
                            QuicStage2Evaluator._run_benign_protected_client,
                            TransportMode.LOOPBACK_UDP,
                            proxy.address,
                            None,
                            cid,
                            handshakes_per_client,
                            "aes128_gcm",
                            0.08,
                            max_pto_retries,
                        )
                        for cid in range(num_clients)
                    ]
                    res = [f.result() for f in futs]
                wall_ms = (time.perf_counter_ns() - t0) / 1e6
            finally:
                proxy.stop()
                srv.stop()

            all_lat = sorted(v for r in res for v in r["lat_ms"])
            total_hs = num_clients * handshakes_per_client
            comp = sum(r["completed"] for r in res)
            pto = sum(r["pto_events"] for r in res)
            rows.append(
                {
                    "profile": prof.name,
                    "loss_rate": prof.loss_rate,
                    "reorder_rate": prof.reorder_rate,
                    "dup_rate": prof.dup_rate,
                    "handshakes_completed": comp,
                    "handshakes_total": total_hs,
                    "completion_pct": round(100.0 * comp / total_hs, 2) if total_hs else 0.0,
                    "mean_hs_ms": round(sum(all_lat) / len(all_lat), 3) if all_lat else 0.0,
                    "p50_hs_ms": round(_percentile(all_lat, 50.0), 3) if all_lat else 0.0,
                    "p95_hs_ms": round(_percentile(all_lat, 95.0), 3) if all_lat else 0.0,
                    "p99_hs_ms": round(_percentile(all_lat, 99.0), 3) if all_lat else 0.0,
                    "pto_retries_total": pto,
                    "mean_pto_per_handshake": round(pto / total_hs, 3) if total_hs else 0.0,
                    "server_zero_rtt_accepted": ep.stats["zero_rtt_accepted"],
                    "server_zero_rtt_replays_blocked": ep.stats["zero_rtt_replays_blocked"],
                    "server_retry_replays_blocked": ep.stats["retry_replayed_drops"],
                    "server_retries_issued": ep.stats["retries_issued"],
                    "wall_ms": round(wall_ms, 2),
                    "proxy_stats": dict(proxy.stats),
                }
            )
        return rows

    @staticmethod
    def run_midflight_rotation_recovery(
        num_clients: int = 16,
        grace_values: Sequence[int] = (0, 1, 2),
    ) -> List[Dict[str, Any]]:
        """Measure live-socket handshake survival when Retry keys rotate mid-flight."""
        rows: List[Dict[str, Any]] = []
        for grace in grace_values:
            ep = QuicDefenseEndpoint(
                QuicDefenseConfig(
                    profile_name=f"midflight_grace_{grace}",
                    require_retry_token=True,
                    enforce_3x_anti_amplification=True,
                    enforce_initial_min_1200b=True,
                    enforce_initial_aead_protection=True,
                    verify_initial_aead_before_retry=True,
                    token_grace_epochs=grace,
                    token_key_update_mode="csprng",
                    token_anti_replay_cache_size=2048,
                )
            )
            srv = IsolatedQuicTransportServer(ep, mode=TransportMode.LOOPBACK_UDP, host="127.0.0.1")
            srv.start()
            try:
                socks = []
                pending = []
                # Phase 1: all clients acquire epoch-1 Retry tokens
                for idx in range(num_clients):
                    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    s.bind(("127.0.0.2", 0))
                    s.settimeout(0.15)
                    init1, odcid, scid = ProtectedInitialAttacker.craft_protected_initial(
                        pad_to_min_len=1200, packet_number=0
                    )
                    s.sendto(init1, srv.address)
                    resp, _ = s.recvfrom(4096)
                    retry_pkt = QuicWireCodec.decode(resp)
                    assert QuicWireCodec.verify_retry_integrity_tag(odcid, retry_pkt)
                    socks.append(s)
                    pending.append((s, scid, retry_pkt))

                # Rotate server Retry key mid-flight before clients submit Initial #2!
                ep.token_engine.rotate_secret(trigger="manual")

                # Phase 2: all clients send Initial #2 carrying their epoch-1 Retry token
                first_try_ok = 0
                evicted_drops_initial = ep.stats["retry_evicted_epoch_drops"]
                for s, scid, retry_pkt in pending:
                    init2, rscid, _ = ProtectedInitialAttacker.craft_protected_initial(
                        dcid=retry_pkt.scid,
                        scid=scid,
                        token=retry_pkt.token,
                        pad_to_min_len=1200,
                        packet_number=1,
                    )
                    s.sendto(init2, srv.address)
                    s.settimeout(0.04)
                    try:
                        resp2, _ = s.recvfrom(4096)
                        srv_keys = derive_initial_keys_v1(rscid, suite="aes128_gcm")["server"]
                        dec = QuicPacketProtection.unprotect_initial(
                            resp2, keys=srv_keys, suite="aes128_gcm", direction="server"
                        )
                        if dec.packet_type == PacketType.INITIAL:
                            first_try_ok += 1
                    except (socket.timeout, ValueError, InvalidTag):
                        pass

                for s in socks:
                    s.close()

                rows.append(
                    {
                        "grace_epochs": grace,
                        "clients": num_clients,
                        "first_try_survived": first_try_ok,
                        "first_try_survival_pct": round(100.0 * first_try_ok / num_clients, 2),
                        "grace_accepts": ep.stats["retry_grace_accepts"],
                        "evicted_epoch_drops": ep.stats["retry_evicted_epoch_drops"] - evicted_drops_initial,
                    }
                )
            finally:
                srv.stop()
        return rows


__all__ = [
    "LossReorderRecoverySweepEvaluator",
    "RateLimitingEvaluationHarness",
    "TokenRotationSweepEvaluator",
]
