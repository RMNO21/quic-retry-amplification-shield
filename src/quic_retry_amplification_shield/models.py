"""Core data models and configuration for QUIC-Retry-Amplification-Shield."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, Optional, Tuple


class PacketType(str, Enum):
    """RFC 9000 QUIC packet types."""

    INITIAL = "initial"
    ZERO_RTT = "zero_rtt"
    HANDSHAKE = "handshake"
    RETRY = "retry"
    SHORT_1RTT = "short_1rtt"


class DefenseAction(str, Enum):
    """Action taken by the QUIC Blue Engine."""

    ACCEPT_HANDSHAKE = "accept_handshake"
    ACCEPT_ZERO_RTT = "accept_zero_rtt"
    ACCEPT_1RTT = "accept_1rtt"
    ISSUE_RETRY = "issue_retry"
    ISSUE_PATH_CHALLENGE = "issue_path_challenge"
    ACCEPT_MIGRATION = "accept_migration"
    DROP_SILENT = "drop_silent"
    DROP_AMP_BUDGET = "drop_amp_budget"
    DROP_RATE_LIMIT = "drop_rate_limit"


@dataclass(frozen=True)
class QuicPacket:
    """Parsed QUIC Long or Short header packet representation."""

    packet_type: PacketType
    version: int
    dcid: bytes
    scid: bytes
    token: bytes = b""
    packet_number: int = 0
    payload: bytes = b""
    retry_integrity_tag: bytes = b""
    first_byte: int = 0xC0
    raw_bytes: bytes = b""


@dataclass(frozen=True)
class RetryTokenMetadata:
    """Authenticated metadata decrypted from an RFC 9000 Retry token."""

    epoch: int
    issued_at_us: int
    client_ip: str
    original_dcid: bytes
    retry_scid: bytes


@dataclass(frozen=True)
class EpochRotationEvent:
    """Audit record emitted when the stateless Retry token key rotates."""

    old_epoch: int
    new_epoch: int
    trigger: str
    timestamp_us: int
    key_update_mode: str


@dataclass(frozen=True)
class RateLimitDecision:
    """Decision returned by AmplificationAwareRateLimiter prior to Retry issuance."""

    allowed: bool
    reason: str
    prefix: str
    retry_cost_bytes: int
    penalty_multiplier: float


@dataclass(frozen=True)
class MigrationState:
    """Pending RFC 9000 Section 8.2 path validation state."""

    dcid: bytes
    candidate_addr: Tuple[str, int]
    challenge_data: bytes
    issued_at_us: int
    bytes_received_on_path: int = 0
    bytes_sent_on_path: int = 0


@dataclass(frozen=True)
class DefenseVerdict:
    """Deterministic decision and telemetry returned by QuicDefenseEndpoint."""

    accepted: bool
    action: DefenseAction
    reason: str
    response_bytes: bytes = b""
    latency_us: float = 0.0
    inbound_bytes: int = 0
    outbound_bytes: int = 0
    amplification_ratio: float = 0.0
    validated_addr: bool = False


class TransportMode(str, Enum):
    """Isolated local IPC/loopback transport modes for live socket stress harnesses."""

    LOOPBACK_UDP = "loopback_udp"
    AF_UNIX_DGRAM = "af_unix_dgram"


@dataclass(frozen=True)
class JitterProfile:
    """Stochastic delay, jitter, loss, reordering, and duplication impairment profile."""

    name: str
    mean_delay_ms: float = 0.0
    jitter_std_ms: float = 0.0
    loss_rate: float = 0.0
    reorder_rate: float = 0.0
    dup_rate: float = 0.0
    seed: int = 20261225


@dataclass
class QuicDefenseConfig:
    """Security policy configuration for QUIC address validation and 0-RTT defense."""

    profile_name: str = "full_retry_0rtt_shield"
    require_retry_token: bool = True
    enforce_3x_anti_amplification: bool = True
    enforce_initial_min_1200b: bool = True
    enforce_zero_rtt_strike_register: bool = True
    enforce_path_migration_challenge: bool = True
    enforce_initial_aead_protection: bool = False
    verify_initial_aead_before_retry: bool = True
    initial_cipher_suite: str = "aes128_gcm"
    token_aead_suite: str = "aes256_gcm"
    token_ttl_s: float = 30.0
    token_rotation_interval_s: float = 0.0
    token_max_issues_per_epoch: int = 0
    token_grace_epochs: int = 1
    token_key_update_mode: str = "hkdf_ratchet"
    token_anti_replay_cache_size: int = 0
    token_anti_replay_mode: str = "strict_single_use"
    enable_amp_aware_rate_limit: bool = False
    retry_prefix_rate_per_sec: float = 50.0
    retry_prefix_burst: float = 20.0
    retry_prefix_egress_bps: float = 200_000.0
    retry_prefix_egress_burst_bytes: float = 8_000.0
    retry_global_rate_per_sec: float = 5_000.0
    retry_global_burst: float = 500.0
    validated_prefix_rate_multiplier: float = 1.0
    rate_limit_ipv4_prefix_len: int = 24
    rate_limit_ipv6_prefix_len: int = 48
    rate_limit_max_prefixes: int = 16384
    rate_limit_penalty_cap: float = 4.0
    zero_rtt_max_entries: int = 65536
    zero_rtt_epoch_window_s: float = 60.0
    path_challenge_ttl_s: float = 5.0
    unvalidated_server_response_bytes: int = 2400
    validated_server_response_bytes: int = 2400
    retry_scid_len: int = 8
    short_dcid_len: int = 8
    server_initial_secret_hex: Optional[str] = None
    extra_metadata: Dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class QuantileVarianceSummary:
    """20-trial quantile dispersion and parametric/bootstrap 95% CI summary."""

    operation: str
    suite: str
    trials: int
    samples_per_trial: int
    warmup_samples: int
    mean_us: float
    std_us: float
    trial_std_us: float
    cv: float
    trial_cv: float
    ci95_t_low_us: float
    ci95_t_high_us: float
    ci95_boot_low_us: float
    ci95_boot_high_us: float
    ci95_boot_median_low_us: float
    ci95_boot_median_high_us: float
    p25_us: float
    p50_us: float
    p75_us: float
    iqr_us: float
    p95_us: float
    p99_us: float
    tail_ratio_p99_p50: float
    throughput_ops_s: float


@dataclass(frozen=True)
class HypothesisTestResult:
    """Nonparametric hypothesis test outcome with effect size and Holm-Bonferroni adjustment."""

    comparison: str
    test_name: str
    statistic: float
    p_value: float
    p_holm: float
    effect_size_name: str
    effect_size: float
    n_a: int
    n_b: int
    significant_alpha_005: bool
    note: str = ""


@dataclass(frozen=True)
class ThreadContentionPoint:
    """Multi-thread shared-RLock/GIL contention scaling point on QuicDefenseEndpoint."""

    policy: str
    workers: int
    total_datagrams: int
    attack_datagrams: int
    legit_handshakes: int
    wall_ms: float
    throughput_dps: float
    mean_us: float
    p50_us: float
    p95_us: float
    p99_us: float
    tail_ratio_p99_p50: float
    forged_aead_dropped: int
    rate_limit_dropped: int
    legit_completed: int
    zero_rtt_accepted: int
    zero_rtt_replays_blocked: int
    attack_out_bytes: int
    attack_amp_factor: float

