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


@dataclass
class QuicDefenseConfig:
    """Security policy configuration for QUIC address validation and 0-RTT defense."""

    profile_name: str = "full_retry_0rtt_shield"
    require_retry_token: bool = True
    enforce_3x_anti_amplification: bool = True
    enforce_initial_min_1200b: bool = True
    enforce_zero_rtt_strike_register: bool = True
    enforce_path_migration_challenge: bool = True
    token_aead_suite: str = "aes256_gcm"
    token_ttl_s: float = 30.0
    zero_rtt_max_entries: int = 65536
    zero_rtt_epoch_window_s: float = 60.0
    path_challenge_ttl_s: float = 5.0
    unvalidated_server_response_bytes: int = 2400
    validated_server_response_bytes: int = 2400
    retry_scid_len: int = 8
    short_dcid_len: int = 8
    server_initial_secret_hex: Optional[str] = None
    extra_metadata: Dict[str, str] = field(default_factory=dict)
