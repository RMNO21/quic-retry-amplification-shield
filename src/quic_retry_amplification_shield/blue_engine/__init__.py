"""Blue Engine modules for RFC 9000/9001 QUIC wire framing, Retry validation, and 0-RTT defense."""

from .quic_codec import (
    INITIAL_SALT_V1,
    PATH_CHALLENGE_FRAME_TYPE,
    PATH_RESPONSE_FRAME_TYPE,
    QUIC_V1_VERSION,
    RETRY_INTEGRITY_KEY_V1,
    RETRY_INTEGRITY_NONCE_V1,
    QuicWireCodec,
    decode_varint,
    derive_initial_secrets_v1,
    encode_varint,
    hkdf_expand_label,
    hkdf_extract_sha256,
)
from .retry_shield import (
    AntiAmplificationLedger,
    ConnectionMigrationGuard,
    QuicDefenseEndpoint,
    StatelessRetryTokenEngine,
    ZeroRttStrikeRegister,
)

__all__ = [
    "AntiAmplificationLedger",
    "ConnectionMigrationGuard",
    "INITIAL_SALT_V1",
    "PATH_CHALLENGE_FRAME_TYPE",
    "PATH_RESPONSE_FRAME_TYPE",
    "QUIC_V1_VERSION",
    "QuicDefenseEndpoint",
    "QuicWireCodec",
    "RETRY_INTEGRITY_KEY_V1",
    "RETRY_INTEGRITY_NONCE_V1",
    "StatelessRetryTokenEngine",
    "ZeroRttStrikeRegister",
    "decode_varint",
    "derive_initial_secrets_v1",
    "encode_varint",
    "hkdf_expand_label",
    "hkdf_extract_sha256",
]
