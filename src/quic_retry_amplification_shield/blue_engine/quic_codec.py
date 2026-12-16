"""Zero-dependency RFC 9000 QUIC wire codec and RFC 9001 OpenSSL C cryptographic primitives."""

from __future__ import annotations

import hmac
import struct
from typing import Dict, Tuple

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

from ..models import PacketType, QuicPacket

QUIC_V1_VERSION = 0x00000001

# RFC 9001 Section 5.2: Initial salt for QUIC v1
INITIAL_SALT_V1 = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")

# RFC 9001 Section 5.8: Fixed AES-128-GCM key and nonce for QUIC v1 Retry Integrity Tag
RETRY_INTEGRITY_KEY_V1 = bytes.fromhex("be0c690b9f66575a1d766b54e368c84e")
RETRY_INTEGRITY_NONCE_V1 = bytes.fromhex("461599d35d632bf2239825bb")

_RETRY_AEAD_V1 = AESGCM(RETRY_INTEGRITY_KEY_V1)

# RFC 9000 Section 19.17 & 19.18: Path Validation frame types
PATH_CHALLENGE_FRAME_TYPE = 0x1A
PATH_RESPONSE_FRAME_TYPE = 0x1B

_LONG_TYPE_TO_CODE = {
    PacketType.INITIAL: 0,
    PacketType.ZERO_RTT: 1,
    PacketType.HANDSHAKE: 2,
    PacketType.RETRY: 3,
}
_CODE_TO_LONG_TYPE = {code: ptype for ptype, code in _LONG_TYPE_TO_CODE.items()}


def encode_varint(value: int) -> bytes:
    """Encode an integer using RFC 9000 Section 16 Variable-Length Integer encoding."""
    if value < 0 or value > 4611686018427387903:
        raise ValueError(f"varint out of RFC 9000 62-bit range: {value}")
    if value <= 63:
        return struct.pack("!B", value)
    if value <= 16383:
        return struct.pack("!H", 0x4000 | value)
    if value <= 1073741823:
        return struct.pack("!I", 0x80000000 | value)
    return struct.pack("!Q", 0xC000000000000000 | value)


def decode_varint(buf: bytes, offset: int = 0) -> Tuple[int, int]:
    """Decode an RFC 9000 Section 16 Variable-Length Integer and return (value, next_offset)."""
    if offset >= len(buf):
        raise ValueError("truncated varint")
    first = buf[offset]
    prefix = first >> 6
    length = 1 << prefix
    if offset + length > len(buf):
        raise ValueError("truncated multi-byte varint")
    raw = int.from_bytes(buf[offset : offset + length], "big")
    mask = (1 << (8 * length - 2)) - 1
    return raw & mask, offset + length


def hkdf_extract_sha256(salt: bytes, ikm: bytes) -> bytes:
    """RFC 5869 HKDF-Extract using SHA-256 (returns 32-byte PRK)."""
    return hmac.new(salt, ikm, "sha256").digest()


def hkdf_expand_label(secret: bytes, label: bytes, context: bytes, length: int) -> bytes:
    """RFC 8446 Section 7.1 / RFC 9001 Section 5.1 HKDF-Expand-Label."""
    full_label = b"tls13 " + label
    hkdf_label = (
        struct.pack("!H", length)
        + struct.pack("!B", len(full_label))
        + full_label
        + struct.pack("!B", len(context))
        + context
    )
    return HKDFExpand(
        algorithm=hashes.SHA256(),
        length=length,
        info=hkdf_label,
    ).derive(secret)


def derive_initial_secrets_v1(client_dcid: bytes) -> Dict[str, Dict[str, bytes]]:
    """Derive RFC 9001 Section 5.2 QUIC v1 client and server Initial keys, IVs, and HP keys."""
    initial_secret = hkdf_extract_sha256(INITIAL_SALT_V1, client_dcid)
    out: Dict[str, Dict[str, bytes]] = {}
    for role, label in (("client", b"client in"), ("server", b"server in")):
        role_secret = hkdf_expand_label(initial_secret, label, b"", 32)
        out[role] = {
            "secret": role_secret,
            "key": hkdf_expand_label(role_secret, b"quic key", b"", 16),
            "iv": hkdf_expand_label(role_secret, b"quic iv", b"", 12),
            "hp": hkdf_expand_label(role_secret, b"quic hp", b"", 16),
        }
    return out


class QuicWireCodec:
    """RFC 9000 wire encoder/decoder and RFC 9001 Retry Integrity Tag verifier."""

    @staticmethod
    def compute_retry_integrity_tag(original_dcid: bytes, retry_packet_without_tag: bytes) -> bytes:
        """Compute RFC 9001 Section 5.8 AES-128-GCM Retry Integrity Tag over the pseudo-packet."""
        if len(original_dcid) > 20:
            raise ValueError("ODCID exceeds 20-byte RFC 9000 v1 maximum")
        pseudo_packet = bytes([len(original_dcid)]) + original_dcid + retry_packet_without_tag
        return _RETRY_AEAD_V1.encrypt(RETRY_INTEGRITY_NONCE_V1, b"", pseudo_packet)

    @staticmethod
    def verify_retry_integrity_tag(original_dcid: bytes, retry_packet: QuicPacket | bytes) -> bool:
        """Verify RFC 9001 Section 5.8 Retry Integrity Tag in constant time via OpenSSL AES-GCM."""
        raw = retry_packet.raw_bytes if isinstance(retry_packet, QuicPacket) else retry_packet
        if len(raw) < 16 + 7:
            return False
        body = raw[:-16]
        tag = raw[-16:]
        pseudo_packet = bytes([len(original_dcid)]) + original_dcid + body
        try:
            _RETRY_AEAD_V1.decrypt(RETRY_INTEGRITY_NONCE_V1, tag, pseudo_packet)
            return True
        except Exception:
            return False

    @staticmethod
    def encode_retry(
        dcid: bytes,
        scid: bytes,
        retry_token: bytes,
        original_dcid: bytes,
        version: int = QUIC_V1_VERSION,
        unused_bits: int = 0,
    ) -> bytes:
        """Encode an RFC 9000 Section 17.2.5 Retry packet with RFC 9001 Integrity Tag."""
        if len(dcid) > 20 or len(scid) > 20:
            raise ValueError("QUIC v1 CID lengths cannot exceed 20 bytes")
        if not retry_token:
            raise ValueError("RFC 9000 Section 17.2.5 requires a non-empty Retry Token")
        first_byte = 0x80 | 0x40 | (0x03 << 4) | (unused_bits & 0x0F)
        body = (
            struct.pack("!BIB", first_byte, version, len(dcid))
            + dcid
            + struct.pack("!B", len(scid))
            + scid
            + retry_token
        )
        tag = QuicWireCodec.compute_retry_integrity_tag(original_dcid, body)
        return body + tag

    @staticmethod
    def encode_initial(
        dcid: bytes,
        scid: bytes,
        payload: bytes,
        token: bytes = b"",
        packet_number: int = 0,
        pn_len: int = 2,
        version: int = QUIC_V1_VERSION,
        pad_to_min_len: int = 0,
    ) -> bytes:
        """Encode an RFC 9000 Section 17.2.2 Initial packet (optionally padded to >= 1200 B)."""
        if pn_len not in (1, 2, 3, 4):
            raise ValueError("pn_len must be 1..4")
        if len(dcid) > 20 or len(scid) > 20:
            raise ValueError("QUIC v1 CID lengths cannot exceed 20 bytes")
        first_byte = 0x80 | 0x40 | (0x00 << 4) | (pn_len - 1)
        pn_bytes = packet_number.to_bytes(pn_len, "big")
        prefix = (
            struct.pack("!BIB", first_byte, version, len(dcid))
            + dcid
            + struct.pack("!B", len(scid))
            + scid
            + encode_varint(len(token))
            + token
        )
        eff_payload = payload
        if pad_to_min_len > 0:
            # Compute length field size conservatively to hit exact pad_to_min_len
            for len_field_size in (1, 2, 4):
                total_without_pad = len(prefix) + len_field_size + pn_len + len(payload)
                if total_without_pad <= pad_to_min_len:
                    pad_needed = pad_to_min_len - total_without_pad
                    candidate_len = pn_len + len(payload) + pad_needed
                    if len(encode_varint(candidate_len)) == len_field_size:
                        eff_payload = payload + (b"\x00" * pad_needed)
                        break
        length_field = encode_varint(pn_len + len(eff_payload))
        return prefix + length_field + pn_bytes + eff_payload

    @staticmethod
    def encode_zero_rtt(
        dcid: bytes,
        scid: bytes,
        payload: bytes,
        packet_number: int = 1,
        pn_len: int = 2,
        version: int = QUIC_V1_VERSION,
    ) -> bytes:
        """Encode an RFC 9000 Section 17.2.3 0-RTT packet."""
        if pn_len not in (1, 2, 3, 4):
            raise ValueError("pn_len must be 1..4")
        first_byte = 0x80 | 0x40 | (0x01 << 4) | (pn_len - 1)
        pn_bytes = packet_number.to_bytes(pn_len, "big")
        return (
            struct.pack("!BIB", first_byte, version, len(dcid))
            + dcid
            + struct.pack("!B", len(scid))
            + scid
            + encode_varint(pn_len + len(payload))
            + pn_bytes
            + payload
        )

    @staticmethod
    def encode_handshake(
        dcid: bytes,
        scid: bytes,
        payload: bytes,
        packet_number: int = 1,
        pn_len: int = 2,
        version: int = QUIC_V1_VERSION,
    ) -> bytes:
        """Encode an RFC 9000 Section 17.2.4 Handshake packet."""
        if pn_len not in (1, 2, 3, 4):
            raise ValueError("pn_len must be 1..4")
        first_byte = 0x80 | 0x40 | (0x02 << 4) | (pn_len - 1)
        pn_bytes = packet_number.to_bytes(pn_len, "big")
        return (
            struct.pack("!BIB", first_byte, version, len(dcid))
            + dcid
            + struct.pack("!B", len(scid))
            + scid
            + encode_varint(pn_len + len(payload))
            + pn_bytes
            + payload
        )

    @staticmethod
    def encode_short_1rtt(
        dcid: bytes,
        payload: bytes,
        packet_number: int = 1,
        pn_len: int = 2,
        key_phase: int = 0,
    ) -> bytes:
        """Encode an RFC 9000 Section 17.3 1-RTT Short Header packet."""
        if pn_len not in (1, 2, 3, 4):
            raise ValueError("pn_len must be 1..4")
        if len(dcid) > 20:
            raise ValueError("QUIC v1 DCID length cannot exceed 20 bytes")
        first_byte = 0x40 | ((key_phase & 0x01) << 2) | (pn_len - 1)
        pn_bytes = packet_number.to_bytes(pn_len, "big")
        return struct.pack("!B", first_byte) + dcid + pn_bytes + payload

    @staticmethod
    def encode_path_frame(frame_type: int, opaque_data: bytes) -> bytes:
        """Encode an RFC 9000 Section 19.17/19.18 PATH_CHALLENGE or PATH_RESPONSE frame."""
        if frame_type not in (PATH_CHALLENGE_FRAME_TYPE, PATH_RESPONSE_FRAME_TYPE):
            raise ValueError("frame_type must be 0x1A or 0x1B")
        if len(opaque_data) != 8:
            raise ValueError("RFC 9000 PATH_CHALLENGE/PATH_RESPONSE data must be 8 bytes")
        return bytes([frame_type]) + opaque_data

    @staticmethod
    def decode_path_frame(payload: bytes) -> Tuple[int, bytes]:
        """Extract an RFC 9000 PATH_CHALLENGE (0x1A) or PATH_RESPONSE (0x1B) from payload."""
        if len(payload) < 9:
            raise ValueError("truncated path validation frame")
        ftype = payload[0]
        if ftype not in (PATH_CHALLENGE_FRAME_TYPE, PATH_RESPONSE_FRAME_TYPE):
            raise ValueError(f"unexpected frame type: 0x{ftype:02x}")
        return ftype, payload[1:9]

    @staticmethod
    def decode(raw: bytes, short_dcid_len: int = 8) -> QuicPacket:
        """Decode an RFC 9000 Long Header or Short Header QUIC packet."""
        if len(raw) < 2:
            raise ValueError("truncated QUIC packet")
        first_byte = raw[0]
        # RFC 9000 Section 17.2: Fixed bit (0x40) must be set for QUIC v1 packets
        if (first_byte & 0x40) == 0:
            raise ValueError("QUIC Fixed Bit (0x40) not set")

        is_long = (first_byte & 0x80) != 0
        if not is_long:
            pn_len = (first_byte & 0x03) + 1
            needed = 1 + short_dcid_len + pn_len
            if len(raw) < needed:
                raise ValueError("truncated Short Header packet")
            dcid = raw[1 : 1 + short_dcid_len]
            pn_start = 1 + short_dcid_len
            pn = int.from_bytes(raw[pn_start : pn_start + pn_len], "big")
            payload = raw[pn_start + pn_len :]
            return QuicPacket(
                packet_type=PacketType.SHORT_1RTT,
                version=QUIC_V1_VERSION,
                dcid=dcid,
                scid=b"",
                packet_number=pn,
                payload=payload,
                first_byte=first_byte,
                raw_bytes=raw,
            )

        if len(raw) < 7:
            raise ValueError("truncated Long Header packet")
        version = struct.unpack("!I", raw[1:5])[0]
        if version != QUIC_V1_VERSION:
            raise ValueError(f"unsupported QUIC version: 0x{version:08x}")
        long_code = (first_byte >> 4) & 0x03
        ptype = _CODE_TO_LONG_TYPE[long_code]
        offset = 5

        dcid_len = raw[offset]
        offset += 1
        if dcid_len > 20 or offset + dcid_len >= len(raw):
            raise ValueError("invalid DCID length")
        dcid = raw[offset : offset + dcid_len]
        offset += dcid_len

        scid_len = raw[offset]
        offset += 1
        if scid_len > 20 or offset + scid_len > len(raw):
            raise ValueError("invalid SCID length")
        scid = raw[offset : offset + scid_len]
        offset += scid_len

        if ptype == PacketType.RETRY:
            # Retry packet: remaining bytes are Retry Token (>=1 B) + 16-byte Retry Integrity Tag
            if len(raw) - offset < 17:
                raise ValueError("truncated Retry packet (missing token or 16 B tag)")
            retry_token = raw[offset:-16]
            retry_tag = raw[-16:]
            return QuicPacket(
                packet_type=PacketType.RETRY,
                version=version,
                dcid=dcid,
                scid=scid,
                token=retry_token,
                retry_integrity_tag=retry_tag,
                first_byte=first_byte,
                raw_bytes=raw,
            )

        token = b""
        if ptype == PacketType.INITIAL:
            tok_len, offset = decode_varint(raw, offset)
            if offset + tok_len > len(raw):
                raise ValueError("truncated Initial token")
            token = raw[offset : offset + tok_len]
            offset += tok_len

        pkt_len, offset = decode_varint(raw, offset)
        if pkt_len < 1 or offset + pkt_len > len(raw):
            raise ValueError("truncated Long Header payload length")

        pn_len = (first_byte & 0x03) + 1
        if pkt_len < pn_len:
            raise ValueError("Long Header length smaller than packet_number_length")
        pn = int.from_bytes(raw[offset : offset + pn_len], "big")
        payload = raw[offset + pn_len : offset + pkt_len]
        return QuicPacket(
            packet_type=ptype,
            version=version,
            dcid=dcid,
            scid=scid,
            token=token,
            packet_number=pn,
            payload=payload,
            first_byte=first_byte,
            raw_bytes=raw,
        )

    @staticmethod
    def seal_aead(key: bytes, iv: bytes, pn: int, aad: bytes, plaintext: bytes, suite: str = "aes256_gcm") -> bytes:
        """Seal payload with RFC 9001 XOR-IV AEAD (AES-GCM or ChaCha20-Poly1305)."""
        nonce = int.to_bytes(int.from_bytes(iv, "big") ^ pn, 12, "big")
        if suite == "chacha20_poly1305":
            return ChaCha20Poly1305(key).encrypt(nonce, plaintext, aad)
        return AESGCM(key).encrypt(nonce, plaintext, aad)

    @staticmethod
    def open_aead(key: bytes, iv: bytes, pn: int, aad: bytes, ciphertext: bytes, suite: str = "aes256_gcm") -> bytes:
        """Open payload with RFC 9001 XOR-IV AEAD (AES-GCM or ChaCha20-Poly1305)."""
        nonce = int.to_bytes(int.from_bytes(iv, "big") ^ pn, 12, "big")
        if suite == "chacha20_poly1305":
            return ChaCha20Poly1305(key).decrypt(nonce, ciphertext, aad)
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
