"""RFC 9001 full QUIC packet and header protection (AEAD_AES_128_GCM, AEAD_AES_256_GCM, ChaCha20-Poly1305)."""

from __future__ import annotations

import struct
from typing import Dict, Optional, Tuple

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

from ..models import PacketType, QuicPacket
from .quic_codec import (
    INITIAL_SALT_V1,
    QUIC_V1_VERSION,
    decode_varint,
    encode_varint,
    hkdf_expand_label,
    hkdf_extract_sha256,
)

SUPPORTED_PACKET_SUITES = ("aes128_gcm", "aes256_gcm", "chacha20_poly1305")
_SUITE_KEY_LEN = {
    "aes128_gcm": 16,
    "aes256_gcm": 32,
    "chacha20_poly1305": 32,
}
_SUITE_HP_LEN = {
    "aes128_gcm": 16,
    "aes256_gcm": 32,
    "chacha20_poly1305": 32,
}


def derive_packet_protection_keys(secret: bytes, suite: str = "aes128_gcm") -> Dict[str, bytes]:
    """Derive RFC 9001 Section 5.1/5.4 packet protection key, IV, and header protection key."""
    if suite not in SUPPORTED_PACKET_SUITES:
        raise ValueError(f"Unsupported QUIC packet protection suite: {suite}")
    return {
        "secret": secret,
        "key": hkdf_expand_label(secret, b"quic key", b"", _SUITE_KEY_LEN[suite]),
        "iv": hkdf_expand_label(secret, b"quic iv", b"", 12),
        "hp": hkdf_expand_label(secret, b"quic hp", b"", _SUITE_HP_LEN[suite]),
    }


def derive_initial_keys_v1(client_dcid: bytes, suite: str = "aes128_gcm") -> Dict[str, Dict[str, bytes]]:
    """Derive RFC 9001 Section 5.2 QUIC v1 Initial keys.

    RFC 9001 mandates aes128_gcm for QUIC v1 Initial packets; aes256_gcm and
    chacha20_poly1305 are supported under the same HKDF labels for comparative
    AEAD and header-protection benchmarking.
    """
    if suite not in SUPPORTED_PACKET_SUITES:
        raise ValueError(f"Unsupported QUIC packet protection suite: {suite}")
    initial_secret = hkdf_extract_sha256(INITIAL_SALT_V1, client_dcid)
    out: Dict[str, Dict[str, bytes]] = {}
    for role, label in (("client", b"client in"), ("server", b"server in")):
        role_secret = hkdf_expand_label(initial_secret, label, b"", 32)
        out[role] = derive_packet_protection_keys(role_secret, suite=suite)
    return out


def compute_hp_mask(hp_key: bytes, sample: bytes, suite: str = "aes128_gcm") -> bytes:
    """Compute the 5-byte RFC 9001 Section 5.4.3/5.4.4 Header Protection mask."""
    if len(sample) != 16:
        raise ValueError("RFC 9001 header protection sample must be exactly 16 bytes")
    if suite in ("aes128_gcm", "aes256_gcm"):
        encryptor = Cipher(algorithms.AES(hp_key), modes.ECB()).encryptor()
        return (encryptor.update(sample) + encryptor.finalize())[:5]
    if suite == "chacha20_poly1305":
        # RFC 9001 Sec. 5.4.4: sample[0..3] is 32-bit LE counter, sample[4..15] is 96-bit nonce.
        # OpenSSL/cryptography ChaCha20 accepts counter(4B LE) || nonce(12B) as its 16-byte nonce.
        encryptor = Cipher(algorithms.ChaCha20(hp_key, sample), mode=None).encryptor()
        return (encryptor.update(b"\x00\x00\x00\x00\x00") + encryptor.finalize())[:5]
    raise ValueError(f"Unsupported QUIC header protection suite: {suite}")


def encode_packet_number(full_pn: int, largest_acked: Optional[int] = None) -> Tuple[bytes, int]:
    """Encode a QUIC packet number per RFC 9000 Appendix A.2 (returns pn_bytes, pn_len)."""
    if full_pn < 0 or full_pn > (1 << 62) - 1:
        raise ValueError(f"Packet number out of RFC 9000 range: {full_pn}")
    num_unacked = full_pn + 1 if largest_acked is None or largest_acked < 0 else full_pn - largest_acked
    min_bits = max(1, (num_unacked * 2).bit_length())
    pn_len = max(1, min(4, (min_bits + 7) // 8))
    mask = (1 << (8 * pn_len)) - 1
    return (full_pn & mask).to_bytes(pn_len, "big"), pn_len


def decode_packet_number(largest_pn: int, truncated_pn: int, pn_nbits: int) -> int:
    """Reconstruct a full QUIC packet number per RFC 9000 Appendix A.3."""
    if pn_nbits not in (8, 16, 24, 32):
        raise ValueError("pn_nbits must be one of 8, 16, 24, 32")
    expected_pn = largest_pn + 1
    pn_win = 1 << pn_nbits
    pn_hwin = pn_win // 2
    pn_mask = pn_win - 1
    candidate_pn = (expected_pn & ~pn_mask) | truncated_pn
    if candidate_pn <= expected_pn - pn_hwin and candidate_pn < (1 << 62) - pn_win:
        return candidate_pn + pn_win
    if candidate_pn > expected_pn + pn_hwin and candidate_pn >= pn_win:
        return candidate_pn - pn_win
    return candidate_pn


def _build_aead(key: bytes, suite: str):
    if suite in ("aes128_gcm", "aes256_gcm"):
        return AESGCM(key)
    if suite == "chacha20_poly1305":
        return ChaCha20Poly1305(key)
    raise ValueError(f"Unsupported QUIC AEAD suite: {suite}")


def _aead_nonce(iv: bytes, full_pn: int) -> bytes:
    if len(iv) != 12:
        raise ValueError("QUIC AEAD IV must be 12 bytes")
    return int.to_bytes(int.from_bytes(iv, "big") ^ full_pn, 12, "big")


def parse_initial_header_bounds(raw: bytes) -> Tuple[bytes, bytes, bytes, int, int, int, int]:
    """Parse unprotected fields of a protected QUIC v1 Initial packet.

    Returns (dcid, scid, token, pn_offset, packet_end, version, first_byte).
    Validates Fixed Bit, Long Header bit, Initial packet type, version, and Length bounds.
    """
    if len(raw) < 7:
        raise ValueError("truncated Initial packet")
    first_byte = raw[0]
    if (first_byte & 0x80) == 0 or (first_byte & 0x40) == 0:
        raise ValueError("not a valid QUIC Long Header packet (missing Long or Fixed bit)")
    long_type = (first_byte >> 4) & 0x03
    if long_type != 0:
        raise ValueError(f"expected Initial packet type 0, got {long_type}")
    version = struct.unpack("!I", raw[1:5])[0]
    if version != QUIC_V1_VERSION:
        raise ValueError(f"unsupported QUIC version: 0x{version:08x}")

    offset = 5
    dcid_len = raw[offset]
    offset += 1
    if dcid_len > 20 or offset + dcid_len >= len(raw):
        raise ValueError("invalid DCID length")
    dcid = raw[offset : offset + dcid_len]
    offset += dcid_len

    scid_len = raw[offset]
    offset += 1
    if scid_len > 20 or offset + scid_len >= len(raw):
        raise ValueError("invalid SCID length")
    scid = raw[offset : offset + scid_len]
    offset += scid_len

    tok_len, offset = decode_varint(raw, offset)
    if offset + tok_len >= len(raw):
        raise ValueError("truncated Initial token")
    token = raw[offset : offset + tok_len]
    offset += tok_len

    pkt_len, offset = decode_varint(raw, offset)
    if pkt_len < 20 or offset + pkt_len > len(raw):
        raise ValueError("invalid or truncated protected Initial Length field")
    pn_offset = offset
    packet_end = offset + pkt_len
    return dcid, scid, token, pn_offset, packet_end, version, first_byte


class QuicPacketProtection:
    """RFC 9001 Section 5.3/5.4 AEAD payload sealing and header protection engine."""

    @staticmethod
    def protect_packet(
        unprotected_header: bytes,
        pn_offset: int,
        pn_len: int,
        full_pn: int,
        payload_plaintext: bytes,
        key: bytes,
        iv: bytes,
        hp_key: bytes,
        suite: str = "aes128_gcm",
        is_short_header: bool = False,
    ) -> bytes:
        """Apply AEAD encryption and RFC 9001 header protection to a QUIC packet."""
        if pn_len not in (1, 2, 3, 4):
            raise ValueError("pn_len must be 1..4")
        if len(unprotected_header) != pn_offset + pn_len:
            raise ValueError("unprotected_header length must equal pn_offset + pn_len")

        aead = _build_aead(key, suite)
        nonce = _aead_nonce(iv, full_pn)
        ciphertext = aead.encrypt(nonce, payload_plaintext, unprotected_header)

        packet = bytearray(unprotected_header + ciphertext)
        sample_offset = pn_offset + 4
        if sample_offset + 16 > len(packet):
            raise ValueError("protected packet too short for 16-byte header protection sample")
        sample = bytes(packet[sample_offset : sample_offset + 16])
        mask = compute_hp_mask(hp_key, sample, suite=suite)

        first_mask = 0x1F if is_short_header else 0x0F
        packet[0] ^= mask[0] & first_mask
        for idx in range(pn_len):
            packet[pn_offset + idx] ^= mask[1 + idx]
        return bytes(packet)

    @staticmethod
    def unprotect_packet(
        raw: bytes,
        pn_offset: int,
        key: bytes,
        iv: bytes,
        hp_key: bytes,
        largest_pn: int = -1,
        suite: str = "aes128_gcm",
        is_short_header: bool = False,
        check_reserved_bits: bool = False,
    ) -> Tuple[bytes, int, int, bytes]:
        """Remove RFC 9001 header protection and decrypt/authenticate the AEAD payload.

        Returns (unprotected_header, full_pn, pn_len, plaintext).
        Raises ValueError on truncation or reserved-bit violation, and InvalidTag on AEAD failure.
        """
        sample_offset = pn_offset + 4
        if sample_offset + 16 > len(raw):
            raise ValueError("protected packet too short for 16-byte header protection sample")
        sample = raw[sample_offset : sample_offset + 16]
        mask = compute_hp_mask(hp_key, sample, suite=suite)

        packet = bytearray(raw)
        first_mask = 0x1F if is_short_header else 0x0F
        packet[0] ^= mask[0] & first_mask
        if check_reserved_bits:
            reserved_mask = 0x18 if is_short_header else 0x0C
            if (packet[0] & reserved_mask) != 0:
                raise ValueError("non-zero reserved header bits after unmasking")
        pn_len = (packet[0] & 0x03) + 1
        if pn_offset + pn_len + 16 > len(packet):
            raise ValueError("protected packet shorter than header + AEAD tag")

        for idx in range(pn_len):
            packet[pn_offset + idx] ^= mask[1 + idx]

        truncated_pn = int.from_bytes(packet[pn_offset : pn_offset + pn_len], "big")
        full_pn = decode_packet_number(largest_pn, truncated_pn, pn_len * 8)
        unprotected_header = bytes(packet[: pn_offset + pn_len])
        ciphertext = bytes(packet[pn_offset + pn_len :])

        aead = _build_aead(key, suite)
        nonce = _aead_nonce(iv, full_pn)
        plaintext = aead.decrypt(nonce, ciphertext, unprotected_header)
        return unprotected_header, full_pn, pn_len, plaintext

    @staticmethod
    def protect_initial(
        dcid: bytes,
        scid: bytes,
        payload_plaintext: bytes,
        token: bytes = b"",
        packet_number: int = 0,
        pn_len: int = 4,
        pad_to_min_len: int = 1200,
        keys: Optional[Dict[str, bytes]] = None,
        suite: str = "aes128_gcm",
        direction: str = "client",
        version: int = QUIC_V1_VERSION,
    ) -> bytes:
        """Build, pad (pre-encryption), AEAD-seal, and header-protect an RFC 9001 Initial packet."""
        if pn_len not in (1, 2, 3, 4):
            raise ValueError("pn_len must be 1..4")
        if len(dcid) > 20 or len(scid) > 20:
            raise ValueError("QUIC v1 CID lengths cannot exceed 20 bytes")
        if keys is None:
            keys = derive_initial_keys_v1(dcid, suite=suite)[direction]

        first_byte = 0x80 | 0x40 | (0x00 << 4) | (pn_len - 1)
        prefix = (
            struct.pack("!BIB", first_byte, version, len(dcid))
            + dcid
            + struct.pack("!B", len(scid))
            + scid
            + encode_varint(len(token))
            + token
        )
        eff_payload = payload_plaintext
        # Ensure at least 4 - pn_len + 16 = 20 - pn_len total protected bytes for HP sample
        min_payload_for_hp = max(0, 4 - pn_len)
        if len(eff_payload) < min_payload_for_hp:
            eff_payload = eff_payload + (b"\x00" * (min_payload_for_hp - len(eff_payload)))

        if pad_to_min_len > 0:
            for len_field_size in (1, 2, 4):
                total_without_pad = len(prefix) + len_field_size + pn_len + len(eff_payload) + 16
                if total_without_pad <= pad_to_min_len:
                    pad_needed = pad_to_min_len - total_without_pad
                    candidate_len = pn_len + len(eff_payload) + pad_needed + 16
                    if len(encode_varint(candidate_len)) == len_field_size:
                        eff_payload = eff_payload + (b"\x00" * pad_needed)
                        break

        length_field = encode_varint(pn_len + len(eff_payload) + 16)
        pn_bytes = (packet_number & ((1 << (8 * pn_len)) - 1)).to_bytes(pn_len, "big")
        pn_offset = len(prefix) + len(length_field)
        unprotected_header = prefix + length_field + pn_bytes

        return QuicPacketProtection.protect_packet(
            unprotected_header=unprotected_header,
            pn_offset=pn_offset,
            pn_len=pn_len,
            full_pn=packet_number,
            payload_plaintext=eff_payload,
            key=keys["key"],
            iv=keys["iv"],
            hp_key=keys["hp"],
            suite=suite,
            is_short_header=False,
        )

    @staticmethod
    def unprotect_initial(
        raw: bytes,
        keys: Optional[Dict[str, bytes]] = None,
        suite: str = "aes128_gcm",
        direction: str = "client",
        largest_pn: int = -1,
        check_reserved_bits: bool = True,
    ) -> QuicPacket:
        """Remove header protection and authenticate/decrypt an RFC 9001 Initial packet."""
        dcid, scid, token, pn_offset, packet_end, version, _ = parse_initial_header_bounds(raw)
        if keys is None:
            keys = derive_initial_keys_v1(dcid, suite=suite)[direction]
        pkt_slice = raw[:packet_end]
        unprot_hdr, full_pn, _, plaintext = QuicPacketProtection.unprotect_packet(
            raw=pkt_slice,
            pn_offset=pn_offset,
            key=keys["key"],
            iv=keys["iv"],
            hp_key=keys["hp"],
            largest_pn=largest_pn,
            suite=suite,
            is_short_header=False,
            check_reserved_bits=check_reserved_bits,
        )
        return QuicPacket(
            packet_type=PacketType.INITIAL,
            version=version,
            dcid=dcid,
            scid=scid,
            token=token,
            packet_number=full_pn,
            payload=plaintext,
            first_byte=unprot_hdr[0],
            raw_bytes=pkt_slice,
        )

    @staticmethod
    def protect_short_1rtt(
        dcid: bytes,
        payload_plaintext: bytes,
        packet_number: int,
        pn_len: int,
        keys: Dict[str, bytes],
        suite: str = "chacha20_poly1305",
        key_phase: int = 0,
    ) -> bytes:
        """Seal and header-protect an RFC 9001 Short Header 1-RTT packet."""
        if pn_len not in (1, 2, 3, 4):
            raise ValueError("pn_len must be 1..4")
        if len(dcid) > 20:
            raise ValueError("QUIC v1 DCID length cannot exceed 20 bytes")
        first_byte = 0x40 | ((key_phase & 0x01) << 2) | (pn_len - 1)
        pn_bytes = (packet_number & ((1 << (8 * pn_len)) - 1)).to_bytes(pn_len, "big")
        pn_offset = 1 + len(dcid)
        unprotected_header = bytes([first_byte]) + dcid + pn_bytes
        return QuicPacketProtection.protect_packet(
            unprotected_header=unprotected_header,
            pn_offset=pn_offset,
            pn_len=pn_len,
            full_pn=packet_number,
            payload_plaintext=payload_plaintext,
            key=keys["key"],
            iv=keys["iv"],
            hp_key=keys["hp"],
            suite=suite,
            is_short_header=True,
        )

    @staticmethod
    def unprotect_short_1rtt(
        raw: bytes,
        dcid_len: int,
        keys: Dict[str, bytes],
        suite: str = "chacha20_poly1305",
        largest_pn: int = -1,
        check_reserved_bits: bool = True,
    ) -> QuicPacket:
        """Remove header protection and decrypt/authenticate a Short Header 1-RTT packet."""
        if len(raw) < 1 + dcid_len + 4 + 16:
            raise ValueError("truncated protected Short Header packet")
        dcid = raw[1 : 1 + dcid_len]
        pn_offset = 1 + dcid_len
        unprot_hdr, full_pn, _, plaintext = QuicPacketProtection.unprotect_packet(
            raw=raw,
            pn_offset=pn_offset,
            key=keys["key"],
            iv=keys["iv"],
            hp_key=keys["hp"],
            largest_pn=largest_pn,
            suite=suite,
            is_short_header=True,
            check_reserved_bits=check_reserved_bits,
        )
        return QuicPacket(
            packet_type=PacketType.SHORT_1RTT,
            version=QUIC_V1_VERSION,
            dcid=dcid,
            scid=b"",
            packet_number=full_pn,
            payload=plaintext,
            first_byte=unprot_hdr[0],
            raw_bytes=raw,
        )


__all__ = [
    "InvalidTag",
    "QuicPacketProtection",
    "SUPPORTED_PACKET_SUITES",
    "compute_hp_mask",
    "decode_packet_number",
    "derive_initial_keys_v1",
    "derive_packet_protection_keys",
    "encode_packet_number",
    "parse_initial_header_bounds",
]
