"""Realistic QUIC/TLS 1.3 lifecycle primitives: X.509 cert chain, RFC 9000 NEW_TOKEN & RFC 9001 KeyUpdate."""

from __future__ import annotations

import datetime
import hashlib
import os
import struct
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import Dict, Optional, Tuple

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.x509.oid import NameOID

from .quic_codec import hkdf_expand_label

_NEW_TOKEN_AAD_PREFIX = b"QUIC_NEW_TOKEN_V1"


@dataclass(frozen=True)
class CertificateFlight:
    """Serialized DER Root CA -> Server Leaf X.509 chain representing a realistic TLS 1.3 flight."""

    root_cert_der: bytes
    leaf_cert_der: bytes
    tls13_certificate_payload: bytes
    total_flight_bytes: int
    signature_bytes: int


class EphemeralX509CertChain:
    """Generates ephemeral ECDSA P-256 CA -> leaf X.509 chains to measure real certificate-flight bytes."""

    @staticmethod
    def generate(server_name: str = "quic.example.test", validity_days: int = 7) -> CertificateFlight:
        now = datetime.datetime.now(datetime.timezone.utc)
        ca_key = ec.generate_private_key(ec.SECP256R1())
        ca_subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "QUIC-Shield Ephemeral Root CA")])
        ca_cert = (
            x509.CertificateBuilder()
            .subject_name(ca_subject)
            .issuer_name(ca_subject)
            .public_key(ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=validity_days))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .sign(ca_key, hashes.SHA256())
        )

        leaf_key = ec.generate_private_key(ec.SECP256R1())
        leaf_subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, server_name)])
        leaf_cert = (
            x509.CertificateBuilder()
            .subject_name(leaf_subject)
            .issuer_name(ca_subject)
            .public_key(leaf_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=validity_days))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(server_name)]), critical=False)
            .sign(ca_key, hashes.SHA256())
        )

        ca_der = ca_cert.public_bytes(serialization.Encoding.DER)
        leaf_der = leaf_cert.public_bytes(serialization.Encoding.DER)

        # Model TLS 1.3 ServerHello + EncryptedExtensions + Certificate (leaf + CA) + CertificateVerify + Finished
        sig = leaf_key.sign(b"TLS 1.3, server CertificateVerify" + leaf_der, ec.ECDSA(hashes.SHA256()))
        sh_ee_overhead = 128 + 48
        finished_overhead = 36
        tls13_cert_msg = (
            b"\x0b"
            + struct.pack("!I", len(leaf_der) + len(ca_der) + 12)[1:]
            + b"\x00"
            + struct.pack("!I", len(leaf_der))[1:]
            + leaf_der
            + b"\x00\x00"
            + struct.pack("!I", len(ca_der))[1:]
            + ca_der
            + b"\x00\x00"
        )
        total_flight = sh_ee_overhead + len(tls13_cert_msg) + len(sig) + finished_overhead
        return CertificateFlight(
            root_cert_der=ca_der,
            leaf_cert_der=leaf_der,
            tls13_certificate_payload=tls13_cert_msg,
            total_flight_bytes=total_flight,
            signature_bytes=len(sig),
        )


class NewTokenEngine:
    """RFC 9000 Section 8.1.3 NEW_TOKEN issuer and single-use validator for repeat connections."""

    def __init__(
        self,
        token_ttl_s: float = 3600.0,
        max_replay_entries: int = 16384,
        secret: Optional[bytes] = None,
    ) -> None:
        self.token_ttl_us = int(token_ttl_s * 1_000_000)
        self.max_replay_entries = max(1, max_replay_entries)
        self._lock = threading.RLock()
        self._epoch = 1
        self._key = bytearray(secret if secret is not None else os.urandom(32))
        self._used: OrderedDict[bytes, int] = OrderedDict()
        self.stats: Dict[str, int] = {
            "issued": 0,
            "accepted": 0,
            "rejected_replayed": 0,
            "rejected_ip_mismatch": 0,
            "rejected_expired": 0,
            "rejected_auth": 0,
            "rejected_full": 0,
        }

    def issue(self, client_ip: str, now_us: Optional[int] = None) -> bytes:
        ts_us = now_us if now_us is not None else time.time_ns() // 1000
        ip_b = client_ip.encode("utf-8")
        if len(ip_b) > 64:
            raise ValueError("client_ip too long for NEW_TOKEN")
        nonce = os.urandom(12)
        with self._lock:
            ep = self._epoch
            key = bytes(self._key)
            self.stats["issued"] += 1
        pt = struct.pack("!IQB", ep, ts_us, len(ip_b)) + ip_b
        aad = _NEW_TOKEN_AAD_PREFIX + struct.pack("!I", ep)
        ct = AESGCM(key).encrypt(nonce, pt, aad)
        return struct.pack("!I", ep) + nonce + ct

    def _prune_locked(self, now_us: int) -> None:
        cutoff = now_us - self.token_ttl_us
        while self._used:
            oldest_k, oldest_ts = next(iter(self._used.items()))
            if oldest_ts < cutoff:
                self._used.pop(oldest_k)
            else:
                break

    def verify_and_consume(self, token: bytes, client_ip: str, now_us: Optional[int] = None) -> Tuple[bool, str]:
        if len(token) < 4 + 12 + 16 + 13:
            return False, "NEW_TOKEN_TRUNCATED"
        ep = struct.unpack("!I", token[:4])[0]
        nonce = token[4:16]
        ct = token[16:]
        ts_us = now_us if now_us is not None else time.time_ns() // 1000
        with self._lock:
            if ep != self._epoch:
                self.stats["rejected_auth"] += 1
                return False, "NEW_TOKEN_WRONG_EPOCH"
            key = bytes(self._key)
        aad = _NEW_TOKEN_AAD_PREFIX + struct.pack("!I", ep)
        try:
            pt = AESGCM(key).decrypt(nonce, ct, aad)
        except Exception:
            with self._lock:
                self.stats["rejected_auth"] += 1
            return False, "NEW_TOKEN_AUTH_FAILED"

        if len(pt) < 13:
            return False, "NEW_TOKEN_MALFORMED"
        dec_ep, issued_at_us, ip_len = struct.unpack("!IQB", pt[:13])
        if dec_ep != ep or 13 + ip_len != len(pt):
            return False, "NEW_TOKEN_MALFORMED"
        try:
            tok_ip = pt[13:].decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            return False, "NEW_TOKEN_MALFORMED"
        if tok_ip != client_ip:
            with self._lock:
                self.stats["rejected_ip_mismatch"] += 1
            return False, "NEW_TOKEN_IP_MISMATCH"
        if ts_us < issued_at_us or (ts_us - issued_at_us) > self.token_ttl_us:
            with self._lock:
                self.stats["rejected_expired"] += 1
            return False, "NEW_TOKEN_EXPIRED"

        digest = hashlib.blake2b(token, digest_size=16).digest()
        with self._lock:
            self._prune_locked(ts_us)
            if digest in self._used:
                self.stats["rejected_replayed"] += 1
                return False, "NEW_TOKEN_REPLAYED"
            if len(self._used) >= self.max_replay_entries:
                self.stats["rejected_full"] += 1
                return False, "NEW_TOKEN_CACHE_FULL"
            self._used[digest] = issued_at_us
            self.stats["accepted"] += 1
        return True, "NEW_TOKEN_VALID"


class KeyUpdateEngine:
    """RFC 9001 Section 6 1-RTT KeyUpdate with HKDF ratchet, key-phase toggle, and zeroization."""

    def __init__(self, initial_secret: bytes, retain_prev_grace: bool = True) -> None:
        if len(initial_secret) != 32:
            raise ValueError("initial_secret must be 32 bytes")
        self._lock = threading.RLock()
        self.retain_prev_grace = retain_prev_grace
        self._generation = 0
        self._key_phase = 0
        self._current_secret = bytearray(initial_secret)
        self._prev_secret: Optional[bytearray] = None
        self._prev_generation: Optional[int] = None
        self._zeroized_count = 0

    @property
    def generation(self) -> int:
        with self._lock:
            return self._generation

    @property
    def key_phase(self) -> int:
        with self._lock:
            return self._key_phase

    @property
    def zeroized_count(self) -> int:
        with self._lock:
            return self._zeroized_count

    @staticmethod
    def _derive_aead_key_iv(secret: bytes) -> Tuple[bytes, bytes]:
        key = hkdf_expand_label(secret, b"quic key", b"", 16)
        iv = hkdf_expand_label(secret, b"quic iv", b"", 12)
        return key, iv

    @staticmethod
    def _zeroize(buf: bytearray) -> None:
        for i in range(len(buf)):
            buf[i] = 0

    def update(self) -> Tuple[int, int]:
        """Advance 1-RTT traffic secret via RFC 9001 Sec. 6 label 'quic ku' and toggle key phase."""
        with self._lock:
            old_secret = bytes(self._current_secret)
            next_secret = hkdf_expand_label(old_secret, b"quic ku", b"", 32)
            if self._prev_secret is not None:
                self._zeroize(self._prev_secret)
                self._zeroized_count += 1
                self._prev_secret = None
                self._prev_generation = None
            if self.retain_prev_grace:
                self._prev_secret = self._current_secret
                self._prev_generation = self._generation
            else:
                self._zeroize(self._current_secret)
                self._zeroized_count += 1
            self._current_secret = bytearray(next_secret)
            self._generation += 1
            self._key_phase ^= 1
            return self._generation, self._key_phase

    def retire_previous_secret(self) -> bool:
        """Zeroize and evict the retained previous generation secret after the 3*PTO grace window."""
        with self._lock:
            if self._prev_secret is None:
                return False
            self._zeroize(self._prev_secret)
            self._prev_secret = None
            self._prev_generation = None
            self._zeroized_count += 1
            return True

    def seal_packet(self, packet_number: int, plaintext: bytes, aad: bytes) -> Tuple[int, bytes]:
        with self._lock:
            key, iv = self._derive_aead_key_iv(bytes(self._current_secret))
            gen = self._generation
        nonce = bytearray(iv)
        pn_b = packet_number.to_bytes(8, "big")
        for i in range(8):
            nonce[4 + i] ^= pn_b[i]
        return gen, AESGCM(key).encrypt(bytes(nonce), plaintext, aad)

    def open_packet(self, generation: int, packet_number: int, ciphertext: bytes, aad: bytes) -> Tuple[bool, str, bytes]:
        with self._lock:
            if generation == self._generation:
                sec = bytes(self._current_secret)
            elif self._prev_secret is not None and generation == self._prev_generation:
                sec = bytes(self._prev_secret)
            else:
                return False, "KEY_UPDATE_RETIRED_GENERATION", b""
        key, iv = self._derive_aead_key_iv(sec)
        nonce = bytearray(iv)
        pn_b = packet_number.to_bytes(8, "big")
        for i in range(8):
            nonce[4 + i] ^= pn_b[i]
        try:
            pt = AESGCM(key).decrypt(bytes(nonce), ciphertext, aad)
            return True, "KEY_UPDATE_OPEN_OK", pt
        except Exception:
            return False, "KEY_UPDATE_AUTH_FAILED", b""


__all__ = [
    "CertificateFlight",
    "EphemeralX509CertChain",
    "KeyUpdateEngine",
    "NewTokenEngine",
]
