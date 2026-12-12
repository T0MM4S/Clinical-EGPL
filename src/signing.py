"""ECDSA P-256 signing for audit records and chain checkpoints.

    Signer.sign(message: bytes) -> bytes      raw 64-byte IEEE P1363 (r || s), 32 bytes each, big endian
    Signer.verify(message, signature) -> bool

Choices, pinned so the browser can verify with WebCrypto alone (docs/Phase-4-Adversarial-Resilience.md):
  * ECDSA P-256 with SHA-256. Signing happens here only; the browser only verifies.
  * The signature is the raw 64-byte r || s that `crypto.subtle.verify` expects, NOT the ASN.1 DER that
    `cryptography` produces. `der_to_p1363` and `p1363_to_der` convert between the two.
  * What gets signed is the 64-character lowercase hex STRING of a record_hash, as UTF-8 bytes, never the
    32 raw digest bytes (see `message_for_hash`).
  * Signing is deterministic (RFC 6979, via cryptography's `deterministic_signing=True`) so committed
    checkpoints rebuild byte for byte. Verification does not depend on how the signature was made.

DevSigner loads the keypair under keys/dev/. That private key is committed on purpose and is INSECURE:
see keys/dev/INSECURE-DEV-KEYS.md. Signing proves integrity only against parties without key access.
"""
from pathlib import Path
from typing import Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

KEYS_DIR = Path(__file__).resolve().parent.parent / "keys" / "dev"
DEV_PRIVATE_KEY_PATH = KEYS_DIR / "INSECURE-ec-p256-private.pem"
DEV_PUBLIC_KEY_PATH = KEYS_DIR / "INSECURE-ec-p256-public.pem"
DEV_KEY_ID = "dev-ec-p256-01"
SIGNATURE_BYTES = 64
_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551   # P-256 group order n


class Signer(Protocol):
    @property
    def key_id(self) -> str: ...

    @property
    def public_key_pem(self) -> str: ...

    def sign(self, message: bytes) -> bytes: ...

    def verify(self, message: bytes, signature: bytes) -> bool: ...


def message_for_hash(record_hash: str) -> bytes:
    """The exact bytes that are signed and verified: the hex string of the hash, UTF-8 encoded."""
    if not isinstance(record_hash, str):
        raise TypeError("record_hash must be a string")
    return record_hash.encode("utf-8")


def der_to_p1363(der: bytes) -> bytes:
    r, s = decode_dss_signature(der)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def p1363_to_der(raw: bytes) -> bytes:
    if not isinstance(raw, (bytes, bytearray)) or len(raw) != SIGNATURE_BYTES:
        raise ValueError(f"a P1363 signature is exactly {SIGNATURE_BYTES} bytes")
    return encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"))


class DevSigner:
    """Signs with the committed INSECURE development key. A stand-in for a TPM, HSM or KMS."""

    def __init__(self, private_path=DEV_PRIVATE_KEY_PATH, public_path=DEV_PUBLIC_KEY_PATH, key_id=DEV_KEY_ID):
        self._key_id = key_id
        self._private = serialization.load_pem_private_key(Path(private_path).read_bytes(), password=None)
        self._public_pem = Path(public_path).read_text(encoding="utf-8")
        self._public = serialization.load_pem_public_key(self._public_pem.encode("utf-8"))
        if not isinstance(self._private, ec.EllipticCurvePrivateKey) or self._private.curve.name != "secp256r1":
            raise ValueError("the signing key must be an ECDSA P-256 key")

    @property
    def key_id(self) -> str:
        return self._key_id

    @property
    def public_key_pem(self) -> str:
        return self._public_pem

    def sign(self, message: bytes) -> bytes:
        der = self._private.sign(message, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
        return der_to_p1363(der)

    def verify(self, message: bytes, signature: bytes) -> bool:
        """False for anything but a valid 64-byte r || s signature over `message`. Never raises."""
        if not isinstance(signature, (bytes, bytearray)) or len(signature) != SIGNATURE_BYTES:
            return False
        r, s = int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
        if not (0 < r < _ORDER and 0 < s < _ORDER):
            return False
        try:
            self._public.verify(encode_dss_signature(r, s), bytes(message), ec.ECDSA(hashes.SHA256()))
        except InvalidSignature:
            return False
        return True


_DEFAULT = None


def get_dev_signer() -> DevSigner:
    global _DEFAULT
    if _DEFAULT is None:
        _DEFAULT = DevSigner()
    return _DEFAULT
