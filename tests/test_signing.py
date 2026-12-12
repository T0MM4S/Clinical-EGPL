"""Phase 4 Task 1: src/signing.py (ECDSA P-256, raw r||s, deterministic)."""
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.signing import (DEV_KEY_ID, DEV_PRIVATE_KEY_PATH, DEV_PUBLIC_KEY_PATH, DevSigner,  # noqa: E402
                         der_to_p1363, get_dev_signer, message_for_hash, p1363_to_der)

# RFC 6979 Appendix A.2.5, ECDSA P-256 with SHA-256.
RFC_X = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721
RFC_VECTORS = {
    b"sample": (0xEFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716,
                0xF7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8),
    b"test": (0xF1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367,
              0x019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083),
}


def test_the_dev_key_files_are_labelled_insecure_in_their_names():
    assert DEV_PRIVATE_KEY_PATH.name == "INSECURE-ec-p256-private.pem"
    assert DEV_PUBLIC_KEY_PATH.name == "INSECURE-ec-p256-public.pem"
    assert DEV_PRIVATE_KEY_PATH.parent == ROOT / "keys" / "dev"
    assert (ROOT / "keys" / "dev" / "INSECURE-DEV-KEYS.md").is_file()


@pytest.mark.parametrize("message", sorted(RFC_VECTORS))
def test_deterministic_signing_reproduces_the_rfc_6979_vectors(message):
    key = ec.derive_private_key(RFC_X, ec.SECP256R1())
    raw = der_to_p1363(key.sign(message, ec.ECDSA(hashes.SHA256(), deterministic_signing=True)))
    r, s = RFC_VECTORS[message]
    assert raw == r.to_bytes(32, "big") + s.to_bytes(32, "big")


def test_dev_signer_is_deterministic_and_round_trips():
    sig = get_dev_signer()
    msg = message_for_hash("ab" * 32)
    assert sig.sign(msg) == sig.sign(msg) == DevSigner().sign(msg)
    assert len(sig.sign(msg)) == 64
    assert sig.verify(msg, sig.sign(msg)) is True
    assert sig.key_id == DEV_KEY_ID == "dev-ec-p256-01"
    assert "BEGIN PUBLIC KEY" in sig.public_key_pem


def test_signed_bytes_are_the_hex_string_not_the_raw_digest():
    h = "0f" * 32
    assert message_for_hash(h) == b"0f" * 32 and len(message_for_hash(h)) == 64
    sig = get_dev_signer()
    assert sig.verify(message_for_hash(h), sig.sign(message_for_hash(h)))
    assert not sig.verify(bytes.fromhex(h), sig.sign(message_for_hash(h)))


def test_der_and_p1363_encodings_carry_the_same_signature():
    sig = get_dev_signer()
    msg = message_for_hash("12" * 32)
    raw = sig.sign(msg)
    der = p1363_to_der(raw)
    assert der_to_p1363(der) == raw
    sig._public.verify(der, msg, ec.ECDSA(hashes.SHA256()))       # the DER form verifies natively
    assert der != raw and der[0] == 0x30


@pytest.mark.parametrize("bad", [b"", b"\x00" * 63, b"\x00" * 65, b"\x00" * 64, b"\xff" * 64, None, "ab" * 32])
def test_verify_rejects_malformed_signatures_without_raising(bad):
    assert get_dev_signer().verify(message_for_hash("ab" * 32), bad) is False


def test_verify_rejects_a_flipped_bit_and_another_message():
    sig = get_dev_signer()
    msg = message_for_hash("ab" * 32)
    raw = bytearray(sig.sign(msg))
    raw[10] ^= 1
    assert sig.verify(msg, bytes(raw)) is False
    assert sig.verify(message_for_hash("cd" * 32), sig.sign(msg)) is False


def test_p1363_to_der_refuses_the_wrong_length():
    with pytest.raises(ValueError):
        p1363_to_der(b"\x00" * 63)
