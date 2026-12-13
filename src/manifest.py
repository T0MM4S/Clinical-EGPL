"""Signed manifests for the two things the pipeline trusts from disk: the pose model and the Sigma rule pack.

A hash kept next to a file protects nothing on its own: an attacker who can swap the file can swap the
hash. These manifests are signed with the Phase 4 Signer (src/signing.py), so changing the file, the hash
and the manifest together still fails unless the signing key is also stolen.

Signed bytes (pinned, see docs/Phase-5-*.md Task 3):
  model manifest    the UTF-8 hex string of the model's SHA-256        (Phase 4 convention, never the raw digest)
  rulepack manifest the UTF-8 hex string of the SHA-256 of the canonical JSON of the sorted `rules` list,
                    canonicalized exactly like src/audit.py::_canonical_json (sorted keys, no spaces)
Inside the signature: `sha256` (model) / `rules` (rule pack).
Outside it: `model_path`, `key_id`, `timestamp`. The verification key is chosen from `key_id` and a wrong one
fails the signature check; `timestamp` is metadata and is never trusted for anything.

Verification fails closed with a ValueError naming the reason: missing or malformed manifest, SHA-256 mismatch,
a rule file that is changed, missing or not listed, an untrusted key_id, or a signature that does not verify.
The signature is always checked over the freshly recomputed hash, never over the manifest's own claim.
"""
import hashlib
import json
from pathlib import Path

from src.audit import _canonical_json
from src.signing import Signer, get_dev_signer, message_for_hash

ROOT = Path(__file__).resolve().parent.parent
RULES_DIR = ROOT / "detection-rules"
MODEL_MANIFEST_PATH = ROOT / "model_manifest.json"
RULEPACK_MANIFEST_PATH = ROOT / "rulepack_manifest.json"
TRUST_PATH = ROOT / "trust" / "key_ids.json"

# The committed manifests carry this fixed, synthetic value. It is not a signing time: a wall-clock value would make
# every rebuild differ, and the drift test needs a rebuild to be byte-identical.
MANIFEST_TIMESTAMP = "2026-01-01T00:00:00Z"

MODEL_FIELDS = {"model_path", "sha256", "key_id", "signature", "timestamp"}
RULEPACK_FIELDS = {"rules", "key_id", "signature", "timestamp"}


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _repo_relative(path) -> str:
    """Repo-relative forward-slash path when the file is inside the repo, else just the file name."""
    p = Path(path).resolve()
    try:
        return p.relative_to(ROOT).as_posix()
    except ValueError:
        return p.name


def render_manifest(manifest: dict) -> str:
    """The exact bytes committed to disk, so a fresh build can be compared byte for byte."""
    return json.dumps(manifest, sort_keys=True, indent=2) + "\n"


def _normalize_rule_bytes(data: bytes) -> bytes:
    """Rule-file bytes with CRLF turned into LF, so a Windows or autocrlf checkout hashes like a Linux one.

    ONLY for text rule files, and only used by rules_listing. Never use it for the model: that file is binary, may
    contain 0D 0A pairs by chance, and must hash as stored, or the digest would change and real tampering could hide.
    A lone CR is left alone: it is content, not a line-ending convention.
    """
    return data.replace(b"\r\n", b"\n")


def rules_listing(rules_dir) -> list:
    """[{filename, sha256}] for every Sigma file under rules_dir, sorted by relative path (recursive, like the loader).
    Each hash is over the file with CRLF normalised to LF (see _normalize_rule_bytes); build and verify share this."""
    rules_dir = Path(rules_dir)
    if not rules_dir.is_dir():
        raise ValueError(f"rules directory not found: {rules_dir}")
    files = sorted({p for suffix in ("*.yml", "*.yaml") for p in rules_dir.rglob(suffix) if p.is_file()})
    return [{"filename": p.relative_to(rules_dir).as_posix(), "sha256": _sha256_hex(_normalize_rule_bytes(p.read_bytes()))}
            for p in files]


def _rules_message(rules: list) -> bytes:
    return message_for_hash(_sha256_hex(_canonical_json(rules).encode("utf-8")))


def build_model_manifest(model_path: str, signer: Signer, timestamp: str = MANIFEST_TIMESTAMP) -> dict:
    sha = _sha256_hex(Path(model_path).read_bytes())
    return {"model_path": _repo_relative(model_path), "sha256": sha, "key_id": signer.key_id,
            "signature": signer.sign(message_for_hash(sha)).hex(), "timestamp": timestamp}


def build_rulepack_manifest(rules_dir: str, signer: Signer, timestamp: str = MANIFEST_TIMESTAMP) -> dict:
    rules = rules_listing(rules_dir)
    if not rules:
        raise ValueError(f"no Sigma rule files found in {rules_dir}")
    return {"rules": rules, "key_id": signer.key_id, "signature": signer.sign(_rules_message(rules)).hex(),
            "timestamp": timestamp}


def load_trusted_key_ids(path=TRUST_PATH) -> set:
    """The set of key ids this checkout trusts. A missing, malformed or empty trust file fails closed."""
    try:
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"trust file {path} is missing or unreadable: {exc}") from exc
    ids = doc.get("trusted_key_ids") if isinstance(doc, dict) else None
    if not isinstance(ids, list) or not ids or not all(isinstance(i, str) and i for i in ids):
        raise ValueError(f"trust file {path} must be {{\"trusted_key_ids\": [<non-empty list of key id strings>]}}")
    return set(ids)


def _load_manifest(manifest_path, fields: set, what: str) -> dict:
    try:
        doc = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
    except OSError as exc:
        raise ValueError(f"{what} manifest is missing or unreadable ({manifest_path}): {exc}") from exc
    except ValueError as exc:
        raise ValueError(f"{what} manifest is not valid JSON ({manifest_path}): {exc}") from exc
    if not isinstance(doc, dict) or set(doc) != fields:
        raise ValueError(f"{what} manifest has the wrong fields (expected exactly {sorted(fields)})")
    for k in ("key_id", "signature", "timestamp"):
        if not isinstance(doc[k], str):
            raise ValueError(f"{what} manifest field {k} must be a string")
    return doc


def _check_key_and_signature(doc: dict, message: bytes, trusted_key_ids: set, verifier, what: str) -> None:
    if doc["key_id"] not in trusted_key_ids:
        raise ValueError(f"{what} manifest key_id {doc['key_id']!r} is not in the trusted key ids")
    verifier = verifier or get_dev_signer()
    if doc["key_id"] != verifier.key_id:
        raise ValueError(f"no verification key is available for key_id {doc['key_id']!r}")
    try:
        sig = bytes.fromhex(doc["signature"])
    except ValueError as exc:
        raise ValueError(f"{what} manifest signature is not hex") from exc
    if not verifier.verify(message, sig):
        raise ValueError(f"{what} manifest signature does not verify")


def verify_model_manifest(manifest_path: str, model_path: str, trusted_key_ids: set, verifier=None) -> None:
    doc = _load_manifest(manifest_path, MODEL_FIELDS, "model")
    model = Path(model_path)
    if not model.is_file():
        raise ValueError(f"model file not found: {model}")
    actual = _sha256_hex(model.read_bytes())
    if actual != doc["sha256"]:
        raise ValueError(f"model SHA-256 does not match the manifest: manifest {doc['sha256']}, file {actual}")
    _check_key_and_signature(doc, message_for_hash(actual), trusted_key_ids, verifier, "model")


def verify_rulepack_manifest(manifest_path: str, rules_dir: str, trusted_key_ids: set, verifier=None) -> None:
    doc = _load_manifest(manifest_path, RULEPACK_FIELDS, "rulepack")
    listed = doc["rules"]
    if not isinstance(listed, list) or not all(
            isinstance(r, dict) and set(r) == {"filename", "sha256"} for r in listed):
        raise ValueError("rulepack manifest rules must be a list of {filename, sha256}")
    fresh = rules_listing(rules_dir)
    want = {r["filename"]: r["sha256"] for r in listed}
    have = {r["filename"]: r["sha256"] for r in fresh}
    for name in sorted(have):
        if name not in want:
            raise ValueError(f"rule file {name} is not listed in the rulepack manifest")
        if want[name] != have[name]:
            raise ValueError(f"rule file {name} SHA-256 does not match the manifest")
    for name in sorted(want):
        if name not in have:
            raise ValueError(f"rule file {name} is listed in the rulepack manifest but missing")
    _check_key_and_signature(doc, _rules_message(fresh), trusted_key_ids, verifier, "rulepack")


def write_manifests(root=ROOT, signer: Signer | None = None, timestamp: str = MANIFEST_TIMESTAMP) -> dict:
    """The one place both committed manifests are produced (scripts/build_manifests.py and the drift test)."""
    root = Path(root)
    signer = signer or get_dev_signer()
    from src.extract import MODEL_PATH
    model = build_model_manifest(str(MODEL_PATH), signer, timestamp)
    rules = build_rulepack_manifest(str(root / "detection-rules"), signer, timestamp)
    return {"model_manifest.json": render_manifest(model), "rulepack_manifest.json": render_manifest(rules)}
