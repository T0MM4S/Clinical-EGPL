"""Signed external checkpoint that anchors the tail of the audit chain.

The hash chain and per-record signatures cannot see deletion of the TAIL of a log: the surviving records
stay contiguous, correctly chained and correctly signed. A checkpoint written off the log (and stored
somewhere the log's writer cannot edit) can:

    write_chain_checkpoint(log_path, out_dir) -> dict      writes <out_dir>/chain_checkpoint.json
    verify_chain_checkpoint(log_path, checkpoint_path) -> dict

Checkpoint fields: last_seq, last_record_hash, merkle_root, signature, key_id, timestamp, n_records.
  * merkle_root: SHA-256 Merkle root over the records' record_hash values (each leaf is the 32 digest bytes).
    Pairwise hash of left || right, an odd node is promoted to the next level unchanged. One record: its own
    hash. No records: SHA-256 of the empty string.
  * signature: raw 64-byte r||s hex (src/signing.py) over the UTF-8 bytes of the merkle_root hex string.
  * timestamp: the last record's timestamp, so the file is reproducible.
The checkpoint anchors the record hashes AS STORED. Checking that each record's content still matches its
hash is verify_audit_chain's job. A log that grows after the checkpoint still verifies against it (the
anchored prefix is compared); a log that loses records does not.

The dev key that signs checkpoints here is the committed INSECURE one, so this demonstrates the mechanism:
real protection needs the checkpoint and its key held outside the log writer's reach (docs/THREAT_MODEL.md).
"""
import hashlib
import json
import re
from pathlib import Path

from src.signing import get_dev_signer, message_for_hash

CHECKPOINT_NAME = "chain_checkpoint.json"
FIELDS = ("last_seq", "last_record_hash", "merkle_root", "signature", "key_id", "timestamp", "n_records")
HEARTBEAT_EVERY = 10
_HASH = re.compile(r"[0-9a-f]{64}")
_SIG = re.compile(r"[0-9a-f]{128}")


def merkle_root(record_hashes: list) -> str:
    level = [bytes.fromhex(h) for h in record_hashes]
    if not level:
        return hashlib.sha256(b"").hexdigest()
    while len(level) > 1:
        nxt = [hashlib.sha256(level[i] + level[i + 1]).digest() for i in range(0, len(level) - 1, 2)]
        if len(level) % 2:
            nxt.append(level[-1])                    # odd node promoted unchanged
        level = nxt
    return level[0].hex()


def _read_records(log_path) -> list:
    path = Path(log_path)
    if not path.is_file():
        raise FileNotFoundError(f"Access log not found: {path}")
    out = []
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except ValueError as exc:
            raise ValueError(f"{path}: line {n}: unreadable event ({exc})") from exc
        if not isinstance(rec, dict):
            raise ValueError(f"{path}: line {n}: unreadable event (not a JSON object)")
        out.append(rec)
    return out


def _hash_of(rec):
    h = rec.get("record_hash")
    return h if isinstance(h, str) and _HASH.fullmatch(h) else None


def _int(v):
    return v if isinstance(v, int) and not isinstance(v, bool) else None


def write_chain_checkpoint(log_path, out_dir, signer=None) -> dict:
    """Sign the log's current tail and write <out_dir>/chain_checkpoint.json. Returns the checkpoint."""
    signer = signer or get_dev_signer()
    recs = _read_records(log_path)
    if not recs:
        raise ValueError("cannot checkpoint an empty log")
    hashes = [_hash_of(r) for r in recs]
    last_seq = _int(recs[-1].get("seq"))
    if None in hashes or last_seq is None or not isinstance(recs[-1].get("timestamp"), str):
        raise ValueError("every record needs a record_hash, and the last one an integer seq and a timestamp")
    root = merkle_root(hashes)
    checkpoint = {
        "last_seq": last_seq,
        "last_record_hash": hashes[-1],
        "merkle_root": root,
        "signature": signer.sign(message_for_hash(root)).hex(),
        "key_id": signer.key_id,
        "timestamp": recs[-1]["timestamp"],
        "n_records": len(recs),
    }
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / CHECKPOINT_NAME).write_text(json.dumps(checkpoint, indent=2) + "\n", encoding="utf-8", newline="\n")
    return checkpoint


def _result(reasons, **extra) -> dict:
    order = ("missing_checkpoint", "malformed_checkpoint", "bad_signature", "tail_truncated", "seq_gap", "merkle_mismatch")
    reasons = sorted(set(reasons), key=order.index)
    return {"anchored": not reasons, "reason": reasons[0] if reasons else None, "reasons": reasons, **extra}


def verify_chain_checkpoint(log_path, checkpoint_path, signer=None) -> dict:
    """Compare a log with its signed checkpoint.

    Returns {anchored, reason, reasons, expected_last_seq, actual_last_seq, missing_heartbeat_seqs,
    records_after_checkpoint}. `reason` is the most serious of `reasons`:
      missing_checkpoint    no checkpoint file (anchored is false: nothing vouches for the tail)
      malformed_checkpoint  unreadable or wrong shape (a deliberate addition to the spec's list)
      bad_signature         wrong key_id, or the signature does not verify over the merkle_root
      tail_truncated        the log ends before the anchored last_seq
      seq_gap               a seq in 1..last_seq is missing, repeated or out of order in the log
      merkle_mismatch       the anchored prefix's Merkle root, or its last hash, differs
    missing_heartbeat_seqs lists the heartbeat positions (10, 20, ...) up to last_seq that the log lacks.
    """
    signer = signer or get_dev_signer()
    recs = _read_records(log_path)
    shell = {"expected_last_seq": None, "actual_last_seq": _int(recs[-1].get("seq")) if recs else None,
             "missing_heartbeat_seqs": [], "records_after_checkpoint": 0}
    cp_path = Path(checkpoint_path)
    if not cp_path.is_file():
        return _result(["missing_checkpoint"], **shell)
    try:
        cp = json.loads(cp_path.read_text(encoding="utf-8"))
        ok = (isinstance(cp, dict) and set(cp) == set(FIELDS) and _int(cp["last_seq"]) is not None
              and _int(cp["n_records"]) is not None and cp["n_records"] >= 1 and cp["last_seq"] >= 1
              and isinstance(cp["last_record_hash"], str) and _HASH.fullmatch(cp["last_record_hash"])
              and isinstance(cp["merkle_root"], str) and _HASH.fullmatch(cp["merkle_root"])
              and isinstance(cp["signature"], str) and _SIG.fullmatch(cp["signature"])
              and isinstance(cp["key_id"], str) and isinstance(cp["timestamp"], str))
    except ValueError:
        ok = False
    if not ok:
        return _result(["malformed_checkpoint"], **shell)

    reasons = []
    if cp["key_id"] != signer.key_id or not signer.verify(message_for_hash(cp["merkle_root"]),
                                                          bytes.fromhex(cp["signature"])):
        reasons.append("bad_signature")

    k, n = cp["n_records"], len(recs)
    hashes = [_hash_of(r) for r in recs]
    seqs = [_int(r.get("seq")) for r in recs]
    present = min(n, k)
    if n < k:
        reasons.append("tail_truncated")
    if n < k or seqs[:present] != list(range(1, present + 1)):
        reasons.append("seq_gap")
    prefix = hashes[:k]
    if (None in prefix or n < k or merkle_root(prefix) != cp["merkle_root"]
            or prefix[-1] != cp["last_record_hash"] or seqs[k - 1] != cp["last_seq"]):
        reasons.append("merkle_mismatch")

    beats = {s for r, s in zip(recs, seqs) if r.get("action") == "heartbeat" and s is not None}
    missing = [s for s in range(HEARTBEAT_EVERY, cp["last_seq"] + 1, HEARTBEAT_EVERY) if s not in beats]
    return _result(reasons, expected_last_seq=cp["last_seq"], actual_last_seq=shell["actual_last_seq"],
                   missing_heartbeat_seqs=missing, records_after_checkpoint=max(0, n - k))
