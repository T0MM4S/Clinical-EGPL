"""Regenerate model_manifest.json and rulepack_manifest.json at the repo root.

    python scripts/build_manifests.py

Both are signed with the INSECURE dev key (keys/dev), deterministically, with the fixed synthetic timestamp in
src/manifest.py, so a rebuild from the same model and rules is byte-identical. tests/test_manifest.py fails if the
committed files differ from a fresh build, which is how an edit to detection-rules/*.yml gets noticed.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.manifest import write_manifests  # noqa: E402


def main() -> None:
    for name, text in write_manifests(ROOT).items():
        (ROOT / name).write_text(text, encoding="utf-8", newline="\n")
        print(f"wrote {name}")


if __name__ == "__main__":
    main()
