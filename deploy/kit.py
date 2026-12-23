"""Stage the pinned Agent Approval Kit SDK, or check an existing build context."""

import argparse
import hashlib
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COMMIT = "0c517bdfe45f76128465412d964757ea13414c24"
FILES = {
    "__init__.py": "487b495a0eb04bfcb33f064252a850f659a1566999c637770bf9111bf1c98561",
    "client.py": "dc4b68e3697722294fef255bd782970645b911c38ac5e6689ca8924f677265f7",
    "proof.py": "9a9dd565028f208d955e748ad02e141693c740775d5e94ff3b08a2fc1d5a9b8d",
    "trust.py": "a124da17365a75c2eced93cb1323b4e26549302a610ba62d1d25c63766ef9561",
    "LICENSE": "4d23381ac2e7a195cdc2ef529d1384753b2df54dbec6df471576ea07bf716421",
}


def verified(checkout=None):
    if checkout is None:
        directory = ROOT / "approval_kit"
        if directory.is_symlink() or {p.name for p in directory.iterdir() if p.name != "__pycache__"} != FILES.keys():
            raise ValueError("Unexpected Agent Approval Kit contents")
    files = {}
    for name, expected in FILES.items():
        target = "approval_kit/" + name
        if checkout:
            source = "LICENSE" if name == "LICENSE" else target
            data = subprocess.check_output(["git", "--no-replace-objects", "-C", str(checkout),
                                            "cat-file", "blob", f"{COMMIT}:{source}"])
        else:
            if (ROOT / target).is_symlink():
                raise ValueError("Expected a regular SDK file")
            data = (ROOT / target).read_bytes()
        if hashlib.sha256(data).hexdigest() != expected:
            raise ValueError(f"Invalid Agent Approval Kit file: {name}")
        files[target] = data
    return files


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", nargs="?", type=Path)
    args = parser.parse_args()
    files = verified(args.checkout)
    if args.checkout and (ROOT / "approval_kit").exists():
        verified()
    elif args.checkout:
        (ROOT / "approval_kit").mkdir()
        for name, data in files.items():
            (ROOT / name).write_bytes(data)
    print("Agent Approval Kit", COMMIT)
