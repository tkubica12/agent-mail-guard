"""Build a Linux Functions zip from a positive list, not the working directory."""

import argparse
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FILES = (
    "function_app.py", "host.json", "requirements.txt", "guard/__init__.py", "guard/azure.py",
    "guard/gmail.py", "guard/http.py", "guard/imap.py", "guard/model.py", "guard/numbers.py",
    "guard/query.py", "guard/sanitizer.py", "guard/service.py", "guard/text.py", "guard/detector.py", "guard/quota.py",
    "guard/approval.py", "guard/exceptions.py", "guard/pickup.py", "guard/documents.py",
)
OWNER_FILES = (
    "approval_site/function_app.py", "approval_site/host.json", "requirements.txt", "requirements-local.txt",
    "requirements-approval.txt", "approval_site/__init__.py", "approval_site/oidc.py",
    "approval_site/templates/page.html", "approval_site/static/owner.css", "approval_site/static/passkey.js",
    "guard/__init__.py", "guard/azure.py", "guard/quota.py", "guard/approval.py",
)


def write_file(archive: zipfile.ZipFile, name: str, data: bytes):
    # The Linux worker may not own files extracted by the deployment service.
    entry = zipfile.ZipInfo(name)
    entry.create_system = 3  # Unix, including when built on Windows
    entry.external_attr = 0o100644 << 16
    archive.writestr(entry, data, compress_type=zipfile.ZIP_DEFLATED)


def build(output: Path, index: str, owner: bool = False, horizon: Path | None = None):
    files = OWNER_FILES if owner else FILES
    requirements = ["-r", str(ROOT / ("requirements-approval.txt" if owner else "requirements.txt"))]
    assets = {}
    if horizon is not None:
        if owner:
            raise ValueError("The owner site cannot contain a classifier")
        sys.path.insert(0, str(ROOT))
        try:
            from guard.horizon import ASSETS, MODEL_DIR, verified
        finally:
            sys.path.pop(0)
        files += ("guard/horizon.py", "requirements-horizon.txt")
        requirements.extend(["-r", str(ROOT / "requirements-horizon.txt")])
        assets = {f"{MODEL_DIR}/{name}": verified(horizon, name) for name in ASSETS}
    with tempfile.TemporaryDirectory() as work:
        packages = Path(work) / ".python_packages" / "lib" / "site-packages"
        subprocess.run([
            "uv", "pip", "install", "--target", str(packages), "--only-binary", ":all:", "--link-mode", "copy",
            "--python-version", "3.12", "--python-platform", "x86_64-manylinux_2_28",
            "--default-index", index, *requirements,
        ], check=True)
        output.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
            for name in files:
                if horizon is not None and name == "guard/__init__.py":
                    # A missing or damaged model must not change the package default.
                    write_file(archive, name, b'"""Private Horizon build."""\n\nDEFAULT_DETECTOR = "embedded"\n')
                    continue
                target = Path(name).name if name in ("approval_site/function_app.py", "approval_site/host.json") else name
                write_file(archive, target, (ROOT / name).read_bytes())
            for name, data in assets.items():
                write_file(archive, name, data)
            for path in sorted(packages.rglob("*")):
                # uv's console launchers can embed the build host's interpreter path.
                parts = path.relative_to(packages).parts
                if path.is_file() and parts[0] not in (".lock", "bin", "Scripts") and "__pycache__" not in parts:
                    write_file(archive, path.relative_to(work).as_posix(), path.read_bytes())


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--index", required=True, help="Approved Python simple index URL (without credentials)")
    target = parser.add_mutually_exclusive_group()
    target.add_argument("--owner", action="store_true", help="Build the separate owner site, not the mail API")
    target.add_argument("--horizon", type=Path, help="Include pinned files from this directory in a private guard ZIP")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    name = "owner" if args.owner else "guard-horizon" if args.horizon else "guard"
    build(args.output or ROOT / "dist" / f"{name}.zip", args.index, args.owner, args.horizon)
