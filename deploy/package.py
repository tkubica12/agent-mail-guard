"""Build a Linux Functions zip from a positive list, not the working directory."""

import argparse
import subprocess
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FILES = (
    "function_app.py", "host.json", "requirements.txt", "guard/__init__.py", "guard/azure.py",
    "guard/gmail.py", "guard/http.py", "guard/imap.py", "guard/model.py", "guard/numbers.py",
    "guard/query.py", "guard/sanitizer.py", "guard/service.py", "guard/text.py", "guard/detector.py", "guard/quota.py",
    "guard/approval.py", "guard/exceptions.py",
)
OWNER_FILES = (
    "approval_site/function_app.py", "approval_site/host.json", "requirements.txt", "requirements-local.txt",
    "requirements-approval.txt", "approval_site/__init__.py", "approval_site/oidc.py",
    "approval_site/templates/page.html", "approval_site/static/owner.css", "approval_site/static/passkey.js",
    "guard/__init__.py", "guard/azure.py", "guard/quota.py", "guard/approval.py",
)


def build(output: Path, index: str, owner: bool = False):
    requirements = "requirements-approval.txt" if owner else "requirements.txt"
    with tempfile.TemporaryDirectory() as work:
        packages = Path(work) / ".python_packages" / "lib" / "site-packages"
        subprocess.run([
            "uv", "pip", "install", "--target", str(packages), "--only-binary", ":all:",
            "--python-version", "3.12", "--python-platform", "x86_64-manylinux_2_28",
            "--default-index", index, "-r", str(ROOT / requirements),
        ], check=True)
        output.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
            for name in OWNER_FILES if owner else FILES:
                target = Path(name).name if name in ("approval_site/function_app.py", "approval_site/host.json") else name
                archive.write(ROOT / name, target)
            for path in sorted(packages.rglob("*")):
                if path.is_file() and "__pycache__" not in path.parts:
                    archive.write(path, path.relative_to(work).as_posix())


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--index", required=True, help="Approved Python simple index URL (without credentials)")
    parser.add_argument("--owner", action="store_true", help="Build the separate owner site, not the mail API")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    build(args.output or ROOT / "dist" / ("owner.zip" if args.owner else "guard.zip"), args.index, args.owner)
