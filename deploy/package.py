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
)


def build(output: Path, index: str):
    with tempfile.TemporaryDirectory() as work:
        packages = Path(work) / ".python_packages" / "lib" / "site-packages"
        subprocess.run([
            "uv", "pip", "install", "--target", str(packages), "--only-binary", ":all:",
            "--python-version", "3.12", "--python-platform", "x86_64-manylinux_2_28",
            "--default-index", index, "-r", str(ROOT / "requirements.txt"),
        ], check=True)
        output.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
            for name in FILES:
                archive.write(ROOT / name, name)
            for path in sorted(packages.rglob("*")):
                if path.is_file() and "__pycache__" not in path.parts:
                    archive.write(path, path.relative_to(work).as_posix())


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--index", required=True, help="Approved Python simple index URL (without credentials)")
    parser.add_argument("--output", type=Path, default=ROOT / "dist" / "guard.zip")
    args = parser.parse_args()
    build(args.output, args.index)
