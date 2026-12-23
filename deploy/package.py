"""Build a Linux Functions zip from a positive list, not the working directory."""

import argparse
import hashlib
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
    "guard/approval.py", "guard/enrollment.py", "guard/exceptions.py", "guard/pickup.py", "guard/documents.py",
)
OWNER_FILES = (
    "approval_site/function_app.py", "approval_site/host.json", "requirements.txt", "requirements-local.txt",
    "requirements-approval.txt", "approval_site/__init__.py", "approval_site/oidc.py",
    "approval_site/templates/page.html", "approval_site/static/owner.css", "approval_site/static/passkey.js",
    "guard/__init__.py", "guard/azure.py", "guard/quota.py", "guard/approval.py", "guard/enrollment.py",
)


def write_file(archive: zipfile.ZipFile, name: str, data: bytes):
    # The Linux worker may not own files extracted by the deployment service.
    entry = zipfile.ZipInfo(name)
    entry.create_system = 3  # Unix, including when built on Windows
    entry.external_attr = 0o100644 << 16
    archive.writestr(entry, data, compress_type=zipfile.ZIP_DEFLATED)


def installed(packages):
    for path in sorted(packages.rglob("*")):
        # uv's console launchers can embed the build host's interpreter path.
        relative = path.relative_to(packages)
        if path.is_file() and relative.parts[0] not in (".lock", "bin", "Scripts") and "__pycache__" not in relative.parts:
            yield relative.as_posix(), path.read_bytes()


def build(output: Path, index: str, owner: bool = False, horizon: Path | None = None,
          native_reader: Path | None = None):
    if owner and (horizon is not None or native_reader is not None):
        raise ValueError("The owner site cannot contain a classifier or reader")
    files = OWNER_FILES if owner else FILES
    requirements = ["-r", str(ROOT / ("requirements-approval.txt" if owner else "requirements.txt"))]
    assets = {}
    sys.path.insert(0, str(ROOT))
    try:
        if native_reader is not None:
            from guard.native_reader import FILTER_SHA256, fingerprint
            with native_reader.open("rb") as policy:
                data = policy.read(401)
            if hashlib.sha256(data).hexdigest() != FILTER_SHA256:
                raise ValueError("Unexpected native reader filter")
            reader = {"converter/allow.bpf": data}
            for name in ("guard/native_reader.py", "converter/once.py", "converter/extract.py"):
                reader[name] = (ROOT / name).read_bytes().replace(b"\r\n", b"\n")
        if horizon is not None:
            from guard.horizon import ASSETS, MODEL_DIR, verified
            files += ("guard/horizon.py", "requirements-horizon.txt")
            requirements.extend(["-r", str(ROOT / "requirements-horizon.txt")])
            assets = {f"{MODEL_DIR}/{name}": verified(horizon, name) for name in ASSETS}
    finally:
        sys.path.pop(0)
    install = [
        "uv", "pip", "install", "--only-binary", ":all:", "--link-mode", "copy",
        "--python-version", "3.12", "--python-platform", "x86_64-manylinux_2_28", "--default-index", index,
    ]
    with tempfile.TemporaryDirectory() as work:
        packages = Path(work) / ".python_packages" / "lib" / "site-packages"
        subprocess.run([*install, "--target", str(packages), *requirements], check=True)
        version = None
        if native_reader is not None:
            separate = Path(work) / "reader"
            subprocess.run([*install, "--target", str(separate), "--require-hashes",
                            "-r", str(ROOT / "converter/reader.lock")], check=True)
            for name, data in installed(separate):
                if name.endswith(".pth"):
                    raise ValueError("Unexpected reader path configuration")
                reader[f"converter/packages/{name}"] = data
            version = fingerprint(reader.items())
            assets.update(reader)
        output.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
            for name in files:
                if name == "guard/__init__.py" and (horizon is not None or version):
                    # Bind defaults to the build, not to the presence of files at runtime.
                    detector = "embedded" if horizon is not None else "off"
                    write_file(archive, name, f'DEFAULT_DETECTOR = "{detector}"\nNATIVE_READER_SHA256 = {version!r}\n'.encode())
                    continue
                target = Path(name).name if name in ("approval_site/function_app.py", "approval_site/host.json") else name
                write_file(archive, target, (ROOT / name).read_bytes().replace(b"\r\n", b"\n"))
            for name, data in assets.items():
                write_file(archive, name, data)
            for name, data in installed(packages):
                write_file(archive, ".python_packages/lib/site-packages/" + name, data)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--index", required=True, help="Approved Python simple index URL (without credentials)")
    target = parser.add_mutually_exclusive_group()
    target.add_argument("--owner", action="store_true", help="Build the separate owner site, not the mail API")
    target.add_argument("--horizon", type=Path, help="Include pinned files from this directory in a private guard ZIP")
    parser.add_argument("--native-reader", type=Path, metavar="BPF", help="Include isolated reader with the pinned filter")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    name = "owner" if args.owner else "guard-horizon" if args.horizon else "guard"
    if args.native_reader:
        name += "-native"
    build(args.output or ROOT / "dist" / f"{name}.zip", args.index, args.owner, args.horizon, args.native_reader)
