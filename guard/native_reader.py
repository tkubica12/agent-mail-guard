"""Linux Functions reader launcher. Never import a document parser here."""

import hashlib
import json
import os
from pathlib import Path
import selectors
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1] / "converter"
FILTER_SHA256 = "caa0ec0e7cf2e718b436a29a68bd15c2fb9548c66955cf338ebffecbd5e95d73"
MAX_FILE = 8 << 20
MAX_OUTPUT = 1 << 20
READY = b"READY\n"


def fingerprint(files):
    entries = sorted((name, hashlib.sha256(data).hexdigest()) for name, data in files)
    return hashlib.sha256(json.dumps(entries, separators=(",", ":")).encode()).hexdigest()


def _files():
    yield "guard/native_reader.py", Path(__file__).read_bytes()
    if ROOT.is_symlink():
        raise ValueError("Invalid reader directory")
    for path in ROOT.rglob("*"):
        if path.is_symlink():
            raise ValueError("Invalid reader file")
        if not path.is_dir():
            yield path.relative_to(ROOT.parent).as_posix(), path.read_bytes()


def _exchange(child, data, deadline):
    def left():
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Reader deadline")
        return remaining

    incoming = bytearray()
    pending = memoryview(data)
    ready = False
    with selectors.DefaultSelector() as pipes:
        os.set_blocking(child.stdout.fileno(), False)
        os.set_blocking(child.stdin.fileno(), False)
        pipes.register(child.stdout, selectors.EVENT_READ)
        while pipes.get_map():
            for key, _ in pipes.select(left()):
                if key.fileobj is child.stdin:
                    pending = pending[os.write(key.fd, pending[:65536]):]
                    if not pending:
                        pipes.unregister(child.stdin)
                        child.stdin.close()
                    continue
                part = os.read(key.fd, min(65536, MAX_OUTPUT + 1 - len(incoming)))
                if not part:
                    if not ready or pending:
                        raise RuntimeError("Incomplete reader handshake or input")
                    pipes.unregister(child.stdout)
                    break
                incoming.extend(part)
                if not ready:
                    if not READY.startswith(incoming):
                        raise RuntimeError("Invalid reader handshake")
                    if incoming == READY:
                        ready = True
                        incoming.clear()
                        pipes.register(child.stdin, selectors.EVENT_WRITE)
                elif pending or len(incoming) > MAX_OUTPUT:
                    raise RuntimeError("Invalid reader output")
    if child.wait(timeout=left()) or not incoming or time.monotonic() > deadline:
        raise RuntimeError("Incomplete reader output")
    result = json.loads(incoming.decode("utf-8"))
    if not isinstance(result, dict):
        raise ValueError("Invalid reader response")
    return result


def isolated(data, kind, member, version):
    if (sys.platform != "linux" or os.geteuid() == 0 or os.uname().machine != "x86_64"
            or sys.implementation.name != "cpython" or sys.version_info[:2] != (3, 12)):
        raise RuntimeError("Requires unprivileged x86-64 Linux CPython 3.12")
    if (type(data) is not bytes or not 0 < len(data) <= MAX_FILE or kind not in ("pdf", "csv", "docx", "xlsx", "zip")
            or type(member) is not int or not -1 <= member < 32 or member != -1 and kind != "zip"):
        raise ValueError("Invalid conversion request")
    deadline = time.monotonic() + 12
    if fingerprint(_files()) != version:
        raise RuntimeError("Reader integrity mismatch")
    parent = []
    for name in ("user", "mnt", "net", "pid", "ipc"):
        ns = os.stat("/proc/self/ns/" + name)
        parent.append(f"{ns.st_dev}:{ns.st_ino}")
    root = tempfile.mkdtemp(prefix="amg-", dir="/dev/shm")
    try:
        with subprocess.Popen([
            "/usr/bin/unshare", "--user", "--map-root-user", "--net", "--mount", "--propagation", "private",
            "--pid", "--ipc", "--fork", "--kill-child", sys.executable, "-IBS", "-X", "utf8",
            str(ROOT / "once.py"), kind, str(member), root, FILTER_SHA256, *parent,
        ], cwd="/", env={"LC_ALL": "C.UTF-8"}, close_fds=True, bufsize=0, stdin=subprocess.PIPE,
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as child:
            try:
                return _exchange(child, data, deadline)
            finally:
                if child.poll() is None:
                    child.kill()
    finally:
        os.rmdir(root)
