"""Contained single-use Linux x86-64 reader without requiring unshare/user namespaces.

Never import document parsers in the parent process; only the disposable child
preloads extract/pdfplumber and seals itself with rlimits, NO_NEW_PRIVS,
PR_SET_DUMPABLE=0, fd closure, and the pinned seccomp BPF allowlist before
signaling READY to receive document bytes over stdin.
"""

import codecs
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path
import resource
import selectors
import socket
import stat
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
FILTER = HERE / "allow.bpf"
FILTER_SHA256 = "caa0ec0e7cf2e718b436a29a68bd15c2fb9548c66955cf338ebffecbd5e95d73"
MIB = 1 << 20
MAX_FILE = 8 * MIB
MAX_OUTPUT = MIB
READY = b"READY\n"
PR_SET_DUMPABLE, PR_GET_DUMPABLE = 4, 3
PR_SET_NO_NEW_PRIVS, PR_GET_NO_NEW_PRIVS = 38, 39
SYS_SECCOMP, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC = 317, 1, 1


class Program(ctypes.Structure):
    _fields_ = [("length", ctypes.c_ushort), ("instructions", ctypes.c_void_p)]


def _require(ok):
    if not ok:
        raise RuntimeError("Reader isolation failed")


def _denied(operation):
    try:
        operation()
    except OSError as exc:
        _require(exc.errno == errno.EPERM)
    else:
        raise RuntimeError("Operation was not denied")


def _verify_filter(path: Path, expected_sha256: str) -> bytes:
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as src:
        raw = src.read(401)
    _require(len(raw) == 400 and hashlib.sha256(raw).hexdigest() == expected_sha256)
    return raw


def _exchange(child, data: bytes, deadline: float) -> dict:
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


def isolated(data: bytes, kind: str, member: int, packages: Path) -> dict:
    if (sys.platform != "linux" or os.geteuid() == 0 or os.uname().machine != "x86_64"
            or sys.implementation.name != "cpython" or sys.version_info[:2] != (3, 12)):
        raise RuntimeError("Requires unprivileged x86-64 Linux CPython 3.12")
    if (type(data) is not bytes or not 0 < len(data) <= MAX_FILE or kind not in ("pdf", "csv", "docx", "xlsx", "zip")
            or type(member) is not int or not -1 <= member < 32 or (member != -1 and kind != "zip")):
        raise ValueError("Invalid conversion request")
    packages = Path(packages)
    if (not packages.is_absolute() or packages.is_symlink() or packages.resolve(strict=True) != packages
            or not all((packages / mod / "__init__.py").is_file() for mod in ("defusedxml", "pdfplumber"))):
        raise ValueError("Use a dedicated absolute reader dependency directory")
    _verify_filter(FILTER, FILTER_SHA256)
    deadline = time.monotonic() + 12
    with subprocess.Popen([
        sys.executable, "-IBS", "-X", "utf8", str(Path(__file__).resolve()),
        kind, str(member), str(packages), FILTER_SHA256,
    ], cwd="/", env={"LC_ALL": "C.UTF-8"}, close_fds=True, bufsize=0,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as child:
        try:
            return _exchange(child, data, deadline)
        finally:
            if child.poll() is None:
                child.kill()


def _preload(kind: str, packages: Path):
    sys.path[:0] = [str(HERE), str(packages)]
    import extract
    for name in ("utf-8-sig", "cp437", "latin1", "cp1252", "utf-16-be", "utf-16-le",
                 "mac_roman", "unicode_escape", "ascii"):
        codecs.lookup(name)
    if kind in ("pdf", "zip"):
        import pdfplumber
        import pdfminer.ascii85
        import pdfminer.ccitt
        import pdfminer.cmapdb
        import pdfminer.encodingdb
        import pdfminer.fontmetrics
        import pdfminer.lzw
        import pdfminer.pdfdocument
        import pdfminer.pdfpage
        import pdfminer.pdfparser
        import pdfminer.pdftypes
        import pdfminer.runlength
        from pdfminer.pdfinterp import PDFPageInterpreter
        from pdfplumber.page import PDFPageAggregatorWithMarkedContent
    return extract.response


def _seal(kind: str, packages: Path, filter_hash: str):
    _require(sys.platform == "linux" and os.uname().machine == "x86_64"
             and ctypes.sizeof(ctypes.c_void_p) == 8 and os.geteuid() != 0)
    _require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode)
    _require(set(os.environ) <= {"LC_ALL", "LC_CTYPE"})
    os.environ.clear()
    _require(stat.S_ISFIFO(os.fstat(0).st_mode) and stat.S_ISFIFO(os.fstat(1).st_mode))
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    _require(libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0)
    _require(libc.prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 1)
    for key, limit in ((resource.RLIMIT_AS, 384 * MIB), (resource.RLIMIT_CPU, 8),
                       (resource.RLIMIT_FSIZE, MIB), (resource.RLIMIT_CORE, 0),
                       (resource.RLIMIT_NOFILE, 32)):
        for current in resource.getrlimit(key):
            if current != resource.RLIM_INFINITY:
                limit = min(current, limit)
        resource.setrlimit(key, (limit, limit))
        _require(resource.getrlimit(key) == (limit, limit))
    raw = _verify_filter(FILTER, filter_hash)
    buf = ctypes.create_string_buffer(raw)
    program = Program(len(raw) // 8, ctypes.addressof(buf))
    parser = _preload(kind, packages)
    _require(not os.environ and len(os.listdir("/proc/self/task")) == 1)
    os.closerange(2, 65536)
    for fd in map(int, os.listdir("/proc/self/fd")):
        if fd >= 2:
            try:
                os.fstat(fd)
            except OSError as exc:
                _require(exc.errno == errno.EBADF)
            else:
                raise RuntimeError("Unexpected descriptor")
    _require(libc.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) == 0)
    _require(libc.prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) == 0)
    _require(libc.syscall(SYS_SECCOMP, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC,
                          ctypes.byref(program)) == 0)
    for family in (socket.AF_INET, socket.AF_INET6, socket.AF_UNIX):
        _denied(lambda: socket.socket(family, socket.SOCK_STREAM))
    _denied(lambda: os.open(FILTER, os.O_RDONLY))
    _denied(lambda: os.open("/tmp/amg-write-probe", os.O_WRONLY | os.O_CREAT))
    _denied(lambda: os.stat(FILTER))
    _denied(lambda: os.dup(1))
    _denied(lambda: os.write(2, b""))
    _denied(lambda: os.read(1, 0))
    _denied(lambda: os.execve("/nonexistent-amg-probe", ["x"], {}))
    return parser


def _send(data: bytes):
    view = memoryview(data)
    while view:
        n = os.write(1, view)
        _require(n > 0)
        view = view[n:]


def main():
    kind, member, packages_str, filter_hash = sys.argv[1:]
    _require(kind in ("pdf", "csv", "docx", "xlsx", "zip"))
    packages = Path(packages_str)
    _require(packages.is_absolute() and not packages.is_symlink() and packages.resolve(strict=True) == packages)
    parser = _seal(kind, packages, filter_hash)
    _send(READY)
    data = bytearray()
    while len(data) <= MAX_FILE:
        part = os.read(0, 65536)
        if not part:
            break
        data.extend(part)
    _require(0 < len(data) <= MAX_FILE)
    result = parser(bytes(data), kind, int(member))
    _require(0 < len(result) <= MAX_OUTPUT)
    _send(result)
    os._exit(0)


if __name__ == "__main__":
    main()
