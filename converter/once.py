"""One Linux x86-64 reader. No input is available until the isolation checks pass."""

import codecs
import ctypes
import errno
import hashlib
import os
from pathlib import Path
import resource
import socket
import stat
import sys

HERE = Path(__file__).resolve().parent
FILTER = HERE / "allow.bpf"
MIB = 1 << 20
PR_SET_DUMPABLE, PR_GET_DUMPABLE = 4, 3
PR_SET_NO_NEW_PRIVS, PR_GET_NO_NEW_PRIVS = 38, 39
PR_CAPBSET_READ, PR_CAPBSET_DROP = 23, 24
PR_GET_SECUREBITS, PR_SET_SECUREBITS = 27, 28
PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL = 47, 4
SECBIT_NOROOT_LOCKED_AND_SET = 3
LINUX_CAPABILITY_VERSION_3 = 0x20080522
SYS_SECCOMP, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC = 317, 1, 1


class Program(ctypes.Structure):
    _fields_ = [("length", ctypes.c_ushort), ("instructions", ctypes.c_void_p)]


def require(ok):
    if not ok:
        raise RuntimeError("Reader isolation failed")


def denied(operation):
    try:
        operation()
    except OSError as exc:
        require(exc.errno == errno.EPERM)
    else:
        raise RuntimeError("Operation was not denied")


def preload(kind):
    sys.path[:0] = [str(HERE), str(HERE / "packages")]
    import extract
    for name in ("utf-8-sig", "cp437", "latin1", "cp1252", "utf-16-be", "utf-16-le",
                 "mac_roman", "unicode_escape", "ascii"):
        codecs.lookup(name)
    if kind in ("pdf", "zip"):
        import pdfplumber
        from pdfminer.pdfinterp import PDFPageInterpreter
        from pdfplumber.page import PDFPageAggregatorWithMarkedContent
    return extract.response


def empty_root(libc, root):
    before = os.stat(root, follow_symlinks=False)
    require(stat.S_ISDIR(before.st_mode) and before.st_uid == 0 and not os.listdir(root))
    flags = os.ST_RDONLY | os.ST_NOSUID | os.ST_NODEV | os.ST_NOEXEC
    require(libc.mount(b"tmpfs", os.fsencode(root), b"tmpfs", ctypes.c_ulong(flags), b"size=1m,mode=0555") == 0)
    os.chroot(root)
    os.chdir("/")
    require(os.stat("/").st_dev != before.st_dev and not os.listdir("/"))
    require(os.statvfs("/").f_flag & flags == flags)
    try:
        os.stat(FILTER)
    except FileNotFoundError:
        return
    raise RuntimeError("Reader files still visible")


def drop_caps(libc):
    # UID 0 is only the outside non-root user mapped in the new user namespace.
    require(libc.prctl(PR_SET_SECUREBITS, SECBIT_NOROOT_LOCKED_AND_SET, 0, 0, 0) == 0)
    require(libc.prctl(PR_GET_SECUREBITS, 0, 0, 0, 0) == SECBIT_NOROOT_LOCKED_AND_SET)
    require(libc.prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) == 0)
    for cap in range(65):
        present = libc.prctl(PR_CAPBSET_READ, cap, 0, 0, 0)
        if present < 0 and ctypes.get_errno() == errno.EINVAL:
            require(cap >= 38)
            break
        require(present in (0, 1))
        if present:
            require(libc.prctl(PR_CAPBSET_DROP, cap, 0, 0, 0) == 0)
        require(libc.prctl(PR_CAPBSET_READ, cap, 0, 0, 0) == 0)
    else:
        raise RuntimeError("Unknown capability set")
    # v3 uses two sets of 32-bit effective, permitted and inheritable masks.
    header = (ctypes.c_uint32 * 2)(LINUX_CAPABILITY_VERSION_3, 0)
    caps = (ctypes.c_uint32 * 6)()
    require(libc.capset(header, caps) == 0 and libc.capget(header, caps) == 0 and not any(caps))


def seal(kind, root, filter_hash, parent):
    require(sys.platform == "linux" and os.uname().machine == "x86_64" and ctypes.sizeof(ctypes.c_void_p) == 8)
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode)
    require(os.getpid() == 1 and os.geteuid() == 0)
    for name, before in zip(("user", "mnt", "net", "pid", "ipc"), parent, strict=True):
        ns = os.stat("/proc/self/ns/" + name)
        require(f"{ns.st_dev}:{ns.st_ino}" != before)
    require(set(os.environ) <= {"LC_ALL", "LC_CTYPE"})
    os.environ.clear()
    require(stat.S_ISFIFO(os.fstat(0).st_mode) and stat.S_ISFIFO(os.fstat(1).st_mode))
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    require(libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0)
    require(libc.prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 1)
    for key, limit in ((resource.RLIMIT_AS, 384 * MIB), (resource.RLIMIT_CPU, 8),
                       (resource.RLIMIT_FSIZE, MIB), (resource.RLIMIT_CORE, 0),
                       (resource.RLIMIT_NPROC, 1), (resource.RLIMIT_NOFILE, 32)):
        for current in resource.getrlimit(key):
            if current != resource.RLIM_INFINITY:
                limit = min(current, limit)
        resource.setrlimit(key, (limit, limit))
        require(resource.getrlimit(key) == (limit, limit))
    with os.fdopen(os.open(FILTER, os.O_RDONLY | os.O_NOFOLLOW), "rb") as src:
        raw = src.read(401)
    require(len(raw) == 400 and hashlib.sha256(raw).hexdigest() == filter_hash)
    buf = ctypes.create_string_buffer(raw)
    program = Program(len(raw) // 8, ctypes.addressof(buf))
    parser = preload(kind)
    require(not os.environ and len(os.listdir("/proc/self/task")) == 1)
    os.closerange(2, 65536)
    for fd in map(int, os.listdir("/proc/self/fd")):
        if fd >= 2:
            try:
                os.fstat(fd)
            except OSError as exc:
                require(exc.errno == errno.EBADF)
            else:
                raise RuntimeError("Unexpected descriptor")
    empty_root(libc, root)
    drop_caps(libc)
    require(libc.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) == 0)
    require(libc.prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) == 0)
    require(libc.syscall(SYS_SECCOMP, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC,
                         ctypes.byref(program)) == 0)
    for family in (socket.AF_INET, socket.AF_INET6, socket.AF_UNIX):
        denied(lambda: socket.socket(family, socket.SOCK_STREAM))
    for flags in (os.O_RDONLY, os.O_WRONLY):
        denied(lambda: os.open(FILTER, flags))
    denied(lambda: os.stat(FILTER))
    denied(lambda: os.dup(1))
    denied(lambda: os.write(2, b""))
    denied(lambda: os.read(1, 0))
    return parser


def send(data):
    view = memoryview(data)
    while view:
        n = os.write(1, view)
        require(n > 0)
        view = view[n:]


def main():
    kind, member, root, filter_hash, *parent = sys.argv[1:]
    require(kind in ("pdf", "csv", "docx", "xlsx", "zip"))
    parser = seal(kind, root, filter_hash, parent)
    send(b"READY\n")
    data = bytearray()
    while len(data) <= 8 * MIB:
        part = os.read(0, 65536)
        if not part:
            break
        data.extend(part)
    require(0 < len(data) <= 8 * MIB)
    result = parser(bytes(data), kind, int(member))
    require(0 < len(result) <= MIB)
    send(result)
    os._exit(0)


if __name__ == "__main__":
    main()
