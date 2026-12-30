"""Compile the native reader allowlist on Linux, without applying it to the builder."""

import errno
import hashlib
import mmap
import os
from pathlib import Path
import sys
import tempfile

import pyseccomp as sc

from converter.subprocess_reader import FILTER_SHA256


def build(output):
    if (sys.platform != "linux" or os.uname().machine != "x86_64" or sc.system_arch() != sc.Arch.X86_64
            or sc.resolve_syscall(sc.Arch.NATIVE, "seccomp") != 317):
        raise RuntimeError("Build the filter on Linux x86-64")
    policy = sc.SyscallFilter(sc.ERRNO(errno.EPERM))
    for name in ("exit", "exit_group", "rt_sigreturn", "brk", "munmap", "mremap", "getrandom", "getpid"):
        policy.add_rule(sc.ALLOW, name)
    for clock in (0, 1, 2, 3):
        policy.add_rule(sc.ALLOW, "clock_gettime", sc.Arg(0, sc.EQ, clock))
    policy.add_rule(sc.ALLOW, "futex", sc.Arg(1, sc.MASKED_EQ, 0x80, 0x80))  # FUTEX_PRIVATE_FLAG
    policy.add_rule(sc.ALLOW, "mmap", sc.Arg(2, sc.EQ, mmap.PROT_READ | mmap.PROT_WRITE),
                    sc.Arg(3, sc.EQ, mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS))
    policy.add_rule(sc.ALLOW, "read", sc.Arg(0, sc.EQ, 0))
    policy.add_rule(sc.ALLOW, "write", sc.Arg(0, sc.EQ, 1))
    with tempfile.TemporaryFile() as stream:
        policy.export_bpf(stream)
        stream.seek(0)
        data = stream.read()
    if hashlib.sha256(data).hexdigest() != FILTER_SHA256:
        raise ValueError("Unexpected filter; use the documented libseccomp build")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(data)


if __name__ == "__main__":
    build(Path("dist/allow.bpf"))
