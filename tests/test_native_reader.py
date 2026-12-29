"""Only dummy pipes here. Real readers run under the opt-in packaged Linux test."""

import os
import subprocess
import sys
import time
import unittest
from contextlib import contextmanager
from unittest.mock import patch

from converter import subprocess_reader
from guard.native_reader import _exchange


@contextmanager
def channel(script):
    with subprocess.Popen([sys.executable, "-IBS", "-c", "import sys, time\n" + script],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          bufsize=0, env={}) as child:
        try:
            yield child
        finally:
            if child.poll() is None:
                child.kill()


@unittest.skipUnless(sys.platform == "linux", "requires Linux pipes")
class ReaderChannel(unittest.TestCase):
    def test_never_sends_input_before_exact_handshake(self):
        for script in ("pass", "print('NO')", "print('READY\\nextra')", "print('READ', end='')", "time.sleep(5)"):
            with self.subTest(script=script), channel(script) as child, patch.object(os, "write", wraps=os.write) as send:
                with self.assertRaises((RuntimeError, TimeoutError)):
                    _exchange(child, b"document", time.monotonic() + 0.5)
                send.assert_not_called()

    def test_bounded_complete_response_only(self):
        ready = "print('READY', flush=True)\nassert sys.stdin.buffer.read() == b'document'\n"
        for exchange in (_exchange, subprocess_reader._exchange):
            for script, error in (("print('x'*1048577)", RuntimeError), ("print('{}'); sys.exit(1)", RuntimeError),
                                  ("print('[]')", ValueError), ("print('{')", ValueError), ("time.sleep(5)", TimeoutError)):
                with self.subTest(exchange=exchange.__module__, script=script), channel(ready + script) as child:
                    with self.assertRaises(error):
                        exchange(child, b"document", time.monotonic() + 1)
