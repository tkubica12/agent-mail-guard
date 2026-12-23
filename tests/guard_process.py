"""Test-only: serve the local guard in its own process, with synthetic mail, documents and Google keys.

Prints the bound loopback port, then serves until the parent closes stdin.
"""

import io
import os
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from waitress import create_server

import local_server
from guard.enrollment import GOOGLE_KEYS
from guard.model import Attachment, Message
from guard.service import Guard, Policy
from test_documents import CSV, parsed
from test_exceptions import fixture

provider = fixture()
provider.messages["a"] = Message("a", "Receipt", "desk@example.org", date=datetime.now(timezone.utc).isoformat(),
                                 attachments=[Attachment("bill.csv", "text/csv", CSV)])
token = Path(os.environ["MAIL_TOKEN_FILE"]).read_bytes().strip()
keys = Path(os.environ["SYNTHETIC_GOOGLE_KEYS"]).read_bytes()


def google(req, timeout):
    assert req.full_url == GOOGLE_KEYS
    return io.BytesIO(keys)


with patch("guard.http.configured", side_effect=lambda: Guard(provider, Policy.from_env())), \
        patch("guard.documents.convert", side_effect=parsed), patch("guard.enrollment.open_request", side_effect=google):
    server = create_server(local_server.application(token), host="127.0.0.1", port=0, asyncore_loop_timeout=0.1)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    print(server.effective_port, flush=True)
    sys.stdin.buffer.read(1)
    server.task_dispatcher.shutdown()
    server.close()
    thread.join(timeout=5)
