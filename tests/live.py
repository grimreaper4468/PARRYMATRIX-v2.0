"""Real servers for the tests that need sockets: the hub over TLS, the mock Elastic lab, a free port."""
from __future__ import annotations

import importlib
import socket
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from pathlib import Path

import uvicorn

HERE = Path(__file__).parent


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


@contextmanager
def serve(app, certfile: str | None = None, keyfile: str | None = None):
    """Run an ASGI app on 127.0.0.1 in a thread; yields its base URL (https when a certificate is given)."""
    port = free_port()
    cfg = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", lifespan="off",
                         ssl_certfile=certfile, ssl_keyfile=keyfile)
    server = uvicorn.Server(cfg)
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    for _ in range(200):
        if server.started:
            break
        time.sleep(0.05)
    try:
        yield f"{'https' if certfile else 'http'}://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        t.join(5)


def mock_es_app(workdir: Path):
    """tests/seed.py's lab documents behind tests/mock_es.py (it reads its docs path from argv at import)."""
    subprocess.run([sys.executable, str(HERE / "seed.py")], cwd=workdir, check=True, capture_output=True)
    argv = sys.argv
    sys.argv = ["mock_es.py", str(workdir / "docs.json")]
    try:
        sys.modules.pop("mock_es", None)
        return importlib.import_module("mock_es").app
    finally:
        sys.argv = argv
