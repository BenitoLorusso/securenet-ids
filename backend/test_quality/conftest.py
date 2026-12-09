"""Fixture condivise per i test di qualità e integrazione."""
import os
import sys
import tempfile
from pathlib import Path

_tmp = tempfile.mkdtemp(prefix="securenet-test-")
os.environ.setdefault("SECURENET_DB_URL", f"sqlite:///{_tmp}/test.db")
os.environ.setdefault("SECURENET_MODE", "simulator")
os.environ.setdefault("SECURENET_SECRET_KEY", "chiave-di-test-" + "x" * 40)
os.environ.setdefault("SECURENET_ADMIN_USER", "admin")
os.environ.setdefault("SECURENET_ADMIN_PASSWORD", "password-di-test-1")

BACKEND_DIR = str(Path(__file__).resolve().parents[1])
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)