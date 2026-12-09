"""Fixture e preparazione condivisa dell'ambiente per i test del backend."""
import os
import sys
import tempfile
from pathlib import Path

# Database temporaneo, modalità simulatore e credenziali note, impostati prima di importare l'app.
_tmp = tempfile.mkdtemp(prefix="securenet-test-")
os.environ["SECURENET_DB_URL"] = f"sqlite:///{_tmp}/test.db"
os.environ["SECURENET_MODE"] = "simulator"
os.environ["SECURENET_SECRET_KEY"] = "chiave-di-test-" + "x" * 40
os.environ["SECURENET_ADMIN_USER"] = "admin"
os.environ["SECURENET_ADMIN_PASSWORD"] = "password-di-test-1"

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest  # noqa: E402


@pytest.fixture(autouse=True)
def _reset_login_throttle():
    """Funzione di supporto interna per reset login throttle."""
    from app import auth

    auth.throttle.reset()
    yield
    auth.throttle.reset()
