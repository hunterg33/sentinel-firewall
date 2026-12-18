import base64
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.dashboard.server import Dashboard  # noqa: E402

USERNAME = "admin"
PASSWORD = "test-password-not-real"


def basic_auth(username=USERNAME, password=PASSWORD):
    token = base64.b64encode(f"{username}:{password}".encode()).decode()
    return {"Authorization": f"Basic {token}"}


@pytest.fixture
def make_dashboard():
    """Factory for Dashboard instances with auth enabled. Each instance has
    its own Flask app and in-memory Limiter, so rate-limit state never leaks
    between tests."""
    def _make(**kwargs):
        d = Dashboard(**kwargs)
        d._auth_enabled = True
        d._auth_username = USERNAME
        d._auth_password = PASSWORD
        return d
    return _make


@pytest.fixture
def dashboard(make_dashboard):
    return make_dashboard()


@pytest.fixture
def client(dashboard):
    return dashboard.app.test_client()


@pytest.fixture
def auth():
    return basic_auth()


@pytest.fixture
def auth_csrf(dashboard):
    return {**basic_auth(), "X-CSRF-Token": dashboard._csrf_token}
