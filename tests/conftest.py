"""Shared test set-up.

Every test runs with the network cut off. A test that tries to reach any
address outside this computer fails, and the attempt is recorded.
"""
import os
import socket
import tempfile
from pathlib import Path

FOLDER = Path(tempfile.mkdtemp(prefix="checker-tests-"))
os.environ.update(
    ENVIRONMENT="development", SECRET_KEY="test-secret-key-that-is-long-enough-123", PUBLIC_URL="http://testserver",
    DATABASE_URL=os.environ.get("TEST_DATABASE_URL") or f"sqlite:///{FOLDER / 'test.db'}", SAFE_BROWSING_KEY="", PHISHTANK_ENABLED="false", RDAP_ENABLED="true",
    GOOGLE_CLIENT_ID="", GOOGLE_CLIENT_SECRET="", ADMIN_EMAILS="", GMAIL_ENABLED="false", TRUSTED_PROXIES="0", CLIENT_IP_HEADER="",
    VERCEL="", VERCEL_PROJECT_PRODUCTION_URL="", CRON_SECRET="")

import httpx  # noqa: E402
import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.config import get_settings  # noqa: E402
from app.db import Base, create_tables, engine, session  # noqa: E402
from app.lookups import blocklists, http  # noqa: E402

create_tables()


class Network:
    """What the app tried to contact."""

    def __init__(self):
        self.dns, self.connections, self.requests = [], [], []
        self.answers = {}                        # host -> function(request) -> httpx.Response

    def reply(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        answer = self.answers.get(request.url.host)
        if answer is None:
            raise httpx.ConnectError("no answer set up for this host")
        return answer(request)


@pytest.fixture(autouse=True)
def network(monkeypatch):
    net = Network()

    def no_dns(host, *args, **kwargs):
        net.dns.append(host)
        raise OSError("the network is off during tests")

    def no_connect(self, address):
        if self.family == getattr(socket, "AF_UNIX", None):
            return real_connect(self, address)
        net.connections.append(address)
        raise OSError("the network is off during tests")

    real_connect = socket.socket.connect
    for name in ("getaddrinfo", "gethostbyname", "gethostbyname_ex", "gethostbyaddr"):
        monkeypatch.setattr(socket, name, no_dns)
    monkeypatch.setattr(socket.socket, "connect", no_connect)
    monkeypatch.setattr(socket.socket, "connect_ex", no_connect)
    fake = httpx.Client(transport=httpx.MockTransport(net.reply), follow_redirects=False, trust_env=False)
    monkeypatch.setattr(http, "client", lambda: fake)
    return net


@pytest.fixture(autouse=True)
def clean(monkeypatch):
    """Empty tables and default settings for every test. Lists come from the test, not the web."""
    monkeypatch.setattr(blocklists, "FOLDER", FOLDER / "lists")
    monkeypatch.setattr(blocklists, "SPARE", FOLDER / "spare-lists")
    monkeypatch.setattr(blocklists, "refresh_if_old", lambda starting=False: None)
    blocklists._load.cache_clear()
    yield
    with session() as db:
        for table in reversed(Base.metadata.sorted_tables):
            db.execute(table.delete())
    for f in [*(FOLDER / "lists").glob("*"), *(FOLDER / "spare-lists").glob("*")]:
        f.unlink()
    blocklists._load.cache_clear()


@pytest.fixture
def settings(monkeypatch):
    """settings(gmail_enabled=True) changes a setting for one test."""
    def change(**values):
        for name, value in values.items():
            monkeypatch.setattr(get_settings(), name, value)
    return change


@pytest.fixture
def client():
    from app.main import app
    with TestClient(app, base_url="http://testserver", headers={"Origin": "http://testserver"}, follow_redirects=False) as c:
        yield c


@pytest.fixture
def lists():
    """A small blocklist made for the test."""
    return blocklists.build("phishing_database", ["http://listed.example/login"], ["bad-domain.example"])


def rdap_reply(created="1999-01-05T00:00:00Z", status=200):
    body = {"events": [{"eventAction": "registration", "eventDate": created}]}
    return lambda request: httpx.Response(status, json=body)


@pytest.fixture
def registry(network):
    """Answer every registry lookup. registry("2026-12-20") sets the date."""
    def answer(created="1999-01-05T00:00:00Z", status=200):
        for host in http.allowed_hosts() - http.FIXED_HOSTS:
            network.answers[host] = rdap_reply(created, status)
    answer()
    return answer


@pytest.fixture
def login(client, settings):
    """Sign in without Google, by writing the session the way sign-in does."""
    import base64
    import json

    import itsdangerous

    from app.models import User

    def do(email="student@school.example", **more):
        settings(google_client_id="id", google_client_secret="secret")
        with session() as db:
            user = User(google_sub="sub-" + email, email=email, **more)
            db.add(user)
            db.flush()
            uid, version = user.id, user.session_version
        data = base64.b64encode(json.dumps({"uid": uid, "v": version, "form": "form-token"}).encode())
        cookie = itsdangerous.TimestampSigner(get_settings().secret_key).sign(data).decode()
        client.cookies.set("session", cookie)
        return uid
    return do
