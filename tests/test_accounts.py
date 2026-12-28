"""Sign-in, history, keys, export, deletion, admin and Gmail.

Google is replaced by a stand-in that follows the real protocol: discovery,
state, nonce, PKCE and a signed identity token.
"""
import base64
import hashlib
import json
import time
from urllib.parse import parse_qs, urlsplit

import httpx
import pyotp
import pytest
from joserfc import jwt
from joserfc.jwk import RSAKey
from sqlalchemy import func, select

from app.db import session
from app.models import ApiKey, GmailToken, History, User, WrongResult
from app.routes import account, gmail
from app.security import decrypt, encrypt

KEY = RSAKey.generate_key(2048, {"kid": "k1"})


class Google:
    def __init__(self):
        self.asked, self.claims, self.scope = {}, {"sub": "g-1", "email": "student@school.example", "email_verified": True}, "openid email"
        self.key = KEY

    def answer(self, request):
        path = request.url.path
        if path.endswith("openid-configuration"):
            return httpx.Response(200, json={
                "issuer": "https://accounts.google.com", "authorization_endpoint": "https://accounts.google.com/o/oauth2/v2/auth",
                "token_endpoint": "https://oauth2.googleapis.com/token", "jwks_uri": "https://www.googleapis.com/oauth2/v3/certs",
                "id_token_signing_alg_values_supported": ["RS256"]})
        if path.endswith("/certs"):
            return httpx.Response(200, json={"keys": [KEY.as_dict(private=False)]})
        form = parse_qs(request.content.decode())
        challenge = base64.urlsafe_b64encode(hashlib.sha256(form["code_verifier"][0].encode()).digest()).rstrip(b"=").decode()
        assert challenge == self.asked["code_challenge"][0], "PKCE must match"
        now = int(time.time())
        claims = {"iss": "https://accounts.google.com", "aud": "id", "iat": now, "exp": now + 600} | self.claims
        if "nonce" in self.asked:
            claims.setdefault("nonce", self.asked["nonce"][0])
        body = {"access_token": "gmail-access", "expires_in": 3599, "token_type": "Bearer", "scope": self.scope}
        if "openid" in self.scope:
            body["id_token"] = jwt.encode({"alg": "RS256", "kid": "k1"}, claims, self.key)
        return httpx.Response(200, json=body)

    def visit(self, client, start, done, state=None):
        sent = client.get(start)
        assert sent.status_code == 302, sent.text
        self.asked = parse_qs(urlsplit(sent.headers["location"]).query)
        return client.get(done, params={"code": "c", "state": state or self.asked["state"][0]})


@pytest.fixture
def google(monkeypatch, settings):
    settings(google_client_id="id", google_client_secret="secret")
    g = Google()
    transport = httpx.MockTransport(g.answer)
    monkeypatch.setitem(account.OPTIONS, "transport", transport)
    monkeypatch.setitem(gmail.OPTIONS, "transport", transport)
    return g


def rows(table):
    with session() as db:
        return db.scalar(select(func.count()).select_from(table))


def test_sign_in(client, google):
    assert google.visit(client, "/sign-in", "/sign-in/done").status_code == 303
    assert "Signed in as student@school.example" in client.get("/account").text
    assert google.asked["scope"] == ["openid email"] and google.asked["redirect_uri"] == ["http://testserver/sign-in/done"]
    google.visit(client, "/sign-in", "/sign-in/done")
    assert rows(User) == 1


@pytest.mark.parametrize("change", [{"nonce": "wrong"}, {"aud": "another-app"}, {"iss": "https://evil.example"}, {"exp": 1000},
                                    {"email_verified": False}])
def test_a_bad_identity_token_is_refused(client, google, change):
    google.claims |= change
    google.visit(client, "/sign-in", "/sign-in/done")
    assert rows(User) == 0 and "Signed in as" not in client.get("/account").text


def test_a_token_signed_by_someone_else_is_refused(client, google):
    google.key = RSAKey.generate_key(2048, {"kid": "k1"})
    google.visit(client, "/sign-in", "/sign-in/done")
    assert rows(User) == 0


def test_a_forged_state_is_refused(client, google):
    google.visit(client, "/sign-in", "/sign-in/done", state="forged")
    assert rows(User) == 0


def test_without_google_keys_accounts_are_off(client):
    assert client.get("/sign-in").status_code == 404
    assert "isn't set up" in client.get("/account").text or "isn&#39;t set up" in client.get("/account").text


def test_signed_in_pages_need_sign_in(client):
    for method, path in (("get", "/account/export"), ("post", "/account/delete"), ("post", "/account/keys"), ("post", "/history/clear"),
                         ("post", "/history/keep"), ("post", "/sign-out"), ("post", "/gmail/disconnect")):
        assert getattr(client, method)(path).status_code == 401, path


def test_forms_need_the_token(client, login):
    login()
    assert client.post("/account/delete", data={"confirm": "DELETE", "form": "wrong"}).status_code == 403
    assert rows(User) == 1


def test_history_is_off_until_turned_on(client, login, registry):
    login()
    client.post("/check", data={"text": "https://some-shop.com/private?x=1"})
    assert rows(History) == 0
    client.post("/history/keep", data={"keep": "yes", "form": "form-token"})
    client.post("/check", data={"text": "https://some-shop.com/private?x=1"})
    with session() as db:
        h = db.scalar(select(History))
        assert (h.domain, h.kind) == ("some-shop[.]com", "url")
    page = client.get("/history").text
    assert "some-shop[.]com" in page and "private" not in page
    client.post("/history/keep", data={"keep": "no", "form": "form-token"})
    assert rows(History) == 0


def test_visitors_have_no_history(client, registry):
    client.post("/check", data={"text": "https://some-shop.com/"})
    assert rows(History) == 0 and "some-shop" not in client.get("/history").text


def test_keys_export_and_deletion(client, login, registry):
    uid = login(keep_history=True)
    client.post("/check", data={"text": "https://some-shop.com/"})
    page = client.post("/account/keys", data={"name": "<b>laptop</b>", "form": "form-token"}).text
    key = page.split("<code>pc_")[1].split("</code>")[0]
    assert "<b>laptop" not in page and "pc_" + key not in client.get("/account").text
    with session() as db:
        assert key not in db.scalar(select(ApiKey)).key_hash
        db.add(GmailToken(user_id=uid, token=encrypt("t"), expires=db.scalar(select(User)).created))
    data = client.get("/account/export").json()
    assert data["email"] == "student@school.example" and data["history"][0]["domain"] == "some-shop[.]com" and key not in json.dumps(data)
    assert client.post("/account/delete", data={"confirm": "no", "form": "form-token"}).status_code == 303 and rows(User) == 1
    assert "deleted" in client.post("/account/delete", data={"confirm": "DELETE", "form": "form-token"}).text
    assert [rows(t) for t in (User, History, ApiKey, GmailToken)] == [0, 0, 0, 0]
    assert client.get("/account/export").status_code == 401


def test_you_cannot_delete_someone_elses_key(client, login):
    login("one@school.example")
    client.post("/account/keys", data={"name": "a", "form": "form-token"})
    with session() as db:
        kid = db.scalar(select(ApiKey.id))
    login("two@school.example")
    client.post(f"/account/keys/{kid}/delete", data={"form": "form-token"})
    assert rows(ApiKey) == 1


def test_five_keys_at_most(client, login):
    login()
    codes = [client.post("/account/keys", data={"name": "a", "form": "form-token"}).status_code for _ in range(6)]
    assert codes == [200] * 5 + [409]


# --- admin ---------------------------------------------------------------------

def test_admin_is_hidden_from_everyone_else(client, login, settings):
    settings(admin_emails="boss@school.example")
    assert client.get("/admin").status_code == 404
    login()
    for path in ("/admin", "/admin/code.svg"):
        assert client.get(path).status_code == 404


def test_admin_needs_a_second_factor(client, login, settings):
    settings(admin_emails="boss@school.example")
    with session() as db:
        db.add(WrongResult(url="hxxps://odd[.]example/a", score=70, verdict="genuine"))
    login("boss@school.example")
    page = client.get("/admin").text
    assert "authenticator" in page and "odd[.]example" not in page and client.get("/admin/code.svg").status_code == 200
    assert client.post("/admin/reports/1", data={"action": "delete", "form": "form-token"}).status_code == 403
    with session() as db:
        secret = decrypt(db.scalar(select(User)).totp_secret)
        assert secret not in db.scalar(select(User)).totp_secret
    assert client.post("/admin/code", data={"code": "000000", "form": "form-token"}).status_code == 403
    code = pyotp.TOTP(secret).now()
    assert client.post("/admin/code", data={"code": code, "form": "form-token"}).status_code == 303
    page = client.get("/admin").text
    assert "odd[.]example" in page and "Lookup health" in page
    assert client.get("/admin/code.svg").status_code == 404                      # the secret is never shown again
    assert client.post("/admin/code", data={"code": code, "form": "form-token"}).status_code == 403          # used codes don't work twice
    with session() as db:
        rid = db.scalar(select(WrongResult.id))
    client.post(f"/admin/reports/{rid}", data={"action": "reviewed", "form": "form-token"})
    assert "0 waiting" in client.get("/admin").text
    client.post(f"/admin/reports/{rid}", data={"action": "delete", "form": "form-token"})
    assert rows(WrongResult) == 0


def test_admin_codes_cannot_be_guessed_quickly(client, login, settings):
    settings(admin_emails="boss@school.example")
    login("boss@school.example")
    client.get("/admin")
    codes = [client.post("/admin/code", data={"code": "111111", "form": "form-token"}).status_code for _ in range(7)]
    assert codes[-1] == 429


def test_the_admin_page_has_no_private_content(client, login, settings, registry):
    settings(admin_emails="boss@school.example")
    client.post("/check", data={"text": "https://some-shop.com/secret-page"})
    login("boss@school.example", totp_secret=encrypt("JBSWY3DPEHPK3PXP"))
    client.post("/admin/code", data={"code": pyotp.TOTP("JBSWY3DPEHPK3PXP").now(), "form": "form-token"})
    page = client.get("/admin").text
    assert "some-shop" not in page and "secret-page" not in page and "Url" in page


# --- Gmail ---------------------------------------------------------------------

def test_gmail_is_off_by_default(client, login):
    login()
    assert client.get("/gmail").status_code == client.get("/gmail/connect").status_code == 404
    assert "switched off" in client.get("/account").text


def gmail_server(request):
    if request.url.path.endswith("/messages"):
        return httpx.Response(200, json={"messages": [{"id": "m1"}, {"id": "m2"}]})
    if request.url.params.get("format") == "raw":
        mail = b"From: a@random.example\nSubject: Hi\n\nYour account will be blocked. Verify your account and send the OTP: http://bad.example/login"
        return httpx.Response(200, json={"raw": base64.urlsafe_b64encode(mail).decode().rstrip("=")})
    return httpx.Response(200, json={"payload": {"headers": [{"name": "From", "value": "A <a@random.example>"},
                                                             {"name": "Subject", "value": "<script>x</script> Your account"}]}})


def test_gmail_reads_only_the_messages_the_user_ticks(client, google, login, settings, network):
    settings(gmail_enabled=True)
    login()
    settings(google_client_id="id", google_client_secret="secret")
    google.scope = gmail.SCOPE
    assert google.visit(client, "/gmail/connect", "/gmail/done").headers["location"] == "/gmail"
    assert google.asked["scope"] == [gmail.SCOPE] and google.asked["access_type"] == ["online"]
    with session() as db:
        assert "gmail-access" not in db.scalar(select(GmailToken)).token
    network.answers["gmail.googleapis.com"] = gmail_server
    page = client.get("/gmail").text
    assert "&lt;script&gt;" in page and not any(r.url.params.get("format") == "raw" for r in network.requests)
    result = client.post("/gmail/check", data={"picked": ["m2", "../../evil"], "form": "form-token"})
    assert result.status_code == 200 and "bad[.]example" in result.text
    raw = [r.url.path for r in network.requests if r.url.params.get("format") == "raw"]
    assert raw == ["/gmail/v1/users/me/messages/m2"]
    network.answers["oauth2.googleapis.com"] = lambda r: httpx.Response(200)
    client.post("/gmail/disconnect", data={"form": "form-token"})
    assert rows(GmailToken) == 0 and network.requests[-1].url.path == "/revoke"


def test_gmail_refuses_if_the_user_did_not_grant_access(client, google, login, settings):
    settings(gmail_enabled=True)
    login()
    settings(google_client_id="id", google_client_secret="secret")
    google.scope = "email"
    google.visit(client, "/gmail/connect", "/gmail/done")
    assert rows(GmailToken) == 0
