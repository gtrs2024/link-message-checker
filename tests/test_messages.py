"""Email text, headers, links in messages, attachments and QR codes."""
import io

import pytest
import qrcode
from PIL import Image

from app.checks.attachments import check_attachment
from app.checks.email_check import check_email
from app.checks.email_text import language
from app.checks.qr import BadImage, read_qr


def codes(result):
    return {f.code for f in result.findings}


def test_phishing_wording():
    r = check_email("Dear customer, your account will be blocked within 24 hours. Verify your account now and share the OTP. "
                    "You have won a lottery. Pay the processing fee.")
    assert {"words_greeting", "words_threat", "words_urgency", "words_credentials", "words_prize", "words_payment"} <= codes(r)
    assert r.value > 0.6


def test_hindi_wording_is_checked_and_labelled_limited():
    r = check_email("प्रिय ग्राहक, आपका खाता आज बंद हो जाएगा। तुरंत अपना ओटीपी साझा करें।")
    assert r.language == "hi" and {"words_threat", "words_credentials", "hindi_limited"} <= codes(r)
    assert not codes(r) & {"email_model_high", "email_model_medium"}


@pytest.mark.parametrize("text", [
    "Your OTP is 482913. Never share your OTP or PIN with anyone, including bank staff.",
    "आपका ओटीपी 482913 है। इसे किसी के साथ साझा न करें।",
    "Swiggy: Order 672325 delivered. Enjoy your meal! Bill amount: INR 431",
    "Hi, are we still meeting at the library today? I have the notes from class."])
def test_ordinary_messages_are_not_flagged(text):
    r = check_email(text)
    assert 70 * r.value < 31 and "words_credentials" not in codes(r)


def test_short_messages_use_rules_only():
    assert "short_rules_only" in codes(check_email("Your parcel is waiting for you at the shop near the station"))


MAIL = """From: "HDFC Bank" <alerts@random-host.example>
Reply-To: collect@other.example
To: someone@school.example
Subject: Account
Authentication-Results: mx.school.example; spf=fail smtp.mailfrom=random-host.example; dkim=none; dmarc=fail
MIME-Version: 1.0
Content-Type: text/html; charset=utf-8

<html><body><p>Please read the notice.</p><a href="https://evil-one.example/x">https://www.hdfcbank.com/</a>
<a href="https://evil-two.example/">Click</a></body></html>
"""


def test_headers_and_link_text():
    r = check_email(MAIL)
    assert {"sender_name_brand", "reply_to_differs", "auth_failed", "link_text_differs"} <= codes(r)
    assert r.sender == "random-host[.]example"
    assert {u.host for u in r.links} >= {"evil-one.example", "evil-two.example"}


def test_missing_headers_are_not_checked_rather_than_clear():
    r = check_email("Hello, please see the attached notes from yesterday's class.")
    missing = [f for f in r.findings if f.code in ("headers_missing", "auth_missing")]
    assert missing and all(f.status == "skipped" for f in missing)


def test_passing_authentication_never_lowers_the_score():
    good = MAIL.replace("spf=fail", "spf=pass").replace("dkim=none", "dkim=pass").replace("dmarc=fail", "dmarc=pass")
    r = check_email(good)
    assert "auth_passed" in codes(r) and all(f.weight >= 0 for f in r.findings)


@pytest.mark.parametrize("raw", [b"", b"\x00\xff\xfe" * 50, b"Content-Type: multipart/mixed; boundary=x\n\n--x\n" * 200,
                                 b"From: a@b.example\nSubject: =?utf-8?b?//////?=\n\n" + b"\xff" * 100, b"From: " + b"(" * 5000])
def test_broken_email_does_not_crash(raw):
    check_email(raw)


def test_language():
    assert language("नमस्ते, आप कैसे हैं") == "hi" and language("Hello, how are you") == "en"


def file_codes(name, data=b"hello"):
    return {f.code for f in check_attachment(name, data)["findings"]}


def test_attachments():
    assert {"file_double_extension", "file_dangerous"} <= file_codes("invoice.pdf.exe", b"MZ\x90")
    assert "file_disguised_program" in file_codes("photo.jpg", b"MZ\x90")
    assert "file_wrong_type" in file_codes("bill.pdf", b"PK\x03\x04")
    assert "file_macros" in file_codes("sheet.xlsm", b"PK\x03\x04")
    assert "file_web_page" in file_codes("login.html", b"<html>")
    assert "file_archive" in file_codes("a.zip", b"PK\x03\x04")
    assert "file_hidden_characters" in file_codes("invoice\u202efdp.exe", b"MZ")
    assert file_codes("notes.pdf", b"%PDF-1.7") == {"file_clear"}
    info = check_attachment("../../etc/passwd", b"abc")
    assert info["name"] == "passwd" and info["sha256"].startswith("ba7816bf")


def png(image) -> bytes:
    out = io.BytesIO()
    image.save(out, format="PNG")
    return out.getvalue()


def test_qr_codes():
    made = io.BytesIO()
    qrcode.make("https://a.example/qr").save(made, format="PNG")
    assert read_qr(made.getvalue()) == ["https://a.example/qr"]
    for data, code in ((b"not a picture", "not_image"), (png(Image.new("L", (300, 300), 255)), "no_qr"),
                       (png(Image.new("1", (6000, 6000))), "image_too_big")):
        with pytest.raises(BadImage) as error:
            read_qr(data)
        assert error.value.code == code


def test_a_harmless_plain_version_does_not_hide_the_html_one():
    raw = b"""From: a@b.example
Subject: Hi
MIME-Version: 1.0
Content-Type: multipart/alternative; boundary=x

--x
Content-Type: text/plain

Lunch at noon in the canteen, see you all there.
--x
Content-Type: text/html

<p>Your account will be blocked. Verify your account and share the OTP.</p><a href="https://evil.example/x">Open</a>
--x--
"""
    r = check_email(raw)
    assert {"words_threat", "words_credentials"} <= codes(r) and [u.host for u in r.links] == ["evil.example"]


def test_good_advice_cannot_be_repeated_to_hide_a_request():
    assert "words_credentials" in codes(check_email("Never share your OTP. " * 40 + "\n\nNow please send the OTP to our agent."))


def test_long_messages_are_marked_as_partly_read():
    assert "text_cut" in codes(check_email("word " * 60_000))


def test_the_riskiest_link_is_checked_even_when_it_comes_last(lists, registry):
    from app import scan
    many = " ".join(f"https://www.wikipedia.org/wiki/Page{i}" for i in range(40))
    r = scan.scan_message(many + " and http://listed.example/login")
    assert r["score"] >= 95 and r["partial"] and len(r["subject"]["links"]) == 10
