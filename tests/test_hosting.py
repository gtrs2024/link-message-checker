"""Running on Vercel: settings, a disk that can't be written to, and the daily job."""
import json
from pathlib import Path

import httpx
import pytest

from app.config import Settings
from app.lookups import blocklists
from app.lookups.blocklists import refresh_if_old          # the real one: conftest switches it off in the app
from app.checks.urltools import parse
from app.routes import tasks

ROOT = Path(__file__).resolve().parents[1]
SECRET = "a-daily-job-secret-123"


def on_vercel(**values) -> Settings:
    known = {"vercel": "1", "vercel_project_production_url": "my-checker.vercel.app", "secret_key": "k" * 40,
             "cron_secret": SECRET, "database_url": "postgresql://user@db.example/main"}
    return Settings(_env_file=None, **(known | values))


def test_vercel_fills_in_its_own_settings():
    s = on_vercel()
    s.check()
    assert s.production and s.public_url == "https://my-checker.vercel.app" and s.client_ip_header == "x-vercel-forwarded-for"
    assert on_vercel(public_url="https://checker.example").public_url == "https://checker.example"


@pytest.mark.parametrize("missing", [{"secret_key": ""}, {"cron_secret": ""}, {"database_url": "sqlite:///local.db"},
                                     {"vercel_project_production_url": ""}])
def test_it_refuses_to_start_when_something_is_missing(missing):
    with pytest.raises(RuntimeError):
        on_vercel(**missing).check()


def test_lists_go_to_the_spare_folder_when_ours_is_read_only(monkeypatch, tmp_path):
    (tmp_path / "file").write_text("")
    monkeypatch.setattr(blocklists, "FOLDER", tmp_path / "file" / "lists")       # can't be created
    blocklists.build("phishing_database", ["http://listed.example/login"], [])
    assert blocklists.is_listed("phishing_database", parse("http://listed.example/login"))
    assert (blocklists.SPARE / "phishing_database.npz").exists()


def test_the_newer_of_two_copies_is_used(monkeypatch, lists):
    ours = blocklists.FOLDER
    monkeypatch.setattr(blocklists, "FOLDER", blocklists.SPARE)
    blocklists.build("phishing_database", ["http://newer.example/login"], [])
    monkeypatch.setattr(blocklists, "FOLDER", ours)
    old = json.loads((ours / "phishing_database.json").read_text()) | {"updated": "2020-01-01T00:00:00+00:00"}
    (ours / "phishing_database.json").write_text(json.dumps(old))
    blocklists._load.cache_clear()
    assert blocklists.is_listed("phishing_database", parse("http://newer.example/login"))


def test_a_new_copy_of_the_site_takes_the_list_from_the_database(settings, network, lists):
    settings(vercel="1")
    blocklists._keep_copy("phishing_database")
    for f in blocklists.FOLDER.glob("*"):
        f.unlink()
    blocklists._load.cache_clear()
    refresh_if_old(starting=True)
    assert blocklists.is_listed("phishing_database", parse("http://listed.example/login"))
    assert network.requests == []


def test_visitors_never_start_a_download_on_vercel(settings, network):
    settings(vercel="1")
    refresh_if_old(starting=True)
    assert network.requests == [] and blocklists.info("phishing_database") is None


@pytest.mark.parametrize("sent", [None, "", "Bearer ", "Bearer wrong", SECRET])
def test_the_daily_job_needs_its_secret(client, network, settings, sent):
    settings(cron_secret=SECRET)
    reply = client.get("/tasks/daily", headers={"Authorization": sent} if sent is not None else {})
    assert reply.status_code == 404 and network.requests == []


def test_no_secret_means_nobody_can_start_it(client, network):
    assert client.get("/tasks/daily", headers={"Authorization": "Bearer "}).status_code == 404 and network.requests == []


def test_the_daily_job_updates_the_lists(client, network, settings):
    settings(cron_secret=SECRET)
    links = "\n".join(f"http://site{i}.example/a" for i in range(1200))
    network.answers["phish.co.za"] = lambda r: httpx.Response(200, text=links if "links" in r.url.path else "worse.example")
    reply = client.get("/tasks/daily", headers={"Authorization": f"Bearer {SECRET}"})
    assert reply.status_code == 200 and reply.json() == {"phishing_database": "updated"}
    assert blocklists.is_listed("phishing_database", parse("https://worse.example/"))


def test_a_failed_update_is_reported_and_keeps_the_old_list(client, network, settings, lists):
    settings(cron_secret=SECRET)
    network.answers["phish.co.za"] = lambda r: httpx.Response(503)
    reply = client.get("/tasks/daily", headers={"Authorization": f"Bearer {SECRET}"})
    assert reply.status_code == 500 and reply.json() == {"phishing_database": "failed"}
    assert blocklists.is_listed("phishing_database", parse("http://listed.example/login"))


def test_the_vercel_file_matches_the_app():
    config = json.loads((ROOT / "vercel.json").read_text())
    assert [s["path"] for s in config["schedules"].values()] == [r.path for r in tasks.router.routes]
    (entry, options), = config["functions"].items()
    assert (ROOT / entry).exists()
    left_out = {part.split("/")[0] for part in options["excludeFiles"].strip("{}").split(",")}
    assert not left_out & {"app", "models"} and "data/**" not in options["excludeFiles"]
