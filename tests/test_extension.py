"""The Chrome extension: few permissions, and nothing sent unless asked."""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

FOLDER = Path(__file__).resolve().parents[1] / "extension"
CODE = (FOLDER / "background.js").read_text()


def test_it_asks_for_the_menu_and_nothing_else():
    manifest = json.loads((FOLDER / "manifest.json").read_text())
    assert manifest["manifest_version"] == 3 and manifest["permissions"] == ["contextMenus"]
    assert not {"host_permissions", "optional_permissions", "optional_host_permissions", "content_scripts", "externally_connectable"} & set(manifest)
    assert all((FOLDER / p).exists() for p in manifest["icons"].values())


def test_it_never_contacts_anything_itself():
    assert not re.search(r"fetch\(|XMLHttpRequest|WebSocket|sendBeacon|\beval\b", CODE)
    assert CODE.count("chrome.tabs.create") == 1


@pytest.mark.skipif(not shutil.which("node"), reason="needs Node")
def test_clicking_the_menu_opens_only_our_site():
    """Run the real script with a stand-in for Chrome."""
    harness = """
    const fs = require("fs"), vm = require("vm"), out = {menus: [], tabs: []}; let install, click;
    const chrome = {runtime: {onInstalled: {addListener: f => install = f}}, contextMenus: {create: m => out.menus.push(m), onClicked: {addListener: f => click = f}},
                    tabs: {create: t => out.tabs.push(t.url)}};
    const box = vm.createContext({chrome, encodeURIComponent, importScripts: n => vm.runInContext(fs.readFileSync(n, "utf8"), box)});
    vm.runInContext(fs.readFileSync("background.js", "utf8"), box);
    install(); out.before = out.tabs.length;
    click({menuItemId: "other", linkUrl: "https://a.example/"});
    click({menuItemId: "check-link", linkUrl: "https://evil.example/?a=1&b=2#x"});
    console.log(JSON.stringify(out));"""
    out = json.loads(subprocess.run(["node", "-e", harness], cwd=FOLDER, capture_output=True, text=True, check=True, timeout=20).stdout)
    assert out["menus"][0]["contexts"] == ["link"] and out["before"] == 0
    assert out["tabs"] == ["https://link-message-checker.vercel.app/link#https%3A%2F%2Fevil.example%2F%3Fa%3D1%26b%3D2%23x"]
