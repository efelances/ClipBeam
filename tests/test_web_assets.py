"""Tests for web assets, 4-language i18n parity, palette/high-contrast CSS, and JS syntax."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from fastapi.testclient import TestClient

from clipbeam.core.clipboard_sync import MemoryClipboardAdapter
from clipbeam.server.app import ClipBeamState, create_app

WEB_DIR = Path(__file__).resolve().parents[1] / "clipbeam" / "web"


def test_i18n_complete_across_all_four_languages():
    data = json.loads((WEB_DIR / "static" / "i18n.json").read_text(encoding="utf-8"))
    assert set(data.keys()) == {"en", "tr", "de", "es"}
    en_keys = set(data["en"].keys())
    assert len(en_keys) > 30
    for lang in ("tr", "de", "es"):
        assert set(data[lang].keys()) == en_keys
        for k, v in data[lang].items():
            assert isinstance(v, str) and v.strip(), f"Empty translation for {lang}.{k}"


def test_web_routes_zero_cdn_palette_and_js_syntax(tmp_path):
    state = ClipBeamState(
        data_dir=tmp_path,
        clipboard_adapter=MemoryClipboardAdapter(),
        desktop_token="desk-tok",
    )
    app = create_app(state)
    client = TestClient(app, client=("127.0.0.1", 50000), base_url="http://127.0.0.1:47831")

    for route in (
        "/m",
        f"/desktop?t={state.desktop_token}",
        "/manifest.webmanifest",
        "/static/crypto.js",
        "/static/i18n.json",
        "/static/styles.css",
        "/static/desktop.js",
        "/static/mobile.js",
        "/static/icon.svg",
    ):
        res = client.get(route)
        assert res.status_code == 200, route
        cleaned = res.text.replace("http://www.w3.org/2000/svg", "")
        assert "http://" not in cleaned and "https://" not in cleaned, f"External URL in {route}"

    manifest = client.get("/manifest.webmanifest").json()
    assert manifest["display"] == "browser"

    css = (WEB_DIR / "static" / "styles.css").read_text(encoding="utf-8")
    assert "#F7F5F0" in css
    assert "#1C1B19" in css
    assert "#245C46" in css
    assert '[data-theme="dark"]' in css
    assert '[data-contrast="high"]' in css

    for js_file in ("crypto.js", "desktop.js", "mobile.js"):
        subprocess.run(["node", "--check", str(WEB_DIR / "static" / js_file)], check=True)

    mobile_js = (WEB_DIR / "static" / "mobile.js").read_text(encoding="utf-8")
    for expected in (
        "enterBackgroundSleep",
        "hasRunningTransfers",
        "MAX_RECONNECT_ATTEMPTS",
        'loading = "lazy"',
        '"offline"',
    ):
        assert expected in mobile_js, f"Missing battery optimization symbol {expected} in mobile.js"
