"""Tests for mobile QR onboarding, traffic charts and packaging."""

import importlib
import io
import zipfile

from fastapi.testclient import TestClient

from wg_manager import config as cfg
from wg_manager import qr
from wg_manager.keys import generate_keypair


def _sample_config() -> str:
    settings = cfg.ServerSettings(
        private_key=generate_keypair().private,
        public_host="vpn.example.com:51820",
    )
    peer = cfg.Peer(
        name="mobile", public_key=generate_keypair().public,
        private_key=generate_keypair().private, address="10.8.0.2/32",
        preshared_key=generate_keypair().private,
    )
    return cfg.render_client_config(settings, peer)


# ---------------- QR module ----------------
def test_qr_svg_and_uri():
    text = _sample_config()
    svg = qr.qr_svg(text)
    assert svg.lstrip().startswith("<?xml")
    assert "<svg" in svg and "</svg>" in svg
    uri = qr.qr_data_uri(text)
    assert uri.startswith("data:image/svg+xml;base64,")
    import base64
    decoded = base64.b64decode(uri.split(",", 1)[1]).decode("utf-8")
    assert "<svg" in decoded


def test_qr_png_is_valid():
    png = qr.qr_png_bytes(_sample_config())
    assert png[:8] == b"\x89PNG\r\n\x1a\n"
    assert len(png) > 200


# ---------------- usage series ----------------
def test_usage_series_deltas(tmp_path):
    from wg_manager.store import Store
    store = Store(tmp_path / "series.db")
    peer = store.add_peer(cfg.Peer(name="s", public_key=generate_keypair().public,
                                   private_key=generate_keypair().private,
                                   address="10.8.0.2/32"))
    store.record_sample(peer.peer_id, 1000, 500)   # baseline
    store.record_sample(peer.peer_id, 2500, 900)   # delta 1500 / 400
    store.record_sample(peer.peer_id, 3000, 2000)  # delta 500 / 1100
    series = store.usage_series(peer.peer_id, 100)
    assert [p["rx_delta"] for p in series] == [0, 1500, 500]
    assert [p["tx_delta"] for p in series] == [0, 400, 1100]
    assert series[0]["time"].endswith("+00:00")
    assert series[-1]["rx_bytes"] == 3000


# ---------------- API: QR + chart + export ----------------
def test_api_qr_and_chart(monkeypatch, tmp_path):
    monkeypatch.setenv("WG_MANAGER_DB", str(tmp_path / "extras.db"))
    monkeypatch.delenv("WG_ADMIN_TOKEN", raising=False)
    import wg_manager.app as appmod
    importlib.reload(appmod)
    c = TestClient(appmod.app)

    peer = c.post("/api/peers", json={"name": "phone"}).json()
    pid = peer["id"]

    # QR endpoints
    svg_res = c.get(f"/api/peers/{pid}/qrcode")
    assert svg_res.status_code == 200
    assert "svg" in svg_res.headers["content-type"]
    assert b"<svg" in svg_res.content
    png_res = c.get(f"/api/peers/{pid}/qrcode?format=png&download=1")
    assert png_res.status_code == 200
    assert png_res.headers["content-type"] == "image/png"
    assert "attachment" in png_res.headers["content-disposition"]
    data = c.get(f"/api/peers/{pid}/qrdata").json()
    assert data["peer_id"] == pid
    assert data["uri"].startswith("data:image/svg+xml;base64,")
    assert "PrivateKey" in data["config"]
    assert c.get("/api/peers/99999/qrcode").status_code == 404

    # Feed samples directly via the store, then check chart aggregation.
    appmod.store.record_sample(pid, 1000, 1000)
    appmod.store.record_sample(pid, 5000, 3000)
    chart = c.get(f"/api/peers/{pid}/usage/chart?range=1h").json()
    assert chart["range"] == "1h"
    assert chart["points"] == 2
    assert chart["total_rx_bytes"] == 4000
    assert chart["total_tx_bytes"] == 2000
    assert len(chart["series"]) == 2
    assert c.get("/api/peers/99999/usage/chart").status_code == 404

    # ZIP export now contains QR codes directory.
    zipped = c.get("/api/peers/export")
    with zipfile.ZipFile(io.BytesIO(zipped.content)) as z:
        names = z.namelist()
        assert any(n.startswith("qrcodes/") and n.endswith(".svg") for n in names)


# ---------------- static UI assets ----------------
def test_web_ui_serves_new_assets(monkeypatch, tmp_path):
    monkeypatch.setenv("WG_MANAGER_DB", str(tmp_path / "ui.db"))
    import wg_manager.app as appmod
    importlib.reload(appmod)
    c = TestClient(appmod.app)
    assert c.get("/").status_code == 200
    js = c.get("/static/app.js").text
    assert "showQR" in js and "renderChart" in js and "usage/chart" in js
    html = c.get("/").text
    assert 'id="qr-modal"' in html and 'id="chart-modal"' in html
