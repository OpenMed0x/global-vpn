import ipaddress

from fastapi.testclient import TestClient

from wg_manager import config as cfg
from wg_manager.app import app
from wg_manager.keys import (
    generate_keypair,
    is_valid_private_key,
    is_valid_public_key,
    public_key,
)
from wg_manager.store import Store
from wg_manager.wireguard import parse_dump

client = TestClient(app)


def test_keypair_roundtrip():
    pair = generate_keypair()
    assert is_valid_private_key(pair.private)
    assert is_valid_public_key(pair.public)
    assert public_key(pair.private) == pair.public


def test_invalid_keys_rejected():
    assert not is_valid_public_key("not-base64!!!")
    assert not is_valid_private_key("aGVsbG8=")  # wrong length


def test_render_configs():
    settings = cfg.ServerSettings(
        private_key=generate_keypair().private,
        address="10.8.0.1/24",
        public_host="vpn.example.com:51820",
    )
    pair = generate_keypair()
    peer = cfg.Peer(name="alice", public_key=pair.public, private_key=pair.private, address="10.8.0.2/32")
    server_conf = cfg.render_server_config(settings, [peer])
    client_conf = cfg.render_client_config(settings, peer)
    assert "ListenPort = 51820" in server_conf
    assert "AllowedIPs = 10.8.0.2/32" in server_conf
    assert cfg.server_public_key(settings) in client_conf
    assert "Endpoint = vpn.example.com:51820" in client_conf
    assert "AllowedIPs = 0.0.0.0/0, ::/0" in client_conf


def test_next_peer_address_skips_used(tmp_path):
    settings = cfg.ServerSettings(address="10.9.0.1/29")
    used = ["10.9.0.1/29", "10.9.0.2/32", "10.9.0.3/32"]
    addr = cfg.next_peer_address(settings, used)
    assert ipaddress.ip_interface(addr).ip == ipaddress.ip_address("10.9.0.4")


def test_store_crud(tmp_path):
    store = Store(tmp_path / "m.db")
    pair = generate_keypair()
    peer = store.add_peer(cfg.Peer(name="bob", public_key=pair.public, private_key=pair.private, address="10.8.0.2/32"))
    assert peer.peer_id is not None
    assert [p.name for p in store.list_peers()] == ["bob"]
    store.update_peer(peer.peer_id, enabled=False)
    assert store.get_peer(peer.peer_id).enabled is False
    store.delete_peer(peer.peer_id)
    assert store.list_peers() == []
    assert any(a["action"] == "peer_removed" for a in store.audit_log())


def test_parse_dump():
    sample = (
        "priv\tpub\t51820\toff\n"
        "peerpub\tpsk\t1.2.3.4:1234\t10.8.0.2/32\t1700000000\t100\t200\t25\n"
    )
    _, statuses = parse_dump(sample)
    assert statuses["peerpub"].rx_bytes == 100
    assert statuses["peerpub"].tx_bytes == 200
    assert "2023" in statuses["peerpub"].last_handshake


def test_api_peer_lifecycle(tmp_path, monkeypatch):
    monkeypatch.setenv("WG_MANAGER_DB", str(tmp_path / "api.db"))
    import importlib
    import wg_manager.app as appmod
    importlib.reload(appmod)
    test_client = TestClient(appmod.app)

    res = test_client.get("/api/settings")
    assert res.status_code == 200
    assert res.json()["public_key"]

    created = test_client.post("/api/peers", json={"name": "carol"})
    assert created.status_code == 200
    peer_id = created.json()["id"]
    assert created.json()["address"] == "10.8.0.2/32"

    conf = test_client.get(f"/api/peers/{peer_id}/config")
    assert conf.status_code == 200
    assert "[Interface]" in conf.text

    rotated = test_client.post(f"/api/peers/{peer_id}/rotate")
    assert rotated.status_code == 200
    assert rotated.json()["public_key"] != created.json()["public_key"]

    assert test_client.delete(f"/api/peers/{peer_id}").status_code == 200
    assert test_client.get("/api/peers").json() == []
