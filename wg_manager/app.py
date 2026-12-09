"""FastAPI management API and web UI for the WireGuard network."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Response
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import __version__, config as cfg
from .config import Peer, ServerSettings
from .keys import generate_keypair, generate_preshared_key, public_key
from .store import Store
from .wireguard import read_status

WEB_DIR = Path(__file__).parent / "web"

DB_PATH = os.environ.get("WG_MANAGER_DB", str(Path.home() / ".wg_manager" / "manager.db"))
ADMIN_TOKEN = os.environ.get("WG_ADMIN_TOKEN", "")

store = Store(DB_PATH)
app = FastAPI(title="global-vpn manager", version=__version__)


def _require_auth(authorization: str | None = Header(default=None)) -> None:
    if not ADMIN_TOKEN:
        return
    if authorization != f"Bearer {ADMIN_TOKEN}":
        raise HTTPException(status_code=401, detail="unauthorized")


def _settings() -> ServerSettings:
    return store.get_settings()


def _ensure_server_key(settings: ServerSettings) -> ServerSettings:
    if not settings.private_key:
        keypair = generate_keypair()
        settings.private_key = keypair.private
        store.save_settings(settings)
        store.log("server_key_generated", "initial server keypair")
    return settings


def _mask(value: str) -> str:
    return "********" if value else ""


# ---------- settings -------------------------------------------------
class SettingsUpdate(BaseModel):
    interface: str | None = None
    address: str | None = None
    listen_port: int | None = None
    dns: str | None = None
    mtu: int | None = None
    public_host: str | None = None
    client_allowed_ips: str | None = None
    post_up: str | None = None
    post_down: str | None = None
    private_key: str | None = None  # "********" keeps the current key


@app.get("/api/settings", dependencies=[Depends(_require_auth)])
def get_settings():
    settings = _ensure_server_key(_settings())
    data = settings.__dict__.copy()
    data["private_key"] = _mask(settings.private_key)
    data["public_key"] = cfg.server_public_key(settings)
    return data


@app.put("/api/settings", dependencies=[Depends(_require_auth)])
def update_settings(payload: SettingsUpdate):
    settings = _settings()
    for field, value in payload.model_dump(exclude_none=True).items():
        if field == "private_key":
            if value and value != _mask(settings.private_key):
                settings.private_key = value
        else:
            setattr(settings, field, value)
    store.save_settings(settings)
    store.log("settings_updated", "server settings updated")
    return {"ok": True}


@app.post("/api/settings/regenerate-key", dependencies=[Depends(_require_auth)])
def regenerate_server_key():
    settings = _settings()
    settings.private_key = generate_keypair().private
    store.save_settings(settings)
    store.log("server_key_regenerated", "all client configs must be regenerated")
    return {"ok": True, "public_key": cfg.server_public_key(settings)}


# ---------- peers ----------------------------------------------------
class PeerCreate(BaseModel):
    name: str
    allowed_ips: str = ""
    endpoint: str = ""
    persistent_keepalive: int = 25
    notes: str = ""
    use_preshared_key: bool = True
    tags: list[str] = []


class PeerUpdate(BaseModel):
    name: str | None = None
    allowed_ips: str | None = None
    endpoint: str | None = None
    persistent_keepalive: int | None = None
    notes: str | None = None
    enabled: bool | None = None
    tags: list[str] | None = None


def _peer_view(peer: Peer, status=None) -> dict:
    return {
        "id": peer.peer_id,
        "name": peer.name,
        "public_key": peer.public_key,
        "private_key": _mask(peer.private_key),
        "address": peer.address,
        "allowed_ips": peer.allowed_ips,
        "endpoint": peer.endpoint,
        "persistent_keepalive": peer.persistent_keepalive,
        "enabled": peer.enabled,
        "notes": peer.notes,
        "tags": peer.tags,
        "created_at": peer.created_at,
        "status": status,
    }


@app.get("/api/peers", dependencies=[Depends(_require_auth)])
def list_peers():
    settings = _ensure_server_key(_settings())
    _, statuses = read_status(settings.interface)
    result = []
    for peer in store.list_peers():
        status = statuses.get(peer.public_key)
        result.append(
            _peer_view(
                peer,
                {
                    "last_handshake": status.last_handshake,
                    "rx_bytes": status.rx_bytes,
                    "tx_bytes": status.tx_bytes,
                    "endpoint": status.endpoint,
                }
                if status
                else None,
            )
        )
    return result


@app.post("/api/peers", dependencies=[Depends(_require_auth)])
def create_peer(payload: PeerCreate):
    settings = _ensure_server_key(_settings())
    existing = store.list_peers()
    if any(p.name == payload.name for p in existing):
        raise HTTPException(status_code=400, detail="peer name already exists")
    used = [settings.address] + [p.address for p in existing]
    address = cfg.next_peer_address(settings, used)
    keypair = generate_keypair()
    peer = Peer(
        name=payload.name,
        public_key=keypair.public,
        private_key=keypair.private,
        address=address,
        allowed_ips=payload.allowed_ips,
        endpoint=payload.endpoint,
        preshared_key=generate_preshared_key() if payload.use_preshared_key else "",
        persistent_keepalive=payload.persistent_keepalive,
        notes=payload.notes,
        tags=payload.tags,
    )
    created = store.add_peer(peer)
    return _peer_view(created)


@app.get("/api/peers/{peer_id}", dependencies=[Depends(_require_auth)])
def get_peer(peer_id: int):
    peer = store.get_peer(peer_id)
    if not peer:
        raise HTTPException(status_code=404, detail="peer not found")
    return _peer_view(peer)


@app.put("/api/peers/{peer_id}", dependencies=[Depends(_require_auth)])
def update_peer(peer_id: int, payload: PeerUpdate):
    if not store.get_peer(peer_id):
        raise HTTPException(status_code=404, detail="peer not found")
    updated = store.update_peer(peer_id, **payload.model_dump(exclude_none=True))
    return _peer_view(updated)  # type: ignore[arg-type]


@app.delete("/api/peers/{peer_id}", dependencies=[Depends(_require_auth)])
def delete_peer(peer_id: int):
    if not store.get_peer(peer_id):
        raise HTTPException(status_code=404, detail="peer not found")
    store.delete_peer(peer_id)
    return {"ok": True}


@app.post("/api/peers/{peer_id}/rotate", dependencies=[Depends(_require_auth)])
def rotate_peer_key(peer_id: int):
    peer = store.get_peer(peer_id)
    if not peer:
        raise HTTPException(status_code=404, detail="peer not found")
    keypair = generate_keypair()
    peer = store.update_peer(
        peer_id,
        private_key=keypair.private,
        public_key=keypair.public,
        preshared_key=generate_preshared_key(),
    )
    store.log("peer_key_rotated", peer.name)  # type: ignore[union-attr]
    return _peer_view(peer)  # type: ignore[arg-type]


@app.get("/api/peers/{peer_id}/config", dependencies=[Depends(_require_auth)])
def download_peer_config(peer_id: int):
    peer = store.get_peer(peer_id)
    if not peer:
        raise HTTPException(status_code=404, detail="peer not found")
    settings = _ensure_server_key(_settings())
    text = cfg.render_client_config(settings, peer)
    filename = peer.name.replace("/", "_").replace(" ", "_") + ".conf"
    return Response(
        text,
        media_type="application/x-wireguard",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.get("/api/server/config", dependencies=[Depends(_require_auth)])
def download_server_config():
    settings = _ensure_server_key(_settings())
    text = cfg.render_server_config(settings, store.list_peers())
    filename = f"{settings.interface}.conf"
    return Response(
        text,
        media_type="application/x-wireguard",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.get("/api/audit", dependencies=[Depends(_require_auth)])
def audit_log(limit: int = 50):
    return store.audit_log(limit)


@app.get("/api/health")
def health():
    return {"status": "ok", "version": __version__, "db": DB_PATH}


# ---------- web UI ---------------------------------------------------
app.mount("/static", StaticFiles(directory=WEB_DIR), name="static")


@app.get("/", include_in_schema=False)
def index():
    return FileResponse(WEB_DIR / "index.html")
