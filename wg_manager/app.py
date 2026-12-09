"""FastAPI management API and web UI for the WireGuard network."""

from __future__ import annotations

import asyncio
import csv
import io
import os
import secrets
import time
import zipfile
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import FileResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import __version__, config as cfg
from .billing import get_plan, minor_to_major, plan_view
from .payments import (
    available_providers,
    default_currency,
    expiry_from_now,
    get_provider,
)
from .auth import (
    OIDCConfig,
    authorization_url,
    discovery,
    email_allowed,
    exchange_code,
    make_session,
    new_pkce,
    oidc_enabled,
    read_session,
    verify_id_token,
)
from .config import Peer, ServerSettings
from .keys import generate_keypair, generate_preshared_key
from .mailer import (
    Mailer,
    days_until,
    reminder_days,
    render_reminder,
    SMTPConfig,
)
from .qr import qr_data_uri, qr_svg
from .store import Store
from .wireguard import read_status

WEB_DIR = Path(__file__).parent / "web"

DB_PATH = os.environ.get("WG_MANAGER_DB", str(Path.home() / ".wg_manager" / "manager.db"))
ADMIN_TOKEN = os.environ.get("WG_ADMIN_TOKEN", "")
POLL_SECONDS = max(10, int(os.environ.get("WG_QUOTA_POLL_SECONDS", "60")))

store = Store(DB_PATH)
mailer = Mailer(SMTPConfig.from_env())

# In-memory store for in-flight OIDC logins (state -> code_verifier, expiry).
_oauth_states: dict[str, tuple[str, float]] = {}


def _enforce_subscriptions() -> None:
    """Expire subscriptions past their date and disable their peers.

    Admin customers are exempt: they never lose access on subscription expiry.
    """
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    expired = store.expire_subscriptions(now)
    if not expired:
        return
    # Disable peers owned by non-admin customers whose subscriptions just expired.
    for customer in store.list_customers():
        if customer.get("is_admin") or customer.get("subscription_status") == "active":
            continue
        for peer in store.list_peers():
            if peer.customer_id == customer["id"] and peer.enabled:
                store.update_peer(peer.peer_id, enabled=False)
    store.log("subscriptions_expired", f"{expired} subscription(s) expired")


def _send_expiry_reminders() -> int:
    """Send expiry reminders at configured day thresholds, deduped per subscription."""
    thresholds = reminder_days()
    if not thresholds:
        return 0
    sent = 0
    for sub in store.list_subscriptions():
        if sub.get("status") != "active":
            continue
        customer = store.get_customer(sub["customer_id"])
        if not customer or customer.get("is_admin") or customer.get("status") != "active":
            continue
        if not customer.get("email"):
            continue
        left = days_until(sub["expires_at"])
        if left not in thresholds:
            continue
        if store.reminder_sent(sub["id"], left):
            continue
        subject, text, html = render_reminder(
            customer.get("name") or customer["email"], sub["expires_at"], left,
            get_plan().name,
        )
        result = mailer.send(customer["email"], subject, text, html)
        store.record_reminder(sub["id"], left, customer["email"], subject, result.backend)
        if result.ok:
            sent += 1
    return sent


def _enforce_quotas() -> None:
    """Sample wg counters, accumulate usage, and disable peers past quota."""
    settings = store.get_settings()
    if not settings.private_key:
        return
    _, statuses = read_status(settings.interface)
    if not statuses:
        return
    for peer in store.list_peers():
        status = statuses.get(peer.public_key)
        if not status:
            continue
        store.record_sample(peer.peer_id, status.rx_bytes, status.tx_bytes)
        if peer.quota_gb and peer.quota_used_bytes >= int(peer.quota_gb * 1024 ** 3):
            store.update_peer(peer.peer_id, enabled=False)
            store.log("quota_exceeded", f"{peer.name} exceeded {peer.quota_gb} GB")


async def _quota_poller() -> None:
    while True:
        await asyncio.sleep(POLL_SECONDS)
        try:
            await asyncio.to_thread(_enforce_quotas)
        except Exception:  # noqa: BLE001 - keep the poller alive
            pass
        try:
            await asyncio.to_thread(_enforce_subscriptions)
        except Exception:  # noqa: BLE001 - keep the poller alive
            pass
        try:
            await asyncio.to_thread(_send_expiry_reminders)
        except Exception:  # noqa: BLE001 - keep the poller alive
            pass


@asynccontextmanager
async def lifespan(_: FastAPI):
    task = asyncio.create_task(_quota_poller())
    try:
        yield
    finally:
        task.cancel()


app = FastAPI(title="global-vpn manager", version=__version__, lifespan=lifespan)


def _require_auth(
    request: Request, authorization: str | None = Header(default=None)
) -> None:
    # 1) static admin token (bearer)
    if ADMIN_TOKEN and authorization == f"Bearer {ADMIN_TOKEN}":
        return
    # 2) signed session cookie or bearer session token
    candidate = request.cookies.get("wg_session")
    if not candidate and authorization and authorization.startswith("Bearer "):
        candidate = authorization[7:]
    if candidate and read_session(candidate):
        return
    # 3) no auth configured at all -> open (dev only)
    if not ADMIN_TOKEN and not oidc_enabled():
        return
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


# ---------- auth / OIDC ----------------------------------------------
@app.get("/api/auth/config")
def auth_config():
    return {
        "oidc_enabled": oidc_enabled(),
        "token_auth": bool(ADMIN_TOKEN),
        "authenticated": False,  # recomputed client-side from status codes
    }


@app.get("/auth/login")
def login():
    config = OIDCConfig.from_env()
    if not config:
        raise HTTPException(status_code=400, detail="OIDC is not configured")
    meta = discovery(config)
    state = secrets.token_urlsafe(24)
    verifier, challenge = new_pkce()
    _oauth_states[state] = (verifier, time.time() + 600)
    return RedirectResponse(authorization_url(config, meta, state, challenge))


@app.get("/auth/callback")
def callback(code: str, state: str):
    config = OIDCConfig.from_env()
    if not config or state not in _oauth_states:
        raise HTTPException(status_code=400, detail="invalid state")
    verifier, expiry = _oauth_states.pop(state)
    if time.time() > expiry:
        raise HTTPException(status_code=400, detail="login expired")
    meta = discovery(config)
    tokens = exchange_code(config, meta, code, verifier)
    claims = verify_id_token(tokens["id_token"], meta, config)
    email = claims.get("email", "")
    if not email_allowed(email):
        raise HTTPException(status_code=403, detail="identity not allowed")
    session = make_session(email)
    resp = RedirectResponse("/")
    resp.set_cookie("wg_session", session, httponly=True, samesite="lax", max_age=8 * 3600)
    store.log("login", email)
    return resp


@app.get("/auth/logout")
def logout():
    resp = RedirectResponse("/")
    resp.delete_cookie("wg_session")
    return resp


@app.get("/api/me")
def me(request: Request, authorization: str | None = Header(default=None)):
    candidate = request.cookies.get("wg_session")
    if not candidate and authorization and authorization.startswith("Bearer "):
        candidate = authorization[7:]
    subject = read_session(candidate) if candidate else None
    return {"subject": subject, "oidc_enabled": oidc_enabled()}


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
    private_key: str | None = None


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
    rx_limit_mbps: float = 0
    tx_limit_mbps: float = 0
    quota_gb: float = 0
    customer_id: int | None = None


class PeerUpdate(BaseModel):
    name: str | None = None
    allowed_ips: str | None = None
    endpoint: str | None = None
    persistent_keepalive: int | None = None
    notes: str | None = None
    enabled: bool | None = None
    tags: list[str] | None = None
    rx_limit_mbps: float | None = None
    tx_limit_mbps: float | None = None
    quota_gb: float | None = None
    quota_used_bytes: int | None = None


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
        "rx_limit_mbps": peer.rx_limit_mbps,
        "tx_limit_mbps": peer.tx_limit_mbps,
        "quota_gb": peer.quota_gb,
        "quota_used_bytes": peer.quota_used_bytes,
        "customer_id": peer.customer_id,
        "status": status,
    }


def _build_peer(settings: ServerSettings, payload: PeerCreate, used: list[str]) -> Peer:
    address = cfg.next_peer_address(settings, used)
    keypair = generate_keypair()
    return Peer(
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
        rx_limit_mbps=payload.rx_limit_mbps,
        tx_limit_mbps=payload.tx_limit_mbps,
        quota_gb=payload.quota_gb,
        customer_id=payload.customer_id,
    )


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


def _check_peer_entitlement(customer_id: int | None) -> None:
    """If a peer is assigned to a customer, require an active subscription
    and enforce the plan's peer limit. Unassigned and admin peers are exempt."""
    if customer_id is None:
        return
    customer = store.get_customer(customer_id)
    if not customer:
        raise HTTPException(status_code=404, detail="customer not found")
    if customer.get("status") != "active":
        raise HTTPException(status_code=403, detail="customer is suspended")
    if customer.get("is_admin"):
        return  # admins use the VPN free of charge, no subscription needed
    sub = store.active_subscription(customer_id)
    if not sub or sub.get("expires_at", "") < datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"):
        raise HTTPException(status_code=402, detail="no active subscription")
    limit = get_plan().peer_limit
    current = sum(1 for p in store.list_peers() if p.customer_id == customer_id)
    if current >= limit:
        raise HTTPException(status_code=402, detail=f"peer limit ({limit}) reached for this subscription")


@app.post("/api/peers", dependencies=[Depends(_require_auth)])
def create_peer(payload: PeerCreate):
    settings = _ensure_server_key(_settings())
    existing = store.list_peers()
    if any(p.name == payload.name for p in existing):
        raise HTTPException(status_code=400, detail="peer name already exists")
    _check_peer_entitlement(payload.customer_id)
    used = [settings.address] + [p.address for p in existing]
    return _peer_view(store.add_peer(_build_peer(settings, payload, used)))


@app.get("/api/peers/{peer_id:int}", dependencies=[Depends(_require_auth)])
def get_peer(peer_id: int):
    peer = store.get_peer(peer_id)
    if not peer:
        raise HTTPException(status_code=404, detail="peer not found")
    return _peer_view(peer)


@app.put("/api/peers/{peer_id:int}", dependencies=[Depends(_require_auth)])
def update_peer(peer_id: int, payload: PeerUpdate):
    if not store.get_peer(peer_id):
        raise HTTPException(status_code=404, detail="peer not found")
    updated = store.update_peer(peer_id, **payload.model_dump(exclude_none=True))
    return _peer_view(updated)  # type: ignore[arg-type]


@app.delete("/api/peers/{peer_id:int}", dependencies=[Depends(_require_auth)])
def delete_peer(peer_id: int):
    if not store.get_peer(peer_id):
        raise HTTPException(status_code=404, detail="peer not found")
    store.delete_peer(peer_id)
    return {"ok": True}


@app.post("/api/peers/{peer_id:int}/rotate", dependencies=[Depends(_require_auth)])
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


@app.post("/api/peers/{peer_id:int}/reset-usage", dependencies=[Depends(_require_auth)])
def reset_peer_usage(peer_id: int):
    if not store.get_peer(peer_id):
        raise HTTPException(status_code=404, detail="peer not found")
    store.update_peer(peer_id, quota_used_bytes=0)
    return {"ok": True}


@app.get("/api/peers/{peer_id:int}/usage", dependencies=[Depends(_require_auth)])
def peer_usage(peer_id: int, limit: int = 100):
    if not store.get_peer(peer_id):
        raise HTTPException(status_code=404, detail="peer not found")
    return store.samples(peer_id, limit)


@app.get("/api/peers/{peer_id:int}/usage/chart", dependencies=[Depends(_require_auth)])
def peer_usage_chart(peer_id: int, range: str = "1h"):
    """Chart-ready usage series.

    ``range`` selects how many recent samples to include: 1h / 6h / 24h / all.
    Sampling cadence is WG_QUOTA_POLL_SECONDS (default 60s), so counts are
    approximate wall-clock windows.
    """
    if not store.get_peer(peer_id):
        raise HTTPException(status_code=404, detail="peer not found")
    points = {"1h": 60, "6h": 360, "24h": 1440}.get(range, 100000)
    series = store.usage_series(peer_id, points)
    total_rx = sum(p["rx_delta"] for p in series)
    total_tx = sum(p["tx_delta"] for p in series)
    return {"range": range, "points": len(series), "total_rx_bytes": total_rx,
            "total_tx_bytes": total_tx, "series": series}


@app.get("/api/peers/{peer_id:int}/config", dependencies=[Depends(_require_auth)])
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


@app.get("/api/peers/{peer_id:int}/qrcode", dependencies=[Depends(_require_auth)])
def peer_qrcode(peer_id: int, format: str = "svg", download: bool = False):
    """Return the client config as a scannable QR (svg/png) for mobile apps."""
    peer = store.get_peer(peer_id)
    if not peer:
        raise HTTPException(status_code=404, detail="peer not found")
    settings = _ensure_server_key(_settings())
    text = cfg.render_client_config(settings, peer)
    safe = peer.name.replace("/", "_").replace(" ", "_")

    if format == "png":
        from .qr import qr_png_bytes
        headers = {"Content-Disposition": f'attachment; filename="{safe}.png"'} if download else {}
        return Response(qr_png_bytes(text), media_type="image/png", headers=headers)

    svg = qr_svg(text)
    headers = {"Content-Disposition": f'attachment; filename="{safe}.svg"'} if download else {}
    return Response(svg, media_type="image/svg+xml", headers=headers)


@app.get("/api/peers/{peer_id:int}/qrdata", dependencies=[Depends(_require_auth)])
def peer_qrdata(peer_id: int):
    """JSON payload with an inline data URI + config text for the web modal."""
    peer = store.get_peer(peer_id)
    if not peer:
        raise HTTPException(status_code=404, detail="peer not found")
    settings = _ensure_server_key(_settings())
    text = cfg.render_client_config(settings, peer)
    return {
        "peer_id": peer_id,
        "name": peer.name,
        "uri": qr_data_uri(text),
        "config": text,
    }


# ---------- bulk import / export -------------------------------------
class BulkImport(BaseModel):
    rows: list[dict]
    dry_run: bool = True


def _parse_bulk(rows: list[dict]) -> list[dict]:
    parsed = []
    for i, row in enumerate(rows, 1):
        name = str(row.get("name") or row.get("名称") or "").strip()
        error = None
        if not name:
            error = "missing name"
        try:
            rx = float(row.get("rx_limit_mbps") or 0)
            tx = float(row.get("tx_limit_mbps") or 0)
            quota = float(row.get("quota_gb") or 0)
        except (TypeError, ValueError):
            error = error or "invalid numeric field"
            rx = tx = quota = 0
        parsed.append(
            {
                "row": i,
                "name": name,
                "allowed_ips": str(row.get("allowed_ips") or "").strip(),
                "notes": str(row.get("notes") or "").strip(),
                "rx_limit_mbps": rx,
                "tx_limit_mbps": tx,
                "quota_gb": quota,
                "error": error,
            }
        )
    return parsed


@app.post("/api/peers/import", dependencies=[Depends(_require_auth)])
def import_peers(payload: BulkImport):
    settings = _ensure_server_key(_settings())
    existing = store.list_peers()
    parsed = _parse_bulk(payload.rows)
    names = {p.name for p in existing}
    for item in parsed:
        if item["name"] in names:
            item["error"] = "name already exists"
        names.add(item["name"])

    if payload.dry_run:
        return {"dry_run": True, "rows": parsed, "would_create": sum(1 for r in parsed if not r["error"])}

    used = [settings.address] + [p.address for p in existing]
    created = []
    for item in parsed:
        if item["error"]:
            continue
        mini = PeerCreate(
            name=item["name"],
            allowed_ips=item["allowed_ips"],
            notes=item["notes"],
            rx_limit_mbps=item["rx_limit_mbps"],
            tx_limit_mbps=item["tx_limit_mbps"],
            quota_gb=item["quota_gb"],
        )
        peer = _build_peer(settings, mini, used)
        used.append(peer.address)
        created.append(store.add_peer(peer).name)
    store.log("bulk_import", f"created {len(created)} peers")
    return {"dry_run": False, "created": created, "skipped": sum(1 for r in parsed if r["error"])}


@app.post("/api/peers/import-csv", dependencies=[Depends(_require_auth)])
async def import_peers_csv(request: Request, dry_run: bool = True):
    body = (await request.body()).decode("utf-8-sig")
    reader = csv.DictReader(io.StringIO(body))
    rows = [dict(r) for r in reader]
    return import_peers(BulkImport(rows=rows, dry_run=dry_run))


@app.get("/api/peers/export", dependencies=[Depends(_require_auth)])
def export_configs():
    settings = _ensure_server_key(_settings())
    peers = store.list_peers()
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("server/wg0.conf", cfg.render_server_config(settings, peers))
        archive.writestr("server/traffic-rules.sh", cfg.render_traffic_rules(settings, peers))
        for peer in peers:
            safe = peer.name.replace("/", "_").replace(" ", "_")
            text = cfg.render_client_config(settings, peer)
            archive.writestr(f"clients/{safe}.conf", text)
            archive.writestr(f"qrcodes/{safe}.svg", qr_svg(text))
    return Response(
        buffer.getvalue(),
        media_type="application/zip",
        headers={"Content-Disposition": 'attachment; filename="global-vpn-configs.zip"'},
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


@app.get("/api/server/traffic-rules", dependencies=[Depends(_require_auth)])
def download_traffic_rules():
    settings = _ensure_server_key(_settings())
    up = cfg.render_traffic_rules(settings, store.list_peers())
    down = cfg.render_traffic_rules_down(settings)
    return {"up": up, "down": down}


# ---------- billing: plan / providers ---------------------------------
@app.get("/api/billing/plan", dependencies=[Depends(_require_auth)])
def billing_plan():
    return plan_view()


@app.get("/api/billing/providers", dependencies=[Depends(_require_auth)])
def billing_providers():
    providers = available_providers()
    return {
        "providers": [
            {"name": name, "enabled": enabled,
             "currency": default_currency(name)}
            for name, enabled in providers.items()
        ],
        "any_real": any(v for k, v in providers.items() if k != "mock"),
    }


# ---------- billing: customers ----------------------------------------
class CustomerCreate(BaseModel):
    email: str
    name: str = ""
    company: str = ""
    notes: str = ""
    is_admin: bool = False


class CustomerUpdate(BaseModel):
    email: str | None = None
    name: str | None = None
    company: str | None = None
    notes: str | None = None
    status: str | None = None
    is_admin: bool | None = None


@app.get("/api/customers", dependencies=[Depends(_require_auth)])
def list_customers():
    return store.list_customers()


@app.post("/api/customers", dependencies=[Depends(_require_auth)])
def create_customer(payload: CustomerCreate):
    if not payload.email or "@" not in payload.email:
        raise HTTPException(status_code=400, detail="valid email is required")
    if store.find_customer_by_email(payload.email):
        raise HTTPException(status_code=400, detail="email already exists")
    return store.add_customer(payload.email, payload.name, payload.company,
                              payload.notes, is_admin=payload.is_admin)


@app.get("/api/customers/{customer_id:int}", dependencies=[Depends(_require_auth)])
def get_customer(customer_id: int):
    customer = store.get_customer(customer_id)
    if not customer:
        raise HTTPException(status_code=404, detail="customer not found")
    customer["subscription"] = store.active_subscription(customer_id)
    customer["peers"] = [p.name for p in store.list_peers() if p.customer_id == customer_id]
    return customer


@app.put("/api/customers/{customer_id:int}", dependencies=[Depends(_require_auth)])
def update_customer(customer_id: int, payload: CustomerUpdate):
    if not store.get_customer(customer_id):
        raise HTTPException(status_code=404, detail="customer not found")
    changes = payload.model_dump(exclude_none=True)
    if "email" in changes and "@" not in changes["email"]:
        raise HTTPException(status_code=400, detail="valid email is required")
    result = store.update_customer(customer_id, **changes)
    store.log("customer_updated", f"customer={customer_id}")
    return result


@app.delete("/api/customers/{customer_id:int}", dependencies=[Depends(_require_auth)])
def delete_customer(customer_id: int):
    if not store.get_customer(customer_id):
        raise HTTPException(status_code=404, detail="customer not found")
    store.delete_customer(customer_id)
    return {"ok": True}


@app.post("/api/customers/{customer_id:int}/admin", dependencies=[Depends(_require_auth)])
def set_customer_admin(customer_id: int, is_admin: bool = True):
    """Grant or revoke admin status. Admins use the VPN free, no subscription."""
    customer = store.get_customer(customer_id)
    if not customer:
        raise HTTPException(status_code=404, detail="customer not found")
    store.update_customer(customer_id, is_admin=is_admin)
    store.log("customer_admin_changed", f"customer={customer_id} is_admin={is_admin}")
    return store.get_customer(customer_id)


# ---------- billing: subscription expiry reminders --------------------
@app.get("/api/billing/reminder-config", dependencies=[Depends(_require_auth)])
def reminder_config():
    cfg = mailer.config
    return {
        "backend": "smtp" if cfg.configured else "log",
        "smtp_configured": cfg.configured,
        "sender": cfg.sender,
        "days": reminder_days(),
    }


@app.get("/api/billing/reminders", dependencies=[Depends(_require_auth)])
def list_reminders(limit: int = 100):
    return store.list_reminders(limit)


@app.post("/api/billing/reminders/scan", dependencies=[Depends(_require_auth)])
def scan_reminders():
    """Manually trigger a reminder scan (idempotent; deduped per subscription)."""
    sent = _send_expiry_reminders()
    return {"sent": sent}


@app.post("/api/billing/reminders/test", dependencies=[Depends(_require_auth)])
def test_reminder(email: str):
    """Send a sample reminder to verify mail configuration."""
    if "@" not in email:
        raise HTTPException(status_code=400, detail="valid email is required")
    subject, text, html = render_reminder("测试用户", "2026-12-31 00:00:00", 7, get_plan().name)
    result = mailer.send(email, subject, text, html)
    return {"ok": result.ok, "backend": result.backend, "error": result.error}


# ---------- billing: subscriptions ------------------------------------
@app.get("/api/subscriptions", dependencies=[Depends(_require_auth)])
def list_subscriptions():
    return store.list_subscriptions()


def _activate_subscription(payment: dict) -> dict | None:
    """Idempotently grant a subscription for a paid payment."""
    if payment["status"] != "paid":
        return None
    existing = store.find_payment_by_external(payment["provider"], payment.get("external_id", ""))
    # Reuse active subscription if this payment already granted one.
    for sub in store.list_subscriptions():
        if sub.get("payment_id") == payment["id"]:
            return store.get_subscription(sub["id"])
    customer_id = payment["customer_id"]
    if not store.get_customer(customer_id):
        return None
    plan = get_plan()
    start, end = expiry_from_now(plan.days)
    sub = store.add_subscription(customer_id, payment["plan"], start, end, payment["id"])
    store.log("subscription_activated", f"customer={customer_id} until={end}")
    return sub


@app.post("/api/subscriptions/grant", dependencies=[Depends(_require_auth)])
def grant_subscription(customer_id: int, days: int | None = None):
    """Operator action: grant/renew a subscription without a payment (manual billing)."""
    if not store.get_customer(customer_id):
        raise HTTPException(status_code=404, detail="customer not found")
    plan = get_plan()
    start, end = expiry_from_now(days or plan.days)
    sub = store.add_subscription(customer_id, plan.code, start, end)
    return sub


@app.post("/api/subscriptions/{subscription_id:int}/cancel", dependencies=[Depends(_require_auth)])
def cancel_subscription(subscription_id: int):
    sub = store.cancel_subscription(subscription_id)
    if not sub:
        raise HTTPException(status_code=404, detail="subscription not found")
    return sub


# ---------- billing: payments -----------------------------------------
class CheckoutRequest(BaseModel):
    customer_id: int
    provider: str
    currency: str | None = None


@app.post("/api/billing/checkout", dependencies=[Depends(_require_auth)])
def create_checkout(payload: CheckoutRequest, request: Request):
    if not store.get_customer(payload.customer_id):
        raise HTTPException(status_code=404, detail="customer not found")
    provider = get_provider(payload.provider)
    if not provider:
        raise HTTPException(status_code=400, detail=f"provider '{payload.provider}' is not configured")
    plan = get_plan()
    currency = (payload.currency or default_currency(payload.provider)).upper()
    if currency not in ("CNY", "USD"):
        raise HTTPException(status_code=400, detail="currency must be CNY or USD")
    amount = plan.amount_minor(currency)
    payment = store.add_payment(payload.customer_id, plan.code, currency, amount, payload.provider)

    base_url = str(request.base_url).rstrip("/")
    checkout = provider.create_checkout(payment, plan, base_url)
    store.update_payment_fields(payment["id"], external_id=checkout.external_id,
                                checkout_url=checkout.checkout_url, qr_uri=checkout.qr_uri)
    return {
        "payment_id": payment["id"],
        "provider": payload.provider,
        "currency": currency,
        "amount": minor_to_major(amount),
        "checkout_url": checkout.checkout_url,
        "qr_uri": checkout.qr_uri,
        "status": "pending",
    }


@app.get("/api/billing/payments", dependencies=[Depends(_require_auth)])
def list_payments(limit: int = 100):
    return store.list_payments(limit)


@app.get("/api/billing/payments/{payment_id:int}", dependencies=[Depends(_require_auth)])
def get_payment(payment_id: int):
    payment = store.get_payment(payment_id)
    if not payment:
        raise HTTPException(status_code=404, detail="payment not found")
    return payment


@app.get("/api/billing/revenue", dependencies=[Depends(_require_auth)])
def revenue():
    return store.revenue_summary()


@app.get("/api/billing/pay/mock/{payment_id:int}", include_in_schema=False)
def mock_pay_page(payment_id: int, token: str):
    """Local sandbox checkout page: clicking confirm marks the payment paid."""
    from fastapi.responses import HTMLResponse
    provider = get_provider("mock")
    if not provider.confirm(payment_id, token):  # type: ignore[attr-defined]
        raise HTTPException(status_code=400, detail="invalid mock token")
    payment = store.get_payment(payment_id)
    if not payment:
        raise HTTPException(status_code=404, detail="payment not found")
    return HTMLResponse(
        f"""<!doctype html><html><head><meta charset='utf-8'><title>模拟支付</title></head>
        <body style='font-family:sans-serif;max-width:520px;margin:60px auto;text-align:center'>
        <h2>沙箱模拟支付</h2>
        <p>订单 #{payment_id} · {payment['amount_minor']/100:.2f} {payment['currency']}</p>
        <form method='post' action='/api/billing/pay/mock/{payment_id}?token={token}'>
        <button type='submit' style='padding:12px 24px;font-size:16px'>确认支付（模拟）</button>
        </form></body></html>"""
    )


@app.post("/api/billing/pay/mock/{payment_id:int}", include_in_schema=False)
def mock_pay_confirm(payment_id: int, token: str):
    from fastapi.responses import HTMLResponse
    provider = get_provider("mock")
    if not provider.confirm(payment_id, token):  # type: ignore[attr-defined]
        raise HTTPException(status_code=400, detail="invalid mock token")
    payment = store.get_payment(payment_id)
    if not payment:
        raise HTTPException(status_code=404, detail="payment not found")
    if payment["status"] != "paid":
        store.mark_payment_paid(payment_id, f"mock-{payment_id}")
        paid = store.get_payment(payment_id)
        _activate_subscription(paid)  # type: ignore[arg-type]
    return HTMLResponse(
        """<!doctype html><html><head><meta charset='utf-8'><title>支付成功</title></head>
        <body style='font-family:sans-serif;max-width:520px;margin:60px auto;text-align:center'>
        <h2 style='color:#2ecc8f'>✓ 支付成功</h2>
        <p>订阅已开通，可返回管理界面查看。</p>
        <a href='/'>返回管理界面</a></body></html>"""
    )


@app.post("/api/billing/webhook/{provider}", include_in_schema=False)
async def billing_webhook(provider: str, request: Request):
    payload = await request.body()
    headers = dict(request.headers)
    provider_obj = get_provider(provider)
    if not provider_obj:
        raise HTTPException(status_code=400, detail="unknown provider")
    try:
        event = provider_obj.verify_webhook(payload, headers)
    except Exception:  # noqa: BLE001
        raise HTTPException(status_code=400, detail="invalid webhook signature")

    if event.status == "paid" and event.external_id:
        payment = store.find_payment_by_external(provider, event.external_id)
        if payment and payment["status"] != "paid":
            store.mark_payment_paid(payment["id"], event.external_id)
            _activate_subscription(store.get_payment(payment["id"]))  # type: ignore[arg-type]
        else:
            store.log("webhook_unmatched", f"{provider} {event.external_id}")
    else:
        store.log("webhook_ignored", f"{provider} status={event.status}")
    return {"received": True}


# ---------- misc ------------------------------------------------------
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
