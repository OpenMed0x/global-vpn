"""WireGuard mobile onboarding QR codes.

WireGuard's official iOS/Android apps scan the raw ``wg-quick`` config text,
so the payload we encode is exactly what :func:`render_client_config` emits.
``segno`` is pure Python and renders crisp, scalable SVG (no Pillow needed).
"""

from __future__ import annotations

import base64
import io

import segno

# WireGuard mobile apps require byte-mode for the mostly-base64 config text;
# segno picks the optimal mode automatically, but we cap the version high
# enough for configs that include a long PresharedKey.
_QR_KW = {"error": "m", "boost_error": False}


def make_qr(config_text: str) -> segno.QRCode:
    """Build a QRCode object from a WireGuard client config."""
    return segno.make(config_text, **_QR_KW)


def qr_svg(config_text: str, *, scale: float = 6, border: int = 4,
           dark: str = "#0f1420", light: str = "#ffffff") -> str:
    """Render the config as a standalone SVG string (for <img> or download)."""
    buf = io.BytesIO()
    make_qr(config_text).save(
        buf, kind="svg", scale=scale, border=border,
        dark=dark, light=light,
    )
    return buf.getvalue().decode("utf-8")


def qr_data_uri(config_text: str, *, scale: float = 6, border: int = 4) -> str:
    """Return a ``data:image/svg+xml;base64,...`` URI for inline <img> use."""
    svg = qr_svg(config_text, scale=scale, border=border)
    encoded = base64.b64encode(svg.encode("utf-8")).decode("ascii")
    return "data:image/svg+xml;base64," + encoded


def qr_png_bytes(config_text: str, *, scale: float = 8, border: int = 4) -> bytes:
    """Render PNG bytes (useful for downloads / docs that dislike SVG)."""
    buf = io.BytesIO()
    make_qr(config_text).save(buf, kind="png", scale=scale, border=border)
    return buf.getvalue()
