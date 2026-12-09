"""Subscription expiry email reminders.

Two backends:
  * SMTP  - configured via WG_SMTP_* env vars; real delivery.
  * log   - no SMTP configured; writes the rendered message to Python logging
            and stores it in the audit log. Always available for local use.

Reminder schedule and sender are configurable via env so operators can tune
without code changes.
"""

from __future__ import annotations

import logging
import os
import smtplib
import ssl
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage

log = logging.getLogger("wg_manager.mailer")


@dataclass
class SMTPConfig:
    host: str = ""
    port: int = 587
    username: str = ""
    password: str = ""
    sender: str = ""
    use_tls: bool = True          # STARTTLS on submission ports
    use_ssl: bool = False         # implicit TLS (465)
    timeout: int = 15

    @classmethod
    def from_env(cls) -> "SMTPConfig":
        def _int(name: str, default: int) -> int:
            try:
                return int(os.environ.get(name, str(default)))
            except ValueError:
                return default

        return cls(
            host=os.environ.get("WG_SMTP_HOST", "").strip(),
            port=_int("WG_SMTP_PORT", 587),
            username=os.environ.get("WG_SMTP_USER", "").strip(),
            password=os.environ.get("WG_SMTP_PASSWORD", "").strip(),
            sender=os.environ.get("WG_SMTP_FROM", "").strip(),
            use_tls=os.environ.get("WG_SMTP_TLS", "1").strip() not in ("0", "false", "no"),
            use_ssl=os.environ.get("WG_SMTP_SSL", "0").strip() not in ("0", "false", "no"),
            timeout=_int("WG_SMTP_TIMEOUT", 15),
        )

    @property
    def configured(self) -> bool:
        return bool(self.host and self.port and self.sender)


@dataclass
class SentMessage:
    to: str
    subject: str
    backend: str          # "smtp" | "log" | "memory"
    ok: bool
    error: str = ""


@dataclass
class Mailer:
    """Delivers email. When SMTP is not configured, falls back to a log sink.

    A `sink` list can be supplied for tests to capture sent messages in memory.
    """

    config: SMTPConfig = field(default_factory=SMTPConfig.from_env)
    sink: list[SentMessage] | None = None

    def send(self, to: str, subject: str, text: str, html: str = "") -> SentMessage:
        if self.sink is not None:
            msg = SentMessage(to=to, subject=subject, backend="memory", ok=True)
            self.sink.append(msg)
            return msg

        if not self.config.configured:
            log.info("[MAIL->log] To: %s | Subject: %s\n%s", to, subject, text)
            return SentMessage(to=to, subject=subject, backend="log", ok=True)

        try:
            message = EmailMessage()
            message["Subject"] = subject
            message["From"] = self.config.sender
            message["To"] = to
            message.set_content(text)
            if html:
                message.add_alternative(html, subtype="html")

            ctx = ssl.create_default_context()
            if self.config.use_ssl:
                with smtplib.SMTP_SSL(self.config.host, self.config.port,
                                      timeout=self.config.timeout, context=ctx) as server:
                    if self.config.username:
                        server.login(self.config.username, self.config.password)
                    server.send_message(message)
            else:
                with smtplib.SMTP(self.config.host, self.config.port,
                                  timeout=self.config.timeout) as server:
                    server.ehlo()
                    if self.config.use_tls:
                        server.starttls(context=ctx)
                        server.ehlo()
                    if self.config.username:
                        server.login(self.config.username, self.config.password)
                    server.send_message(message)
            return SentMessage(to=to, subject=subject, backend="smtp", ok=True)
        except Exception as exc:  # noqa: BLE001 - delivery must never crash poller
            log.warning("email delivery failed to %s: %s", to, exc)
            return SentMessage(to=to, subject=subject, backend="smtp", ok=False, error=str(exc))


def reminder_days() -> list[int]:
    """Days-before-expiry at which to send reminders (default 7, 3, 1)."""
    raw = os.environ.get("WG_EXPIRY_REMIND_DAYS", "7,3,1")
    days: list[int] = []
    for part in raw.replace("，", ",").split(","):
        part = part.strip()
        if not part:
            continue
        try:
            value = int(part)
        except ValueError:
            continue
        if 0 <= value <= 365:
            days.append(value)
    return sorted(set(days), reverse=True)


def days_until(expires_at: str, now: datetime | None = None) -> int:
    """Whole days remaining until an ISO-like 'YYYY-MM-DD HH:MM:SS' UTC value."""
    now = now or datetime.now(timezone.utc)
    try:
        expiry = datetime.strptime(expires_at.strip()[:19], "%Y-%m-%d %H:%M:%S")
    except (ValueError, AttributeError):
        return 0
    if expiry.tzinfo is None:
        expiry = expiry.replace(tzinfo=timezone.utc)
    return max(0, (expiry - now).days)


def render_reminder(name: str, expires_at: str, days_left: int,
                    plan_name: str = "年度订阅") -> tuple[str, str, str]:
    """Return (subject, plain text, HTML) for an expiry reminder."""
    who = name or "用户"
    date = expires_at.strip()[:10]
    when = "今天" if days_left == 0 else f"{days_left} 天后"
    subject = f"【global-vpn】{plan_name}将在{when}到期"
    text = (
        f"你好，{who}：\n\n"
        f"你的 {plan_name} 将于 {date}（UTC）到期，也就是{when}。\n"
        "到期后该客户名下的 Peer 会被自动停用，续费后即时恢复。\n\n"
        "如需续费，请联系管理员或直接在管理平台发起续费支付。\n\n"
        "—— global-vpn 管理平台"
    )
    html = (
        '<div style="font-family:-apple-system,PingFang SC,Microsoft YaHei,sans-serif;'
        'max-width:560px;margin:0 auto;padding:28px;color:#33405c">'
        '<div style="border:1px solid #e6ebf5;border-radius:16px;padding:28px;'
        'background:linear-gradient(135deg,#f7f9ff,#fff6f9)">'
        f'<h2 style="margin:0 0 18px;font-size:18px;color:#5b6ee1">订阅到期提醒</h2>'
        f'<p style="margin:0 0 12px">你好，{who}：</p>'
        f'<p style="margin:0 0 12px">你的 <strong>{plan_name}</strong> 将于 '
        f'<strong style="color:#e05a86">{date}</strong>（UTC）到期，也就是 <strong>{when}</strong>。</p>'
        '<p style="margin:0 0 12px;color:#6b7893">到期后该客户名下的 Peer 会被自动停用，'
        '续费后即时恢复。</p>'
        '<p style="margin:0;color:#6b7893">如需续费，请联系管理员或在管理平台发起续费支付。</p>'
        '<hr style="border:none;border-top:1px solid #e6ebf5;margin:22px 0 12px">'
        '<p style="margin:0;font-size:12px;color:#98a3bb">—— global-vpn 管理平台</p>'
        '</div></div>'
    )
    return subject, text, html
