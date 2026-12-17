"""Email notification for security alerts (SMTP).

* Only non-secret settings (recipient, server, port, user) are stored, in config/alert_email.json.
* The SMTP password is never written to disk: it comes from the SECUREWORK_SMTP_PASSWORD
  environment variable or is typed into the app and kept in memory for the session.
* Sending runs on a background thread and is rate limited, so an attack cannot flood
  the inbox or freeze the interface.
"""
from __future__ import annotations

import json
import logging
import os
import re
import smtplib
import socket
import ssl
import threading
import time
from dataclasses import asdict, dataclass
from email.message import EmailMessage
from pathlib import Path
from typing import Callable

from app.security.remediation import PHISHING_TIPS, AlertInfo, advice_for
from app.security.test_isolation import assert_safe_in_tests

logger = logging.getLogger(__name__)
CONFIG_PATH = Path(os.environ.get("SECUREWORK_TEST_CONFIG_DIR", "config")) / "alert_email.json"
_EMAIL = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")


@dataclass
class EmailConfig:
    recipient: str = ""
    smtp_host: str = ""
    smtp_port: int = 587
    username: str = ""
    use_ssl: bool = False
    minimum_severity: str = "low"


def valid_email(value: str) -> bool:
    return bool(_EMAIL.match(value or "")) and "\n" not in value and "\r" not in value


def is_configured(cfg: EmailConfig) -> bool:
    return valid_email(cfg.recipient) and bool(cfg.smtp_host.strip()) and 0 < cfg.smtp_port < 65536


def load_config(path: Path | str = CONFIG_PATH) -> EmailConfig:
    path = assert_safe_in_tests(path, purpose="alert email configuration")
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
        return EmailConfig(str(data.get("recipient", "")), str(data.get("smtp_host", "")),
                           int(data.get("smtp_port", 587)), str(data.get("username", "")),
                           bool(data.get("use_ssl", False)), str(data.get("minimum_severity","low")))
    except (OSError, ValueError, TypeError):
        return EmailConfig()


def save_config(cfg: EmailConfig, path: Path | str = CONFIG_PATH) -> None:
    path = assert_safe_in_tests(path, purpose="alert email configuration")
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(asdict(cfg), indent=2), encoding="utf-8")
    os.replace(tmp, path)


def _clean(text: str) -> str:
    return re.sub(r"[\r\n]+", " ", text or "").strip()


def build_message(cfg: EmailConfig, alert: AlertInfo, hostname: str | None = None) -> EmailMessage:
    host = hostname or socket.gethostname()
    adv = advice_for(alert.kind)
    when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(alert.timestamp))
    msg = EmailMessage()
    msg["Subject"] = f"[SecureWork AI] {alert.severity.upper()}: {_clean(alert.title)} on {_clean(host)}"
    msg["From"] = cfg.username if valid_email(cfg.username) else cfg.recipient
    msg["To"] = cfg.recipient
    steps = "\n".join(f"  {i}. {s}" for i, s in enumerate(adv.steps, 1))
    tips = "\n".join(f"  - {t}" for t in PHISHING_TIPS)
    msg.set_content(
        f"SecureWork AI security alert\n\n"
        f"Device:   {host}\nWhen:     {when}\nSeverity: {alert.severity}\n"
        f"What:     {_clean(alert.title)}\nDetails:  {_clean(alert.detail)}\n"
        + (f"From:     {_clean(alert.source)}\n" if alert.source else "")
        + (f"To:       {_clean(alert.target)}\n" if alert.target else "")
        + f"\nWhat this means\n  {adv.summary}\n\nWhat to do now\n{steps}\n\n"
        f"Stay safe from phishing (the most common way devices are attacked)\n{tips}\n\n"
        "Note: SecureWork AI reads network metadata and running programs. It cannot see message "
        "content, so it cannot tell you whether a specific email is phishing. Alerts are signals, "
        "not proof of compromise.\n")
    return msg


def send_message(cfg: EmailConfig, password: str, msg: EmailMessage, timeout: float = 15.0) -> None:
    ctx = ssl.create_default_context()
    if cfg.use_ssl:
        server = smtplib.SMTP_SSL(cfg.smtp_host, cfg.smtp_port, timeout=timeout, context=ctx)
    else:
        server = smtplib.SMTP(cfg.smtp_host, cfg.smtp_port, timeout=timeout)
    with server:
        if not cfg.use_ssl:
            server.starttls(context=ctx)
        if cfg.username and password:
            server.login(cfg.username, password)
        server.send_message(msg)


class EmailNotifier:
    """Rate-limited, non-blocking alert emailer."""

    def __init__(self, get_config: Callable[[], EmailConfig], sender: Callable = send_message,
                 min_interval: float = 600.0, global_interval: float = 30.0,
                 on_delivery: Callable | None = None) -> None:
        self._get_config, self._sender = get_config, sender
        self._on_delivery = on_delivery
        self.min_interval, self.global_interval = min_interval, global_interval
        self._password = os.environ.get("SECUREWORK_SMTP_PASSWORD", "")
        self._lock = threading.Lock()
        self._last: dict[tuple[str, str], float] = {}
        self._last_any = -1e18
        self.status = "Email alerts: not set up"
        self.sent = 0
        self._capacity = threading.BoundedSemaphore(64)
        self._threads = set()
        self._closed = False

    def close(self):
        with self._lock:
            self._closed = True
            threads = list(self._threads)
        for thread in threads:
            thread.join()
        self._password = ""

    def set_password(self, password: str) -> None:
        self._password = password

    @property
    def configured(self) -> bool:
        return is_configured(self._get_config())

    def notify(self, alert: AlertInfo, force: bool = False, wait: bool = False) -> bool:
        """Queue an email for this alert. Returns False if skipped (not set up / rate limited)."""
        cfg = self._get_config()
        if not is_configured(cfg):
            return False
        levels = ("low", "medium", "high", "critical")
        if not force and alert.severity in levels and cfg.minimum_severity in levels:
            if levels.index(alert.severity) < levels.index(cfg.minimum_severity):
                return False
        now = time.monotonic()
        key = (alert.kind, alert.source)
        with self._lock:
            if not force and (now - self._last.get(key, -1e18) < self.min_interval
                              or now - self._last_any < self.global_interval):
                return False
            if len(self._last) >= 4096:
                self._last.pop(next(iter(self._last)))
            self._last[key], self._last_any = now, now
        if not self._capacity.acquire(blocking=False):
            self.status = "Email alerts: queue full; notification dropped"
            logger.error("Alert email queue is full; notification was dropped")
            return False
        with self._lock:
            if self._closed:
                self._capacity.release()
                return False
            t = threading.Thread(target=self._send_and_release, args=(cfg, alert, self._password), daemon=True)
            self._threads.add(t)
            try:
                t.start()
            except RuntimeError:
                self._threads.discard(t)
                self._capacity.release()
                raise
        if wait:
            t.join(30)
        return True

    def _send_and_release(self, cfg: EmailConfig, alert: AlertInfo, password) -> None:
        try:
            self._send(cfg, alert, password)
        finally:
            self._capacity.release()

            with self._lock:
                self._threads.discard(threading.current_thread())

    def _send(self, cfg: EmailConfig, alert: AlertInfo, password) -> None:
        self._report_delivery(alert, "queued", 0, None)
        for attempt in range(3):
            try:
                self._report_delivery(alert, "attempted", attempt + 1, None)
                self._sender(cfg, password, build_message(cfg, alert))
                with self._lock:
                    self.sent += 1
                self.status = f"Email sent (SMTP accepted) to {cfg.recipient} at {time.strftime('%H:%M:%S')}"
                self._report_delivery(alert, "accepted", attempt + 1, None)
                return
            except Exception as exc:  # never let email problems affect monitoring
                if attempt < 2 and not isinstance(exc, (smtplib.SMTPAuthenticationError, smtplib.SMTPRecipientsRefused)):
                    time.sleep(0.1 * (attempt + 1))
                    continue
                # Log only exception class. SMTP exceptions can include server/account details.
                logger.warning("Alert email failed (%s)", type(exc).__name__)
                self.status = f"Email failed: {type(exc).__name__}"
                self._report_delivery(alert, "failed", attempt + 1, type(exc).__name__)

    def _report_delivery(self, alert: AlertInfo, status: str, attempts: int, diagnostic: str | None) -> None:
        if self._on_delivery is None:
            return
        try:
            self._on_delivery(alert, status, attempts, diagnostic)
        except Exception as exc:
            logger.error("Alert notification history write failed (%s)", type(exc).__name__)
