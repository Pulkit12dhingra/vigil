"""Offline tests for delivery channels (file + email; SMTP faked)."""

from __future__ import annotations

import vigil.notify as notify
from vigil.config import NotifyConfig


class FakeSMTP:
    instances = []

    def __init__(self, host, port, timeout=None):
        self.host, self.port = host, port
        self.started_tls = False
        self.login_args = None
        self.sent = []
        FakeSMTP.instances.append(self)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def starttls(self):
        self.started_tls = True

    def login(self, user, password):
        self.login_args = (user, password)

    def send_message(self, msg, to_addrs=None):
        self.sent.append((msg, to_addrs))


def _email_cfg(**kw):
    base = dict(smtp_host="smtp.example.com", smtp_port=587, smtp_user="u",
                smtp_password="p", email_from="vigil@example.com",
                email_to="a@example.com, b@example.com")
    base.update(kw)
    return NotifyConfig(**base)


def _report():
    return "# Vigil scan \u00b7 Acme \u00b7 2026-12-20\n\n**2 new signal(s)**\n\nbody"


def test_email_sent_on_news(monkeypatch):
    FakeSMTP.instances = []
    monkeypatch.setattr(notify.smtplib, "SMTP", FakeSMTP)
    done = notify.deliver(_report(), _email_cfg(), has_news=True)
    assert "email" in done
    srv = FakeSMTP.instances[-1]
    assert srv.host == "smtp.example.com" and srv.port == 587
    assert srv.started_tls and srv.login_args == ("u", "p")
    msg, to_addrs = srv.sent[-1]
    assert to_addrs == ["a@example.com", "b@example.com"]
    assert msg["Subject"] == "Vigil scan \u00b7 Acme \u00b7 2026-12-20"
    assert msg["From"] == "vigil@example.com"
    assert "body" in msg.get_content()


def test_no_email_when_no_news(monkeypatch):
    FakeSMTP.instances = []
    monkeypatch.setattr(notify.smtplib, "SMTP", FakeSMTP)
    done = notify.deliver(_report(), _email_cfg(), has_news=False)
    assert "email" not in done and FakeSMTP.instances == []


def test_no_email_when_unconfigured(monkeypatch):
    FakeSMTP.instances = []
    monkeypatch.setattr(notify.smtplib, "SMTP", FakeSMTP)
    done = notify.deliver(_report(), NotifyConfig(smtp_host="smtp.x.com"), has_news=True)  # no from/to
    assert "email" not in done and FakeSMTP.instances == []


def test_starttls_can_be_disabled(monkeypatch):
    FakeSMTP.instances = []
    monkeypatch.setattr(notify.smtplib, "SMTP", FakeSMTP)
    notify.deliver(_report(), _email_cfg(smtp_starttls=False, smtp_user="", smtp_password=""),
                   has_news=True)
    srv = FakeSMTP.instances[-1]
    assert not srv.started_tls and srv.login_args is None


def test_file_written(tmp_path):
    done = notify.deliver(_report(), NotifyConfig(report_dir=str(tmp_path)), has_news=True)
    files = list(tmp_path.glob("vigil-*.md"))
    assert len(files) == 1 and "body" in files[0].read_text()
    assert any(str(tmp_path) in d for d in done)
