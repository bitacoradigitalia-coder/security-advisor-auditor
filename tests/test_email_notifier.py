"""Tests del notificador de email (mejora A19)."""

import smtplib
import sys
import unittest
import unittest.mock
from pathlib import Path

ROOT = str(Path(__file__).resolve().parents[1])
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from scripts.notifications import EmailConfig, EmailNotifier

FINDINGS = [
    {"name": "SQLi", "severity": "critical", "description": "inyeccion", "evidence": "id=1' OR '1'='1"},
    {"name": "Info", "severity": "low", "description": "menor"},
]


def make_config(**overrides):
    data = {
        "smtp_host": "smtp.example.com",
        "sender": "saa@example.com",
        "recipients": ["sec@example.com"],
    }
    data.update(overrides)
    return EmailConfig(**data)


class TestEmailConfigValidation(unittest.TestCase):
    def test_valid_config(self):
        make_config().validate()

    def test_missing_recipients(self):
        with self.assertRaises(ValueError):
            make_config(recipients=[]).validate()

    def test_invalid_sender(self):
        with self.assertRaises(ValueError):
            make_config(sender="sin-arroba").validate()

    def test_invalid_recipient(self):
        with self.assertRaises(ValueError):
            make_config(recipients=["sin-arroba"]).validate()

    def test_notifier_validates_on_init(self):
        with self.assertRaises(ValueError):
            EmailNotifier(make_config(recipients=[]))


class TestEmailNotifier(unittest.TestCase):
    def test_build_message(self):
        notifier = EmailNotifier(make_config())
        message = notifier.build_message("task-1", FINDINGS[0])
        self.assertEqual(message["From"], "saa@example.com")
        self.assertEqual(message["To"], "sec@example.com")
        self.assertIn("SQLi", message["Subject"])
        self.assertIn("CRITICAL", message["Subject"])
        self.assertIn("task-1", message.get_content())

    def test_notify_filters_by_severity(self):
        notifier = EmailNotifier(make_config(min_severity="high"))
        with unittest.mock.patch("scripts.notifications.smtplib.SMTP") as mock_smtp:
            results = notifier.notify("task-1", FINDINGS)
        self.assertEqual(len(results), 1)
        self.assertTrue(results[0]["ok"])
        smtp = mock_smtp.return_value
        smtp.starttls.assert_called_once()
        smtp.send_message.assert_called_once()

    def test_notify_smtp_error_controlled(self):
        notifier = EmailNotifier(make_config())
        with unittest.mock.patch("scripts.notifications.smtplib.SMTP", side_effect=smtplib.SMTPException("boom")):
            results = notifier.notify("task-1", [FINDINGS[0]])
        self.assertEqual(len(results), 1)
        self.assertFalse(results[0]["ok"])
        self.assertEqual(results[0]["error"], "SMTPException")

    def test_notify_ssl_port_uses_SMTPSSL(self):
        notifier = EmailNotifier(make_config(smtp_port=465))
        with unittest.mock.patch("scripts.notifications.smtplib.SMTP_SSL") as mock_ssl:
            results = notifier.notify("task-1", [FINDINGS[0]])
        self.assertTrue(results[0]["ok"])
        mock_ssl.assert_called_once()
        mock_ssl.return_value.starttls.assert_not_called()

    def test_notify_login_when_username(self):
        notifier = EmailNotifier(make_config(username="user", password="pass"))
        with unittest.mock.patch("scripts.notifications.smtplib.SMTP") as mock_smtp:
            results = notifier.notify("task-1", [FINDINGS[0]])
        self.assertTrue(results[0]["ok"])
        mock_smtp.return_value.login.assert_called_once_with("user", "pass")


if __name__ == "__main__":
    unittest.main()
