"""Tests for public phishing intelligence, privacy-safe reports and Scam Review."""
import json
import tempfile
import unittest
from email.message import EmailMessage
from pathlib import Path
from types import SimpleNamespace
from unittest import mock
from urllib.parse import parse_qs, urlsplit

import lan_sync
import main
from scam_intel import (
    REPORT_MARKER,
    ThreatIntel,
    build_report_issue_url,
    extract_message_links,
    normalize_domain,
)
from scripts.process_scam_report import parse_report, update_feed


class ScamDomainIntelligenceTests(unittest.TestCase):
    def make_message(self, body):
        message = EmailMessage()
        message["From"] = "sender@example.net"
        message.set_content(body)
        return message

    def test_public_feed_match_includes_subdomains_but_not_lookalikes(self):
        with tempfile.TemporaryDirectory() as temp:
            intel = ThreatIntel(Path(temp))
            intel._domains = {"bad-site.example.net"}
            matched = intel.check_url("https://login.bad-site.example.net/verify")
            lookalike = intel.check_url("https://notbad-site.example.net/verify")
            self.assertEqual(matched["status"], "confirmed")
            self.assertEqual(matched["matched_domain"], "bad-site.example.net")
            self.assertEqual(lookalike["status"], "clear")

    def test_community_report_is_a_warning_not_a_confirmed_block(self):
        with tempfile.TemporaryDirectory() as temp:
            intel = ThreatIntel(Path(temp))
            intel._community = {"reported-domain.example.org": 3}
            result = intel.analyze_message(self.make_message(
                "Please review https://reported-domain.example.org/login"
            ))
            self.assertEqual(result["level"], "community")
            self.assertEqual(len(result["community_matches"]), 1)
            self.assertEqual(intel.check_url("https://reported-domain.example.org")["status"], "community")

    def test_urgent_credential_request_is_suspicious_not_confirmed(self):
        with tempfile.TemporaryDirectory() as temp:
            intel = ThreatIntel(Path(temp))
            result = intel.analyze_message(self.make_message(
                "URGENT: Your account is suspended. Verify your password immediately at "
                "https://portal.example.net/login"
            ))
            self.assertEqual(result["level"], "suspicious")
            self.assertEqual(result["public_matches"], [])

    def test_link_extraction_ignores_attachment_payloads(self):
        message = self.make_message("Open https://body-link.example.net")
        message.add_attachment(
            b"visit https://attachment-link.example.net",
            maintype="text", subtype="plain", filename="notes.txt",
        )
        links, _body = extract_message_links(message)
        domains = {item["domain"] for item in links}
        self.assertIn("body-link.example.net", domains)
        self.assertNotIn("attachment-link.example.net", domains)

    def test_report_url_contains_only_normalized_domains(self):
        url = build_report_issue_url([
            "https://login.suspicious.example.com/account?email=someone@example.com",
            "https://www.second-example.net/track/secret-token",
        ])
        values = parse_qs(urlsplit(url).query)
        body = values["body"][0]
        self.assertIn(REPORT_MARKER, body)
        self.assertIn("login.suspicious.example.com", body)
        self.assertIn("second-example.net", body)
        for private_value in ("someone@example.com", "secret-token", "account?email"):
            self.assertNotIn(private_value, body)

    def test_report_parser_keeps_only_valid_domains_and_rejects_ip_addresses(self):
        body = (
            REPORT_MARKER + "\n\n## Reported domains\n"
            "- phishing.example.org\n"
            "- 127.0.0.1\n"
            "- https://signin.example.net/path?token=private\n"
        )
        self.assertEqual(
            parse_report(body),
            ["phishing.example.org", "signin.example.net"],
        )

    def test_community_feed_update_stores_only_unverified_domains(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "community_reports.json"
            update_feed(path, ["report-one.example.org"], "2026-01-01T00:00:00+00:00")
            update_feed(path, ["report-one.example.org", "report-two.example.net"], "2026-01-02T00:00:00+00:00")
            data = json.loads(path.read_text(encoding="utf-8"))
            rows = {row["domain"]: row for row in data["reports"]}
            self.assertEqual(rows["report-one.example.org"]["reports"], 2)
            self.assertEqual(rows["report-one.example.org"]["status"], "unverified")
            self.assertEqual(rows["report-two.example.net"]["reports"], 1)
            self.assertNotIn("reporter", rows["report-one.example.org"])

    def test_domain_normalization_rejects_bad_hosts(self):
        self.assertEqual(normalize_domain("HTTPS://WWW.Example.com/login"), "example.com")
        self.assertEqual(normalize_domain("not a domain"), "")


class ScamFolderStorageTests(unittest.TestCase):
    def make_raw_message(self):
        message = EmailMessage()
        message["From"] = "sender@example.net"
        message["Subject"] = "Message for Scam Review test"
        message.set_content("Test message body")
        return message.as_bytes()

    def test_new_public_feed_match_is_added_directly_to_scam_folder(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            inbox, scam = root / "inbox", root / "scam"
            inbox.mkdir()
            scam.mkdir()
            ids_file = root / "message_ids.json"
            fake_intel = mock.Mock()
            fake_intel.analyze_message.return_value = {
                "level": "confirmed", "reasons": ["public feed match"], "links": []
            }
            with (
                mock.patch.object(main, "IDS_FILE", ids_file),
                mock.patch.object(main, "INBOX", inbox),
                mock.patch.object(main, "SCAM", scam),
                mock.patch.object(main, "SCAM_INTEL", fake_intel),
            ):
                storage = main.MailStorage()
                self.assertTrue(storage.add_incoming("public-phish-uidl", self.make_raw_message()))
                info = storage.data["messages"]["public-phish-uidl"]
                self.assertEqual(info["folder"], "scam")
                self.assertEqual(info["scam_from"], "inbox")
                self.assertEqual(info["scam_detection"]["level"], "confirmed")
                self.assertTrue(main.message_path("public-phish-uidl", scam).is_file())
                self.assertFalse(main.message_path("public-phish-uidl", inbox).exists())

    def test_scam_folder_can_be_restored_and_moved_to_deleted_then_restored(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            inbox, scam, trash = root / "inbox", root / "scam", root / "trash"
            for folder in (inbox, scam, trash):
                folder.mkdir()
            ids_file = root / "message_ids.json"
            raw = self.make_raw_message()
            with (
                mock.patch.object(main, "IDS_FILE", ids_file),
                mock.patch.object(main, "INBOX", inbox),
                mock.patch.object(main, "SCAM", scam),
                mock.patch.object(main, "TRASH", trash),
            ):
                storage = main.MailStorage()
                main.save_compressed_message(raw, main.message_path("test-scam-uidl", inbox))
                storage.data["messages"]["test-scam-uidl"] = {
                    "folder": "inbox",
                    "updated_at": "2026-01-01T00:00:00+00:00",
                }
                storage.save()
                self.assertTrue(storage.move_to_scam("test-scam-uidl", {"level": "suspicious"}))
                self.assertEqual(storage.data["messages"]["test-scam-uidl"]["folder"], "scam")
                self.assertTrue(storage.move_to_trash("test-scam-uidl"))
                self.assertEqual(storage.data["messages"]["test-scam-uidl"]["trash_from"], "scam")
                self.assertTrue(storage.restore("test-scam-uidl"))
                self.assertEqual(storage.data["messages"]["test-scam-uidl"]["folder"], "scam")
                self.assertTrue(storage.restore_from_scam("test-scam-uidl"))
                self.assertEqual(storage.data["messages"]["test-scam-uidl"]["folder"], "inbox")
                self.assertTrue(main.message_path("test-scam-uidl", inbox).is_file())

    def test_scam_folder_is_a_valid_encrypted_lan_folder(self):
        self.assertIn("scam", lan_sync.FOLDER_NAMES)
        self.assertEqual(lan_sync.FOLDER_DIRS["scam"], "scam")


class WindowsSecurityCompatibilityTests(unittest.TestCase):
    def test_windows_10_build_is_supported(self):
        version = SimpleNamespace(major=10, build=19045)
        with mock.patch.object(main.os, "name", "nt"):
            self.assertTrue(main.is_supported_windows_security_platform(version))

    def test_windows_11_build_is_supported(self):
        version = SimpleNamespace(major=10, build=22631)
        with mock.patch.object(main.os, "name", "nt"):
            self.assertTrue(main.is_supported_windows_security_platform(version))

    def test_pre_windows_10_and_older_builds_are_not_supported(self):
        with mock.patch.object(main.os, "name", "nt"):
            self.assertFalse(main.is_supported_windows_security_platform(SimpleNamespace(major=6, build=9600)))
            self.assertFalse(main.is_supported_windows_security_platform(SimpleNamespace(major=10, build=10239)))


if __name__ == "__main__":
    unittest.main(verbosity=2)
