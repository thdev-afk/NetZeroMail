"""Regression tests for local attachment scans and encrypted LAN verdict sharing."""
import json
import tempfile
import unittest
from email.message import EmailMessage
from pathlib import Path
from unittest import mock

import main
from lan_sync import LanSyncManager


class LocalAttachmentScanTests(unittest.TestCase):
    def make_part(self, payload=b"example attachment"):
        message = EmailMessage()
        message.set_content("test")
        message.add_attachment(
            payload, maintype="application", subtype="octet-stream",
            filename="sample.bin",
        )
        return message, main.get_attachments(message)[0]

    def test_clean_scan_deletes_temporary_copy(self):
        _message, (name, part) = self.make_part()
        with tempfile.TemporaryDirectory() as temp:
            with mock.patch.object(main, "QUARANTINE", Path(temp)):
                with mock.patch.object(main, "scan_file_with_defender", return_value=("clean", "No threats")) as scan:
                    result = main.scan_attachment_with_defender(name, part)
            self.assertEqual(result["status"], "clean")
            scan.assert_called_once()
            self.assertEqual(list(Path(temp).iterdir()), [])

    def test_detected_file_is_kept_locally_but_no_path_is_exported(self):
        _message, (name, part) = self.make_part(b"possibly unsafe data")
        with tempfile.TemporaryDirectory() as temp:
            with mock.patch.object(main, "QUARANTINE", Path(temp)):
                with mock.patch.object(main, "scan_file_with_defender", return_value=("flagged", "Threat detected")):
                    result = main.scan_attachment_with_defender(name, part)
            self.assertEqual(result["status"], "flagged")
            blocked = list(Path(temp).glob("blocked_*.blocked"))
            self.assertEqual(len(blocked), 1)
            self.assertEqual(blocked[0].read_bytes(), b"possibly unsafe data")
            self.assertNotIn("quarantine_path", result)

    def test_inconclusive_scan_is_never_reported_as_clean(self):
        _message, (name, part) = self.make_part()
        with tempfile.TemporaryDirectory() as temp:
            with mock.patch.object(main, "QUARANTINE", Path(temp)):
                with mock.patch.object(main, "scan_file_with_defender", return_value=("error", "Scan timeout")):
                    result = main.scan_attachment_with_defender(name, part)
            self.assertEqual(result["status"], "inconclusive")
            self.assertEqual(len(list(Path(temp).glob("blocked_*.blocked"))), 1)

    def test_unavailable_scanner_marks_attachment_unverified(self):
        _message, (name, part) = self.make_part()
        with tempfile.TemporaryDirectory() as temp:
            with mock.patch.object(main, "QUARANTINE", Path(temp)):
                with mock.patch.object(main, "scan_file_with_defender", return_value=("unavailable", "Scanner not found")):
                    result = main.scan_attachment_with_defender(name, part)
            self.assertEqual(result["status"], "unavailable")
            self.assertEqual(list(Path(temp).iterdir()), [])

    def test_eicar_signature_is_flagged_without_releasing_staged_copy(self):
        _message, (name, part) = self.make_part(main.EICAR_MARKER)
        with tempfile.TemporaryDirectory() as temp:
            with mock.patch.object(main, "QUARANTINE", Path(temp)):
                with mock.patch.object(main, "scan_file_with_defender") as scan:
                    result = main.scan_attachment_with_defender(name, part)
            self.assertEqual(result["status"], "flagged")
            scan.assert_not_called()
            self.assertEqual(list(Path(temp).iterdir()), [])

    def test_defender_exit_zero_is_clean_when_staged_file_is_unchanged(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "sample.bin"
            path.write_bytes(b"safe test bytes")
            completed = mock.Mock(returncode=0, stdout="", stderr="")
            with mock.patch.object(main, "find_defender_cli", return_value=Path(temp) / "MpCmdRun.exe"):
                with mock.patch.object(main.subprocess, "run", return_value=completed) as run:
                    status, detail = main.scan_file_with_defender(path)
            self.assertEqual(status, "clean")
            self.assertIn("no reported detection", detail)
            args = run.call_args.args[0]
            self.assertNotIn("-DisableRemediation", args)
            self.assertEqual(run.call_args.kwargs["cwd"], temp)

    def test_defender_removed_staged_file_is_flagged_even_with_exit_zero(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "sample.bin"
            path.write_bytes(b"test data")
            def remove_staged_file(command, **kwargs):
                Path(command[-1]).unlink()
                return mock.Mock(returncode=0, stdout="Scan completed.", stderr="")
            with mock.patch.object(main, "find_defender_cli", return_value=Path(temp) / "MpCmdRun.exe"):
                with mock.patch.object(main.subprocess, "run", side_effect=remove_staged_file):
                    status, detail = main.scan_file_with_defender(path)
            self.assertEqual(status, "flagged")
            self.assertIn("removed or changed", detail)

    def test_defender_threats_found_output_variants_are_flagged(self):
        samples = (
            "Threat(s) Found: 1",
            "Found 1 threat",
            "Threats detected: Trojan.Sample",
            "Threat Name: TestThreat",
        )
        for output in samples:
            with self.subTest(output=output):
                with tempfile.TemporaryDirectory() as temp:
                    path = Path(temp) / "sample.bin"
                    path.write_bytes(b"test data")
                    completed = mock.Mock(returncode=2, stdout=output, stderr="")
                    with mock.patch.object(main, "find_defender_cli", return_value=Path(temp) / "MpCmdRun.exe"):
                        with mock.patch.object(main.subprocess, "run", return_value=completed):
                            status, _detail = main.scan_file_with_defender(path)
                    self.assertEqual(status, "flagged")

    def test_defender_exit_two_without_detection_stays_inconclusive(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "sample.bin"
            path.write_bytes(b"test data")
            completed = mock.Mock(returncode=2, stdout="Access is denied. Scan failed.", stderr="")
            with mock.patch.object(main, "find_defender_cli", return_value=Path(temp) / "MpCmdRun.exe"):
                with mock.patch.object(main.subprocess, "run", return_value=completed):
                    status, detail = main.scan_file_with_defender(path)
            self.assertEqual(status, "error")
            self.assertIn("Access is denied", detail)

    def test_attachment_fingerprint_changes_when_bytes_change(self):
        first, _part = self.make_part(b"first")
        second, _part2 = self.make_part(b"second")
        self.assertNotEqual(main.attachment_set_fingerprint(first), main.attachment_set_fingerprint(second))

    def test_portable_verdict_removes_machine_local_paths(self):
        result = main.sanitize_attachment_scan_record({
            "status": "flagged",
            "attachment_set_sha256": "a" * 64,
            "quarantine_path": r"C:\Users\Owner\AppData\Roaming\NetZeroMail\quarantine\x.blocked",
            "items": [{
                "name": "bad.bin", "status": "flagged", "sha256": "b" * 64,
                "quarantine_path": r"C:\private\local\path",
            }],
        })
        self.assertEqual(result["status"], "flagged")
        self.assertNotIn("quarantine_path", result)
        self.assertNotIn("quarantine_path", result["items"][0])

    def test_mail_storage_scan_update_preserves_content_timestamp_and_refreshes_metadata_timestamp(self):
        with tempfile.TemporaryDirectory() as temp:
            ids_path = Path(temp) / "message_ids.json"
            with mock.patch.object(main, "IDS_FILE", ids_path):
                storage = main.MailStorage()
                storage.data["messages"]["uidl-1"] = {
                    "folder": "inbox",
                    "updated_at": "2025-01-01T00:00:00+00:00",
                    "content_updated_at": "2025-01-01T00:00:00+00:00",
                }
                storage.save()
                storage.set_attachment_scan("uidl-1", {
                    "status": "clean",
                    "attachment_set_sha256": "a" * 64,
                    "items": [],
                    "quarantine_path": "C:/must/not/sync",
                })
                result = storage.data["messages"]["uidl-1"]
            self.assertEqual(result["attachment_scan"]["status"], "clean")
            self.assertNotIn("quarantine_path", result["attachment_scan"])
            self.assertEqual(result["content_updated_at"], "2025-01-01T00:00:00+00:00")
            self.assertNotEqual(result["updated_at"], "2025-01-01T00:00:00+00:00")


class EncryptedLanAttachmentVerdictTests(unittest.TestCase):
    def test_attachment_verdict_is_in_manifest_and_merges_to_peer(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            sender_dir = root / "sender"
            receiver_dir = root / "receiver"
            sender_dir.mkdir()
            receiver_dir.mkdir()
            group_id, sync_key = "a" * 32, "b" * 64
            info = {
                "folder": "inbox",
                "received": "2025-01-01T00:00:00+00:00",
                "updated_at": "2025-01-02T00:00:00+00:00",
                "content_updated_at": "2025-01-01T00:00:00+00:00",
                "attachment_scan": {
                    "status": "flagged",
                    "scanner": "Microsoft Defender Antivirus",
                    "checked_at": "2025-01-02T00:00:00+00:00",
                    "attachment_set_sha256": "c" * 64,
                    "items": [{"name": "bad.bin", "status": "flagged", "sha256": "d" * 64}],
                },
            }
            (sender_dir / "message_ids.json").write_text(
                json.dumps({"messages": {"uidl-1": info}, "tombstones": {}}),
                encoding="utf-8",
            )
            sender = LanSyncManager(sender_dir, group_id, sync_key)
            receiver = LanSyncManager(receiver_dir, group_id, sync_key)

            manifest = sender._manifest()
            self.assertEqual(manifest["messages"]["uidl-1"]["info"]["attachment_scan"]["status"], "flagged")
            receiver._merge_metadata(manifest)
            stored = json.loads((receiver_dir / "message_ids.json").read_text(encoding="utf-8"))
            self.assertEqual(stored["messages"]["uidl-1"]["attachment_scan"]["status"], "flagged")


if __name__ == "__main__":
    unittest.main(verbosity=2)
