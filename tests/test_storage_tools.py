import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import storage_tools


class StorageReportTests(unittest.TestCase):
    def test_report_deduplicates_paths_on_the_same_volume(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            fake_usage = storage_tools.shutil._ntuple_diskusage(total=100 * storage_tools.GIB, used=96 * storage_tools.GIB, free=4 * storage_tools.GIB)
            with mock.patch.object(storage_tools.shutil, "disk_usage", return_value=fake_usage) as disk_usage:
                report = storage_tools.get_storage_report((root, root / "subfolder"))
            self.assertEqual(len(report["volumes"]), 1)
            self.assertTrue(report["low"])
            self.assertFalse(report["auto_cleanup"])
            disk_usage.assert_called_once()

    def test_critical_free_space_triggers_automatic_cleanup_flag(self):
        with tempfile.TemporaryDirectory() as temp:
            fake_usage = storage_tools.shutil._ntuple_diskusage(total=100 * storage_tools.GIB, used=99 * storage_tools.GIB + 600 * storage_tools.MIB, free=400 * storage_tools.MIB)
            with mock.patch.object(storage_tools.shutil, "disk_usage", return_value=fake_usage):
                report = storage_tools.get_storage_report((Path(temp),))
            self.assertTrue(report["low"])
            self.assertTrue(report["auto_cleanup"])
            self.assertTrue(report["critical"])


class SafeStorageCleanupTests(unittest.TestCase):
    def test_removes_only_regenerable_and_obsolete_items(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            data = root / "NetZeroMail"
            cache = data / "render_cache"
            updates = data / "updates"
            staged = updates / "staged"
            emails = data / "emails" / "inbox"
            for folder in (cache / "old-message", cache / "active-message", staged / "v1.8.6", staged / "v1.8.5", emails):
                folder.mkdir(parents=True, exist_ok=True)

            (cache / "old-message" / "image.bin").write_bytes(b"x" * 100)
            (cache / "active-message" / "image.bin").write_bytes(b"active")
            (emails / "important-message.eml.gz").write_bytes(b"mail-data")
            (data / "config.json").write_text('{"account": "keep"}', encoding="utf-8")
            (data / "contacts.json").write_text('{"contacts": {}}', encoding="utf-8")

            pending_stage = staged / "v1.8.6"
            (pending_stage / "main.py").write_text("pending update", encoding="utf-8")
            (staged / "v1.8.5" / "main.py").write_text("old stage", encoding="utf-8")
            old_stage_time = time.time() - 8 * 86400
            os.utime(staged / "v1.8.5", (old_stage_time, old_stage_time))
            (updates / "pending.json").write_text(
                json.dumps({"stage_dir": str(pending_stage)}), encoding="utf-8"
            )

            old_backup = updates / "backup-v1.8.4"
            newest_backup = updates / "backup-v1.8.5"
            old_backup.mkdir()
            newest_backup.mkdir()
            (old_backup / "NetZeroMail.exe").write_bytes(b"old" * 100)
            (newest_backup / "NetZeroMail.exe").write_bytes(b"newest")
            now = time.time()
            os.utime(old_backup, (now - 10 * 86400, now - 10 * 86400))
            os.utime(newest_backup, (now, now))

            partial = updates / "download-v1.8.6.zip.part"
            partial.write_bytes(b"partial" * 100)
            os.utime(partial, (now - 2 * 86400, now - 2 * 86400))

            result = storage_tools.cleanup_safe_storage(
                data_dir=data,
                render_cache=cache,
                protected_paths=(cache / "active-message",),
                now=now,
            )

            self.assertFalse((cache / "old-message").exists())
            self.assertTrue((cache / "active-message").exists())
            self.assertTrue((emails / "important-message.eml.gz").exists())
            self.assertTrue((data / "config.json").exists())
            self.assertTrue((data / "contacts.json").exists())
            self.assertTrue(pending_stage.exists())
            self.assertFalse((staged / "v1.8.5").exists())
            self.assertFalse(old_backup.exists())
            self.assertTrue(newest_backup.exists())
            self.assertFalse(partial.exists())
            self.assertGreater(result["freed_bytes"], 0)
            self.assertGreater(result["removed_count"], 0)

    def test_active_updater_keeps_unreferenced_staging_folder(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            data = root / "NetZeroMail"
            cache = data / "render_cache"
            updates = data / "updates"
            stage = updates / "staged" / "in-progress"
            stage.mkdir(parents=True)
            (stage / "partial-file").write_text("being prepared", encoding="utf-8")
            result = storage_tools.cleanup_safe_storage(
                data_dir=data,
                render_cache=cache,
                updater_busy=True,
            )
            self.assertTrue(stage.exists())
            self.assertEqual(result["removed_count"], 0)

    def test_trims_logs_but_keeps_the_recent_tail(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            data = root / "NetZeroMail"
            updates = data / "updates"
            updates.mkdir(parents=True)
            log = updates / "update.log"
            log.write_bytes(b"A" * (3 * storage_tools.MIB) + b"RECENT-LOG-TAIL")
            storage_tools.cleanup_safe_storage(data, data / "render_cache")
            content = log.read_bytes()
            self.assertIn(b"RECENT-LOG-TAIL", content)
            self.assertIn(b"Older log contents trimmed", content)
            self.assertLess(len(content), 1 * storage_tools.MIB)


if __name__ == "__main__":
    unittest.main()
