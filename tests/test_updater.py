import unittest
import updater
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]

from updater import ALLOWED_FILES, GitHubUpdater, _APPLY_SCRIPT, _safe_asset_url, _version_tuple


class VersionParsingTests(unittest.TestCase):
    def test_plain_version(self):
        self.assertEqual(_version_tuple("1.8.0"), (1, 8, 0))

    def test_release_tag(self):
        self.assertEqual(_version_tuple("v1.10.2"), (1, 10, 2))

    def test_comparison_parts(self):
        self.assertGreater(_version_tuple("1.10.0"), _version_tuple("1.9.9"))

    def test_invalid_version(self):
        with self.assertRaises(ValueError):
            _version_tuple("not-a-version")

    def test_security_modules_are_included_in_verified_update_package(self):
        self.assertIn("storage_tools.py", ALLOWED_FILES)
        self.assertIn("scam_intel.py", ALLOWED_FILES)
        self.assertIn('$names = @("main.py", "lan_sync.py", "updater.py", "storage_tools.py", "scam_intel.py")', _APPLY_SCRIPT)
        self.assertIn('foreach ($name in @("main.py", "lan_sync.py", "updater.py", "storage_tools.py", "scam_intel.py"))', _APPLY_SCRIPT)
        updater_source = (ROOT / "updater.py").read_text(encoding="utf-8")
        self.assertIn('("main.py", "lan_sync.py", "updater.py", "storage_tools.py", "scam_intel.py")', updater_source)

    def test_update_cleans_older_installs_and_refreshes_display_version(self):
        self.assertIn("Remove-OlderNetZeroInstalls", _APPLY_SCRIPT)
        self.assertIn("HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall", _APPLY_SCRIPT)
        self.assertIn("DisplayVersion", _APPLY_SCRIPT)
        self.assertIn("Start-Process", _APPLY_SCRIPT)

    def test_apply_helper_shows_live_window_and_keeps_errors_visible(self):
        self.assertIn("System.Windows.Forms", _APPLY_SCRIPT)
        self.assertIn("[System.Drawing.Size]::new(650, 440)", _APPLY_SCRIPT)
        self.assertIn("function Initialize-UpdateWindow", _APPLY_SCRIPT)
        self.assertIn("function Complete-UpdateWindow", _APPLY_SCRIPT)
        self.assertIn("function Wait-ForUpdateWindowClose", _APPLY_SCRIPT)
        self.assertIn("apply-window-ready.json", _APPLY_SCRIPT)
        self.assertIn("UPDATE INSTALLED, BUT RESTART FAILED", _APPLY_SCRIPT)
        self.assertIn("apply.log", _APPLY_SCRIPT)

    def test_apply_helper_starts_exe_without_empty_argument_list(self):
        self.assertIn('if ($startArgs.Count -gt 0)', _APPLY_SCRIPT)
        self.assertIn('Start-Process -FilePath $target -WorkingDirectory $install', _APPLY_SCRIPT)
        self.assertIn('Keep any startup-confirmation marker', _APPLY_SCRIPT)

    def test_helper_is_not_hidden_and_captures_startup_errors(self):
        updater_source = (ROOT / "updater.py").read_text(encoding="utf-8")
        schedule_section = updater_source.split("def schedule_install", 1)[1]
        self.assertNotIn('"Hidden"', schedule_section)
        self.assertIn('"RemoteSigned"', schedule_section)
        self.assertIn("apply-helper-output.log", schedule_section)
        self.assertIn("apply-window-ready.json", schedule_section)
        self.assertIn("stderr=subprocess.STDOUT", schedule_section)
        self.assertIn("status window confirmed ready", schedule_section)

    def test_release_url_requires_github_https(self):
        self.assertTrue(_safe_asset_url("https://github.com/example/project/releases/download/v1.0.0/app.zip"))
        self.assertFalse(_safe_asset_url("http://github.com/example/project/app.zip"))
        self.assertFalse(_safe_asset_url("https://evilgithub.com/example/project/app.zip"))

    def test_schedule_install_has_time_module_for_helper_ready_polling(self):
        # schedule_install polls the helper's ready file before allowing the
        # main window to close. A missing import leaves the helper orphaned.
        self.assertTrue(callable(updater.time.sleep))
        source = (ROOT / "updater.py").read_text(encoding="utf-8")
        schedule_section = source.split("def schedule_install", 1)[1]
        self.assertIn("time.sleep(0.2)", schedule_section)


class DownloadProgressTests(unittest.TestCase):
    def test_streamed_download_reports_real_percentage(self):
        class FakeResponse:
            headers = {"Content-Length": "8"}

            def __init__(self):
                self.parts = [b"abcd", b"efgh", b""]

            def geturl(self):
                return "https://github.com/example/project/releases/download/v1.0.0/app.zip"

            def read(self, _size):
                return self.parts.pop(0)

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

        response = FakeResponse()
        events = []
        url = "https://github.com/example/project/releases/download/v1.0.0/app.zip"
        with mock.patch("updater.urllib.request.urlopen", return_value=response):
            data = GitHubUpdater._request_bytes(
                url,
                progress_callback=events.append,
                progress_start=10,
                progress_end=90,
            )

        self.assertEqual(data, b"abcdefgh")
        percentages = [event["percent"] for event in events if event["percent"] is not None]
        self.assertEqual(percentages[0], 10)
        self.assertEqual(percentages[-1], 90)
        self.assertEqual(sorted(percentages), percentages)
        self.assertGreater(len(percentages), 2)

    def test_request_rejects_oversized_stream(self):
        class FakeResponse:
            headers = {"Content-Length": "8"}

            def geturl(self):
                return "https://github.com/example/project/releases/download/v1.0.0/app.zip"

            def read(self, _size):
                return b"123456789"

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

        with mock.patch("updater.urllib.request.urlopen", return_value=FakeResponse()):
            with self.assertRaises(ValueError):
                GitHubUpdater._request_bytes(
                    "https://github.com/example/project/releases/download/v1.0.0/app.zip",
                    max_bytes=8,
                )


if __name__ == "__main__":
    unittest.main()
