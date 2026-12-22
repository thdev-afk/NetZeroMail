import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

from updater import ALLOWED_FILES, _APPLY_SCRIPT, _safe_asset_url, _version_tuple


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

    def test_storage_module_is_included_in_verified_update_package(self):
        self.assertIn("storage_tools.py", ALLOWED_FILES)
        self.assertIn('$names = @("main.py", "lan_sync.py", "updater.py", "storage_tools.py")', _APPLY_SCRIPT)
        self.assertIn('foreach ($name in @("main.py", "lan_sync.py", "updater.py", "storage_tools.py"))', _APPLY_SCRIPT)
        updater_source = (ROOT / "updater.py").read_text(encoding="utf-8")
        self.assertIn('("main.py", "lan_sync.py", "updater.py", "storage_tools.py")', updater_source)

    def test_update_cleans_older_installs_and_refreshes_display_version(self):
        self.assertIn("Remove-OlderNetZeroInstalls", _APPLY_SCRIPT)
        self.assertIn("HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall", _APPLY_SCRIPT)
        self.assertIn("DisplayVersion", _APPLY_SCRIPT)
        self.assertIn("Start-Process", _APPLY_SCRIPT)

    def test_release_url_requires_github_https(self):
        self.assertTrue(_safe_asset_url("https://github.com/example/project/releases/download/v1.0.0/app.zip"))
        self.assertFalse(_safe_asset_url("http://github.com/example/project/app.zip"))
        self.assertFalse(_safe_asset_url("https://evilgithub.com/example/project/app.zip"))


if __name__ == "__main__":
    unittest.main()
