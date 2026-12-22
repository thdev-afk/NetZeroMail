import unittest

from updater import _safe_asset_url, _version_tuple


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

    def test_release_url_requires_github_https(self):
        self.assertTrue(_safe_asset_url("https://github.com/example/project/releases/download/v1.0.0/app.zip"))
        self.assertFalse(_safe_asset_url("http://github.com/example/project/app.zip"))
        self.assertFalse(_safe_asset_url("https://evilgithub.com/example/project/app.zip"))


if __name__ == "__main__":
    unittest.main()
