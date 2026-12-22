from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]


class ManualInstallerManifestTests(unittest.TestCase):
    def test_inno_setup_targets_per_user_x64_install(self):
        script = (ROOT / "installer" / "NetZeroMail.iss").read_text(encoding="utf-8")
        self.assertIn("PrivilegesRequired=lowest", script)
        self.assertIn("DefaultDirName={localappdata}\\Programs\\NetZero Mail", script)
        self.assertIn("ArchitecturesAllowed=x64", script)
        self.assertIn("OutputBaseFilename=NetZeroMail-Setup", script)

    def test_installer_only_installs_program_executable(self):
        script = (ROOT / "installer" / "NetZeroMail.iss").read_text(encoding="utf-8")
        self.assertIn('Source: "{#SourceExe}"; DestDir: "{app}"', script)
        self.assertIn('Filename: "{app}\\NetZeroMail.exe"', script)
        active_lines = "\n".join(line for line in script.splitlines() if not line.lstrip().startswith(";"))
        self.assertNotIn("[UninstallDelete]", active_lines)
        self.assertNotIn("%APPDATA%", active_lines.upper())


if __name__ == "__main__":
    unittest.main()
