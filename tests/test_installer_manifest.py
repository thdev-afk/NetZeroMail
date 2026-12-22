from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]


class ManualInstallerManifestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.script = (ROOT / "installer" / "NetZeroMail.iss").read_text(encoding="utf-8")

    def test_inno_setup_targets_per_user_x64_compatible_install(self):
        self.assertIn("PrivilegesRequired=lowest", self.script)
        self.assertIn("DefaultDirName={localappdata}\\Programs\\NetZero Mail", self.script)
        self.assertIn("ArchitecturesAllowed=x64compatible", self.script)
        self.assertIn("ArchitecturesInstallIn64BitMode=x64compatible", self.script)
        self.assertIn("OutputBaseFilename=NetZeroMail-Setup", self.script)

    def test_setup_and_uninstall_detect_running_application(self):
        self.assertIn("AppMutex=Local\\NetZeroMail_1_6_Instance", self.script)
        self.assertIn("SetupMutex=Local\\NetZeroMail_Setup_Installer", self.script)
        self.assertIn("CloseApplications=yes", self.script)
        self.assertIn("CloseApplicationsFilter=NetZeroMail.exe", self.script)
        self.assertIn("RestartApplications=no", self.script)

    def test_installer_only_installs_program_executable(self):
        self.assertIn('Source: "{#SourceExe}"; DestDir: "{app}"', self.script)
        self.assertIn('Filename: "{app}\\NetZeroMail.exe"', self.script)
        active_lines = "\n".join(line for line in self.script.splitlines() if not line.lstrip().startswith((";", "//")))
        self.assertNotRegex(active_lines, r"(?im)^\\s*\\[UninstallDelete\\]\\s*$")
        self.assertNotIn("%APPDATA%", active_lines.upper())
        self.assertIn("Your existing mail and settings are safe", self.script)

    def test_setup_registers_canonical_install_and_cleans_legacy_entries(self):
        self.assertIn('ValueName: "ExecutablePath"', self.script)
        self.assertIn('ValueName: "UninstallerPath"', self.script)
        self.assertIn("procedure CleanupLegacyEntries", self.script)
        self.assertIn("RegDeleteKeyIncludingSubkeys", self.script)
        self.assertIn("/VERYSILENT /SUPPRESSMSGBOXES /NORESTART", self.script)

    def test_legacy_launches_redirect_to_the_canonical_executable(self):
        main_source = (ROOT / "main.py").read_text(encoding="utf-8")
        self.assertIn("def get_registered_install_executable()", main_source)
        self.assertIn("def redirect_legacy_install_launch()", main_source)
        self.assertIn("if redirect_legacy_install_launch():", main_source)
        self.assertIn('QueryValueEx(key, "ExecutablePath")', main_source)

    def test_versioned_shortcuts_and_publisher_metadata_exist(self):
        self.assertIn('Name: "{autoprograms}\\NetZero Mail"', self.script)
        self.assertIn('Name: "{autoprograms}\\Uninstall NetZero Mail"', self.script)
        self.assertIn("VersionInfoProductVersion={#AppVersion}", self.script)
        self.assertIn("AppVersion={#AppVersion}", self.script)
        self.assertNotIn("UninstallDisplayVersion", self.script)


if __name__ == "__main__":
    unittest.main()
