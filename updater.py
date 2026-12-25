"""Background GitHub Releases updater for NetZero Mail.

Uses only the Python standard library. Downloads public GitHub release assets
via HTTPS, verifies the SHA-256 sidecar, validates the update ZIP, and stages
updates outside the mail-data directory. Installation is performed by a
separate PowerShell process after NetZero Mail exits.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit
import zipfile
from pathlib import Path, PurePosixPath
from typing import Callable, Optional


GITHUB_REPOSITORY = "thdev-afk/NetZeroMail"
GITHUB_RELEASE_API = f"https://api.github.com/repos/{GITHUB_REPOSITORY}/releases/latest"
UPDATE_ASSET_NAME = "NetZeroMail_Update.zip"
CHECKSUM_ASSET_NAME = UPDATE_ASSET_NAME + ".sha256"
MAX_UPDATE_BYTES = 350 * 1024 * 1024
ALLOWED_FILES = {"main.py", "lan_sync.py", "updater.py", "storage_tools.py", "scam_intel.py", "NetZeroMail.exe"}


# The helper waits for the app process to exit, backs up the old code/exe,
# installs only the expected files, and then starts the updated app.
_APPLY_SCRIPT = r'''param([Parameter(Mandatory=$true)][string]$JobFile)
$ErrorActionPreference = "Stop"
$job = $null
$logFile = Join-Path (Split-Path -Parent $JobFile) "apply.log"
$backup = $null
$installComplete = $false
$script:UpdateForm = $null
$script:UpdateStatusLabel = $null
$script:UpdateProgress = $null
$script:UpdateLog = $null
$script:UpdateCloseButton = $null
$script:UpdateWindowAvailable = $false
$script:UpdateFailed = $false

function Update-UpdateWindow([string]$status, $percent = $null) {
    try {
        if (!$script:UpdateForm -or $script:UpdateForm.IsDisposed) { return }
        if ($script:UpdateStatusLabel -and !$script:UpdateStatusLabel.IsDisposed) {
            $script:UpdateStatusLabel.Text = $status
        }
        if ($script:UpdateProgress -and !$script:UpdateProgress.IsDisposed) {
            if ($null -eq $percent) {
                $script:UpdateProgress.Style = [System.Windows.Forms.ProgressBarStyle]::Marquee
                $script:UpdateProgress.MarqueeAnimationSpeed = 24
            } else {
                $script:UpdateProgress.Style = [System.Windows.Forms.ProgressBarStyle]::Continuous
                $script:UpdateProgress.Value = [Math]::Max(0, [Math]::Min(100, [int]$percent))
            }
        }
        [System.Windows.Forms.Application]::DoEvents()
    } catch {}
}

function Initialize-UpdateWindow {
    try {
        Add-Type -AssemblyName System.Windows.Forms
        Add-Type -AssemblyName System.Drawing
        [System.Windows.Forms.Application]::EnableVisualStyles()

        $form = New-Object System.Windows.Forms.Form
        $form.Text = "NetZero Mail Update"
        $form.StartPosition = [System.Windows.Forms.FormStartPosition]::CenterScreen
        $form.ClientSize = [System.Drawing.Size]::new(650, 440)
        $form.MinimumSize = [System.Drawing.Size]::new(600, 400)
        $form.ShowInTaskbar = $true
        $form.Font = [System.Drawing.Font]::new("Segoe UI", 9)

        $heading = New-Object System.Windows.Forms.Label
        $heading.Text = "NetZero Mail is installing an update"
        $heading.Font = [System.Drawing.Font]::new("Segoe UI", 13, [System.Drawing.FontStyle]::Bold)
        $heading.Location = [System.Drawing.Point]::new(16, 14)
        $heading.Size = [System.Drawing.Size]::new(610, 28)

        $status = New-Object System.Windows.Forms.Label
        $status.Text = "Starting update helper..."
        $status.Location = [System.Drawing.Point]::new(18, 54)
        $status.Size = [System.Drawing.Size]::new(610, 38)

        $progress = New-Object System.Windows.Forms.ProgressBar
        $progress.Location = [System.Drawing.Point]::new(18, 98)
        $progress.Size = [System.Drawing.Size]::new(610, 22)
        $progress.Style = [System.Windows.Forms.ProgressBarStyle]::Marquee
        $progress.MarqueeAnimationSpeed = 24

        $log = New-Object System.Windows.Forms.TextBox
        $log.Location = [System.Drawing.Point]::new(18, 132)
        $log.Size = [System.Drawing.Size]::new(610, 250)
        $log.Multiline = $true
        $log.ReadOnly = $true
        $log.ScrollBars = [System.Windows.Forms.ScrollBars]::Vertical
        $log.WordWrap = $true
        $log.Anchor = [System.Windows.Forms.AnchorStyles]::Top -bor [System.Windows.Forms.AnchorStyles]::Bottom -bor [System.Windows.Forms.AnchorStyles]::Left -bor [System.Windows.Forms.AnchorStyles]::Right

        $close = New-Object System.Windows.Forms.Button
        $close.Text = "Close"
        $close.Location = [System.Drawing.Point]::new(528, 394)
        $close.Size = [System.Drawing.Size]::new(100, 30)
        $close.Anchor = [System.Windows.Forms.AnchorStyles]::Bottom -bor [System.Windows.Forms.AnchorStyles]::Right
        $close.Enabled = $false
        $close.Add_Click({ $script:UpdateForm.Close() })

        $form.Controls.Add($heading)
        $form.Controls.Add($status)
        $form.Controls.Add($progress)
        $form.Controls.Add($log)
        $form.Controls.Add($close)

        $script:UpdateForm = $form
        $script:UpdateStatusLabel = $status
        $script:UpdateProgress = $progress
        $script:UpdateLog = $log
        $script:UpdateCloseButton = $close
        $script:UpdateWindowAvailable = $true
        $form.Show()
        $form.Activate()
        [System.Windows.Forms.Application]::DoEvents()
    } catch {
        $script:UpdateWindowAvailable = $false
        Write-Log ("Could not create the installation status window: " + $_.Exception.Message)
        Write-Host "NetZero Mail update window could not be opened. Details are being written to apply.log."
    }
}

function Complete-UpdateWindow([bool]$success, [string]$message) {
    if ($success) {
        Update-UpdateWindow $message 100
        if ($script:UpdateStatusLabel) { $script:UpdateStatusLabel.ForeColor = [System.Drawing.Color]::DarkGreen }
    } else {
        Update-UpdateWindow $message 0
        if ($script:UpdateStatusLabel) { $script:UpdateStatusLabel.ForeColor = [System.Drawing.Color]::Firebrick }
    }
    if ($script:UpdateCloseButton -and !$script:UpdateCloseButton.IsDisposed) {
        $script:UpdateCloseButton.Enabled = $true
        $script:UpdateCloseButton.Text = "Close"
    }
    try { [System.Windows.Forms.Application]::DoEvents() } catch {}
}

function Wait-ForUpdateWindowClose {
    try {
        while ($script:UpdateForm -and !$script:UpdateForm.IsDisposed) {
            [System.Windows.Forms.Application]::DoEvents()
            Start-Sleep -Milliseconds 100
        }
    } catch {}
}

function Write-Log([string]$message) {
    try {
        $logDir = Split-Path -Parent $logFile
        New-Item -ItemType Directory -Force -Path $logDir | Out-Null
        $line = "{0} {1}" -f (Get-Date -Format o), $message
        Add-Content -LiteralPath $logFile -Value $line
        if ($script:UpdateLog -and !$script:UpdateLog.IsDisposed) {
            $script:UpdateLog.AppendText($line + [Environment]::NewLine)
            $script:UpdateLog.SelectionStart = $script:UpdateLog.TextLength
            $script:UpdateLog.ScrollToCaret()
            [System.Windows.Forms.Application]::DoEvents()
        }
    } catch {}
}
function Get-UninstallerExe([string]$command) {
    if ([string]::IsNullOrWhiteSpace($command)) { return $null }
    if ($command -match '^\s*"([^"]+\.exe)"') { return $Matches[1] }
    if ($command -match '^\s*(.+?\.exe)(?:\s|$)') { return $Matches[1].Trim() }
    return $null
}
function Remove-OlderNetZeroInstalls {
    if ([string]$job.mode -ne "frozen") { return }
    $root = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall"
    if (!(Test-Path -LiteralPath $root)) { return }

    $targetDir = [IO.Path]::GetFullPath([string]$job.install_dir).TrimEnd('\')
    $targetExe = [string]$job.target_exe
    $activeUninstaller = ""
    try {
        $appKey = Get-ItemProperty -LiteralPath "HKCU:\Software\NetZeroMail" -ErrorAction Stop
        $activeUninstaller = [string]$appKey.UninstallerPath
    } catch {}

    $entries = @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)
    if ([string]::IsNullOrWhiteSpace($activeUninstaller)) {
        foreach ($key in $entries) {
            try {
                $entry = Get-ItemProperty -LiteralPath $key.PSPath -ErrorAction Stop
                if ([string]$entry.DisplayName -ieq "NetZero Mail" -and [string]$entry.Publisher -ieq "thdev-afk") {
                    $candidate = Get-UninstallerExe ([string]$entry.UninstallString)
                    if ($candidate) {
                        $candidateDir = [IO.Path]::GetFullPath((Split-Path -Parent $candidate)).TrimEnd('\')
                        if ([string]::Equals($candidateDir, $targetDir, [StringComparison]::OrdinalIgnoreCase)) {
                            $activeUninstaller = $candidate
                            break
                        }
                    }
                }
            } catch {}
        }
    }

    foreach ($key in $entries) {
        try {
            $entry = Get-ItemProperty -LiteralPath $key.PSPath -ErrorAction Stop
            if ([string]$entry.DisplayName -ine "NetZero Mail" -or [string]$entry.Publisher -ine "thdev-afk") { continue }

            $uninstaller = Get-UninstallerExe ([string]$entry.UninstallString)
            if ($uninstaller -and $activeUninstaller -and
                [string]::Equals($uninstaller, $activeUninstaller, [StringComparison]::OrdinalIgnoreCase)) {
                Set-ItemProperty -LiteralPath $key.PSPath -Name DisplayVersion -Value ([string]$job.version) -ErrorAction SilentlyContinue
                Set-ItemProperty -LiteralPath $key.PSPath -Name DisplayIcon -Value ($targetExe + ",0") -ErrorAction SilentlyContinue
                Set-ItemProperty -LiteralPath $key.PSPath -Name InstallLocation -Value $targetDir -ErrorAction SilentlyContinue
                Write-Log "Updated Installed Apps display version to $($job.version)."
                continue
            }

            if ($uninstaller) {
                $oldDir = [IO.Path]::GetFullPath((Split-Path -Parent $uninstaller)).TrimEnd('\')
                if ([string]::Equals($oldDir, $targetDir, [StringComparison]::OrdinalIgnoreCase)) {
                    Remove-Item -LiteralPath $key.PSPath -Recurse -Force -ErrorAction SilentlyContinue
                    Write-Log "Removed a duplicate NetZero Mail uninstall registration in the current folder."
                    continue
                }
                if (Test-Path -LiteralPath $uninstaller -PathType Leaf) {
                    Write-Log "Removing older NetZero Mail installation from $oldDir."
                    $process = Start-Process -FilePath $uninstaller -ArgumentList "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART" -WorkingDirectory $oldDir -WindowStyle Hidden -Wait -PassThru -ErrorAction Stop
                    if ($process.ExitCode -eq 0) {
                        Write-Log "Older NetZero Mail installation removed."
                    } else {
                        Write-Log "Older uninstaller returned code $($process.ExitCode); its entry was left in place."
                    }
                } else {
                    Remove-Item -LiteralPath $key.PSPath -Recurse -Force -ErrorAction SilentlyContinue
                    Write-Log "Removed an orphaned NetZero Mail uninstall registration."
                }
            } else {
                Remove-Item -LiteralPath $key.PSPath -Recurse -Force -ErrorAction SilentlyContinue
                Write-Log "Removed an orphaned NetZero Mail uninstall registration."
            }
        } catch {
            Write-Log ("Could not clean one older install entry: " + $_.Exception.Message)
        }
    }

    try {
        Set-ItemProperty -LiteralPath "HKCU:\Software\NetZeroMail" -Name InstalledVersion -Value ([string]$job.version) -ErrorAction SilentlyContinue
    } catch {}

    # An older uninstaller may have removed the shared Start Menu shortcut.
    try {
        $programs = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs"
        if (Test-Path -LiteralPath $programs -PathType Container) {
            $shell = New-Object -ComObject WScript.Shell
            $shortcut = $shell.CreateShortcut((Join-Path $programs "NetZero Mail.lnk"))
            $shortcut.TargetPath = $targetExe
            $shortcut.WorkingDirectory = $targetDir
            $shortcut.IconLocation = $targetExe
            $shortcut.Save()
        }
    } catch {
        Write-Log ("Could not refresh the Start Menu shortcut: " + $_.Exception.Message)
    }
}
try {
    $job = Get-Content -LiteralPath $JobFile -Raw | ConvertFrom-Json
    $logFile = Join-Path $job.data_dir "updates\apply.log"
    $readyFile = Join-Path $job.data_dir "updates\apply-window-ready.json"
    Initialize-UpdateWindow
    @{
        process_id = $PID
        version = [string]$job.version
        window_available = [bool]$script:UpdateWindowAvailable
        started_at = (Get-Date -Format o)
    } | ConvertTo-Json | Set-Content -LiteralPath $readyFile -Encoding utf8
    Update-UpdateWindow "Preparing NetZero Mail $($job.version) update..." 3
    Write-Log "Update helper started for version $($job.version)."
    Write-Log "A visible installation status window is active."
    Write-Log "Waiting for NetZero Mail process $($job.parent_pid) to exit."
    Update-UpdateWindow "Waiting for NetZero Mail to close safely..." $null
    while (Get-Process -Id ([int]$job.parent_pid) -ErrorAction SilentlyContinue) {
        [System.Windows.Forms.Application]::DoEvents()
        Start-Sleep -Milliseconds 400
    }

    Update-UpdateWindow "NetZero Mail has closed. Preparing a backup..." 10
    $stage = [string]$job.stage_dir
    $install = [string]$job.install_dir
    $backup = Join-Path $job.data_dir ("updates\backup-" + [string]$job.version)
    New-Item -ItemType Directory -Force -Path $backup | Out-Null

    if ([string]$job.mode -eq "source") {
        $names = @("main.py", "lan_sync.py", "updater.py", "storage_tools.py", "scam_intel.py")
        $fileIndex = 0
        foreach ($name in $names) {
            $fileIndex++
            $fileProgress = 15 + [Math]::Round(55 * $fileIndex / $names.Count)
            Update-UpdateWindow "Installing $name ($fileIndex of $($names.Count))..." $fileProgress
            $source = Join-Path $stage $name
            if (!(Test-Path -LiteralPath $source -PathType Leaf)) { throw "Staged update is missing $name" }
            $target = Join-Path $install $name
            if (Test-Path -LiteralPath $target -PathType Leaf) {
                Copy-Item -LiteralPath $target -Destination (Join-Path $backup $name) -Force
            }
            $temporary = $target + ".update-tmp"
            Copy-Item -LiteralPath $source -Destination $temporary -Force
            Move-Item -LiteralPath $temporary -Destination $target -Force
        }
    }
    elseif ([string]$job.mode -eq "frozen") {
        $source = Join-Path $stage "NetZeroMail.exe"
        if (!(Test-Path -LiteralPath $source -PathType Leaf)) { throw "Staged update does not contain NetZeroMail.exe" }
        $target = [string]$job.target_exe
        $temporary = $target + ".update-tmp"
        Update-UpdateWindow "Copying the new NetZero Mail executable..." 25
        Copy-Item -LiteralPath $source -Destination $temporary -Force
        if (Test-Path -LiteralPath $target -PathType Leaf) {
            Update-UpdateWindow "Saving the current executable for rollback..." 48
            $backupExe = Join-Path $backup ([IO.Path]::GetFileName($target))
            Copy-Item -LiteralPath $target -Destination $backupExe -Force
        }
        Update-UpdateWindow "Replacing NetZero Mail with the verified update..." 70
        Move-Item -LiteralPath $temporary -Destination $target -Force
    }
    else { throw "Unknown installation mode: $($job.mode)" }

    $installComplete = $true
    Update-UpdateWindow "The new application files are installed. Updating Windows shortcuts and version details..." 82
    Write-Log "Update $($job.version) installed and verified successfully."
    try {
        Update-UpdateWindow "Cleaning up older NetZero Mail installation entries..." 86
        Remove-OlderNetZeroInstalls
    } catch {
        Write-Log ("Older-install cleanup was skipped: " + $_.Exception.Message)
    }
    Update-UpdateWindow "Recording the installed version..." 91
    try {
        $statusFile = Join-Path $job.data_dir "updates\update-status.json"
        @{ version = [string]$job.version; installed = $true; installed_at = (Get-Date -Format o); restart = "pending" } |
            ConvertTo-Json | Set-Content -LiteralPath $statusFile -Encoding utf8
    } catch {}
    if ([bool]$job.restart) {
        Update-UpdateWindow "Starting the updated NetZero Mail application..." 95
        $target = [string]$job.restart_target
        # ConvertFrom-Json may return $null for an empty JSON array. Do not
        # pass an empty/null -ArgumentList to Start-Process: PowerShell rejects it.
        $startArgs = @()
        if ($null -ne $job.restart_args) {
            $startArgs = @($job.restart_args | Where-Object { $null -ne $_ -and [string]$_ -ne "" })
        }
        try {
            if (Test-Path -LiteralPath $target -PathType Leaf) {
                if ($startArgs.Count -gt 0) {
                    Start-Process -FilePath $target -ArgumentList $startArgs -WorkingDirectory $install -ErrorAction Stop | Out-Null
                } else {
                    Start-Process -FilePath $target -WorkingDirectory $install -ErrorAction Stop | Out-Null
                }
                Write-Log "Restarted NetZero Mail from $target."
                Update-UpdateWindow "The updated application was launched. NetZero Mail will confirm its version when it opens." 99
                try {
                    # Keep any startup-confirmation marker written by the new process.
                    $statusObject = Get-Content -LiteralPath $statusFile -Raw | ConvertFrom-Json
                    if ($null -eq $statusObject) { $statusObject = New-Object PSObject }
                    $statusObject | Add-Member -NotePropertyName version -NotePropertyValue ([string]$job.version) -Force
                    $statusObject | Add-Member -NotePropertyName installed -NotePropertyValue $true -Force
                    $statusObject | Add-Member -NotePropertyName installed_at -NotePropertyValue (Get-Date -Format o) -Force
                    $statusObject | Add-Member -NotePropertyName restart -NotePropertyValue "started" -Force
                    $statusObject | ConvertTo-Json | Set-Content -LiteralPath $statusFile -Encoding utf8
                } catch {}
            } else { throw "Restart target was not found: $target" }
        } catch {
            $script:UpdateFailed = $true
            Update-UpdateWindow ("Update installed, but the application could not restart: " + $_.Exception.Message) 0
            Write-Log ("ERROR: UPDATE INSTALLED, BUT RESTART FAILED: " + $_.Exception.ToString())
        }
    }
}
catch {
    $script:UpdateFailed = $true
    Update-UpdateWindow ("Update failed: " + $_.Exception.Message) 0
    Write-Log ("ERROR: " + $_.Exception.ToString())
    Write-Log ("UPDATE FAILED BEFORE INSTALL COMPLETED: " + $_.Exception.Message)
    if (!$installComplete -and $backup -and (Test-Path -LiteralPath $backup -PathType Container)) {
        try {
            if ([string]$job.mode -eq "source") {
                foreach ($name in @("main.py", "lan_sync.py", "updater.py", "storage_tools.py", "scam_intel.py")) {
                    $saved = Join-Path $backup $name
                    if (Test-Path -LiteralPath $saved -PathType Leaf) {
                        Copy-Item -LiteralPath $saved -Destination (Join-Path $job.install_dir $name) -Force
                    }
                }
            }
            elseif ([string]$job.mode -eq "frozen") {
                $savedExe = Join-Path $backup ([IO.Path]::GetFileName([string]$job.target_exe))
                if (Test-Path -LiteralPath $savedExe -PathType Leaf) {
                    Copy-Item -LiteralPath $savedExe -Destination ([string]$job.target_exe) -Force
                }
            }
            Write-Log "Rollback from failed file installation was attempted."
        } catch { Write-Log ("Rollback also failed: " + $_.Exception.Message) }
    }
}

if ($script:UpdateFailed) {
    Complete-UpdateWindow $false "The update failed. See the error details below and in apply.log."
} else {
    Complete-UpdateWindow $true "Update finished. The installation helper has completed."
}
Wait-ForUpdateWindowClose
'''


def _version_tuple(value: str) -> tuple[int, ...]:
    """Return numeric release components; suffixes are ignored for stable tags."""
    match = re.search(r"(\d+(?:\.\d+){1,3})", str(value or ""))
    if not match:
        raise ValueError(f"Invalid version string: {value!r}")
    return tuple(int(piece) for piece in match.group(1).split("."))


def _safe_asset_url(url: str) -> bool:
    if not isinstance(url, str):
        return False
    try:
        parsed = urlsplit(url)
        return parsed.scheme == "https" and parsed.hostname in {
            "github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com",
        }
    except Exception:
        return False


class GitHubUpdater:
    def __init__(
        self,
        current_version: str,
        data_dir: Path,
        install_dir: Path,
        frozen: bool = False,
        executable: Optional[Path] = None,
        on_result: Optional[Callable[[dict], None]] = None,
        on_progress: Optional[Callable[[dict], None]] = None,
    ):
        self.current_version = str(current_version)
        self.data_dir = Path(data_dir).resolve()
        self.install_dir = Path(install_dir).resolve()
        self.frozen = bool(frozen)
        self.executable = Path(executable).resolve() if executable else None
        self.on_result = on_result
        self.on_progress = on_progress
        self.updates_dir = self.data_dir / "updates"
        self.staged_root = self.updates_dir / "staged"
        self.log_file = self.updates_dir / "update.log"
        self.updates_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._checking = False
        self._last_result = self._existing_staged_result()

    @property
    def is_checking(self) -> bool:
        with self._lock:
            return self._checking

    @property
    def last_result(self) -> dict:
        return dict(self._last_result)

    @property
    def has_staged_update(self) -> bool:
        return bool(self._last_result.get("ready") and self._last_result.get("stage_dir"))

    def _log(self, message: str) -> None:
        try:
            self.updates_dir.mkdir(parents=True, exist_ok=True)
            with self.log_file.open("a", encoding="utf-8") as handle:
                from datetime import datetime, timezone
                handle.write(f"{datetime.now(timezone.utc).isoformat()} {message}\\n")
        except OSError:
            pass

    def _emit_progress(self, phase: str, status: str, percent=None, **details) -> None:
        callback = self.on_progress
        if callback is None:
            return
        value = {"phase": str(phase), "status": str(status), "percent": percent}
        value.update(details)
        if percent is not None:
            try:
                value["percent"] = max(0.0, min(100.0, float(percent)))
            except (TypeError, ValueError):
                value["percent"] = None
        try:
            callback(value)
        except Exception:
            pass

    @staticmethod
    def _request_bytes(
        url: str,
        max_bytes: int = MAX_UPDATE_BYTES,
        progress_callback: Optional[Callable[[dict], None]] = None,
        progress_phase: str = "download",
        progress_status: str = "Downloading update package...",
        progress_start: float = 0.0,
        progress_end: float = 100.0,
        expected_size: Optional[int] = None,
    ) -> bytes:
        """Download a bounded HTTPS asset in chunks and report real byte progress."""
        if not _safe_asset_url(url):
            raise ValueError("GitHub returned an unexpected update download URL.")
        request = urllib.request.Request(
            url,
            headers={
                "User-Agent": "NetZeroMail-Updater/1.8.0",
                "Accept": "application/octet-stream, application/vnd.github+json",
            },
        )
        chunks = []
        downloaded = 0
        with urllib.request.urlopen(request, timeout=45) as response:
            final_url = response.geturl()
            if not _safe_asset_url(final_url):
                raise ValueError("Update download redirected to an unexpected host.")
            total = 0
            try:
                total = int(response.headers.get("Content-Length") or 0)
            except (TypeError, ValueError, AttributeError):
                total = 0
            if total <= 0 and expected_size:
                try:
                    total = int(expected_size)
                except (TypeError, ValueError):
                    total = 0
            if total > max_bytes:
                raise ValueError("The update package is larger than the allowed download size.")

            if progress_callback:
                try:
                    progress_callback({
                        "phase": progress_phase,
                        "status": progress_status,
                        "percent": float(progress_start) if total > 0 else None,
                        "downloaded_bytes": 0,
                        "total_bytes": total,
                    })
                except Exception:
                    pass

            while True:
                chunk = response.read(64 * 1024)
                if not chunk:
                    break
                downloaded += len(chunk)
                if downloaded > max_bytes:
                    raise ValueError("The update package is larger than the allowed download size.")
                chunks.append(chunk)
                if progress_callback:
                    percent = None
                    if total > 0:
                        fraction = min(1.0, downloaded / total)
                        percent = float(progress_start) + (
                            float(progress_end) - float(progress_start)
                        ) * fraction
                    try:
                        progress_callback({
                            "phase": progress_phase,
                            "status": progress_status,
                            "percent": percent,
                            "downloaded_bytes": downloaded,
                            "total_bytes": total,
                        })
                    except Exception:
                        pass

        if progress_callback:
            try:
                progress_callback({
                    "phase": progress_phase,
                    "status": progress_status,
                    "percent": float(progress_end),
                    "downloaded_bytes": downloaded,
                    "total_bytes": total or downloaded,
                })
            except Exception:
                pass
        return b"".join(chunks)

    @staticmethod
    def _request_json(url: str) -> dict:
        request = urllib.request.Request(
            url,
            headers={
                "User-Agent": "NetZeroMail-Updater/1.8.0",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
            },
        )
        with urllib.request.urlopen(request, timeout=20) as response:
            if not response.geturl().startswith("https://api.github.com/"):
                raise ValueError("GitHub update metadata redirected unexpectedly.")
            data = response.read(2 * 1024 * 1024)
        value = json.loads(data.decode("utf-8"))
        if not isinstance(value, dict):
            raise ValueError("GitHub returned invalid release metadata.")
        return value

    def _existing_staged_result(self) -> dict:
        pending_file = self.updates_dir / "pending.json"
        try:
            pending = json.loads(pending_file.read_text(encoding="utf-8-sig"))
            stage_dir = Path(pending["stage_dir"]).resolve()
            if not stage_dir.is_relative_to(self.staged_root.resolve()):
                return {"ready": False, "status": "Staged update path is invalid."}
            if not stage_dir.is_dir() or not (stage_dir / "update.json").is_file():
                return {"ready": False, "status": "No update staged."}
            update_info = json.loads((stage_dir / "update.json").read_text(encoding="utf-8-sig"))
            version = str(update_info.get("version", ""))
            if _version_tuple(version) <= _version_tuple(self.current_version):
                return {"ready": False, "status": "No newer update staged."}
            if self.frozen and not (stage_dir / "NetZeroMail.exe").is_file():
                return {"ready": False, "status": "Staged update is missing the Windows executable."}
            return {
                "ready": True,
                "status": f"Update {version} is downloaded and ready to install.",
                "version": version,
                "stage_dir": str(stage_dir),
                "release_url": str(pending.get("release_url", "")),
            }
        except Exception:
            return {"ready": False, "status": "No update staged."}

    def check_async(self, force: bool = False) -> bool:
        with self._lock:
            if self._checking:
                return False
            self._checking = True
        thread = threading.Thread(
            target=self._check_worker,
            args=(bool(force),),
            daemon=True,
            name="NetZeroMail-GitHubUpdater",
        )
        thread.start()
        return True

    def _check_worker(self, force: bool) -> None:
        try:
            result = self._check_and_stage()
        except urllib.error.HTTPError as exc:
            result = {"ready": False, "status": f"GitHub update check failed (HTTP {exc.code}).", "error": str(exc)}
        except Exception as exc:
            result = {"ready": False, "status": f"Update check failed: {exc}", "error": str(exc)}
        finally:
            with self._lock:
                self._checking = False
        if result.get("ready"):
            self._emit_progress("ready", result.get("status", "Update download complete."), 100)
        elif result.get("error"):
            self._emit_progress("error", result.get("status", "Update check failed."), None)
        else:
            self._emit_progress("complete", result.get("status", "Update check complete."), 100)
        # A temporary network/API failure must not discard an already staged
        # and verified update. Keep it installable until the user applies it.
        prior = self._last_result
        if not result.get("ready") and prior.get("ready"):
            prior_stage = Path(str(prior.get("stage_dir", "")))
            if prior_stage.is_dir():
                check_status = result.get("status", "The latest check did not find a newer release.")
                preserved = dict(prior)
                preserved["last_check_status"] = check_status
                preserved["status"] = f"{prior.get('status', 'A verified update is staged.')} Latest check: {check_status}"
                result = preserved
        self._last_result = dict(result)
        self._log(result.get("status", "Update check finished."))
        if self.on_result:
            try:
                self.on_result(dict(result))
            except Exception:
                pass

    def _check_and_stage(self) -> dict:
        self._log("Checking GitHub for updates.")
        self._emit_progress("checking", "Checking GitHub for the latest stable release...", None)
        release = self._request_json(GITHUB_RELEASE_API)
        if release.get("draft") or release.get("prerelease"):
            return {"ready": False, "status": "No stable update is currently published."}

        tag = str(release.get("tag_name", "")).strip()
        tag_match = re.fullmatch(r"v?(\d+\.\d+\.\d+)", tag, flags=re.IGNORECASE)
        if not tag_match:
            raise RuntimeError("The latest stable release tag is not a valid three-part version.")
        latest_version = tag_match.group(1)
        if _version_tuple(latest_version) <= _version_tuple(self.current_version):
            status = f"NetZero Mail {self.current_version} is up to date."
            self._emit_progress("complete", status, 100)
            return {"ready": False, "status": status, "version": self.current_version}

        self._emit_progress("preparing", f"NetZero Mail {latest_version} is available. Preparing its download...", 2)

        assets = release.get("assets") or []
        by_name = {str(asset.get("name", "")): asset for asset in assets if isinstance(asset, dict)}
        update_asset = by_name.get(UPDATE_ASSET_NAME)
        checksum_asset = by_name.get(CHECKSUM_ASSET_NAME)
        if not update_asset or not checksum_asset:
            raise RuntimeError("The latest GitHub release is missing its update ZIP or SHA-256 file.")
        update_url = update_asset.get("browser_download_url")
        checksum_url = checksum_asset.get("browser_download_url")
        if not _safe_asset_url(update_url) or not _safe_asset_url(checksum_url):
            raise RuntimeError("GitHub supplied an invalid release asset URL.")

        def archive_progress(event):
            self._emit_progress(
                "downloading",
                f"Downloading NetZero Mail {latest_version} update...",
                event.get("percent"),
                downloaded_bytes=event.get("downloaded_bytes", 0),
                total_bytes=event.get("total_bytes", 0),
            )

        archive_bytes = self._request_bytes(
            update_url,
            progress_callback=archive_progress,
            progress_phase="downloading",
            progress_status=f"Downloading NetZero Mail {latest_version} update...",
            progress_start=3,
            progress_end=82,
            expected_size=update_asset.get("size"),
        )
        self._emit_progress("verifying", "Download finished. Downloading checksum and verifying file integrity...", 84)
        checksum_bytes = self._request_bytes(
            checksum_url,
            max_bytes=4096,
            progress_callback=lambda event: self._emit_progress(
                "verifying", "Verifying update package checksum...",
                event.get("percent"), downloaded_bytes=event.get("downloaded_bytes", 0),
                total_bytes=event.get("total_bytes", 0),
            ),
            progress_phase="verifying",
            progress_status="Verifying update package checksum...",
            progress_start=84,
            progress_end=86,
            expected_size=checksum_asset.get("size"),
        )
        checksum_text = checksum_bytes.decode("ascii", errors="strict").strip().split()[0].lower()
        actual_hash = hashlib.sha256(archive_bytes).hexdigest()
        if not re.fullmatch(r"[0-9a-f]{64}", checksum_text) or actual_hash != checksum_text:
            raise RuntimeError("The update ZIP failed SHA-256 verification and was not installed.")
        self._emit_progress("extracting", "Checksum verified. Preparing update files...", 88)

        temporary_zip = self.updates_dir / f"download-{latest_version}.zip.part"
        temporary_zip.write_bytes(archive_bytes)
        temp_stage = Path(tempfile.mkdtemp(prefix=f"staging-{latest_version}-", dir=self.updates_dir))
        try:
            with zipfile.ZipFile(temporary_zip, "r") as archive:
                if len(archive.infolist()) > 50:
                    raise RuntimeError("The update package contains too many files.")
                total_uncompressed = sum(info.file_size for info in archive.infolist() if not info.is_dir())
                if total_uncompressed > 180 * 1024 * 1024:
                    raise RuntimeError("The update package expands beyond the allowed size.")
                bad_member = archive.testzip()
                if bad_member:
                    raise RuntimeError(f"The update ZIP is damaged at {bad_member}.")
                names = set()
                extractable = [info for info in archive.infolist() if not info.is_dir()]
                for index, info in enumerate(extractable, start=1):
                    member = PurePosixPath(info.filename)
                    if member.is_absolute() or ".." in member.parts or len(member.parts) != 1:
                        raise RuntimeError("The update ZIP contains an unsafe file path.")
                    if member.name not in ALLOWED_FILES | {"update.json"}:
                        continue
                    names.add(member.name)
                    destination = temp_stage / member.name
                    with archive.open(info, "r") as source, destination.open("wb") as target:
                        shutil.copyfileobj(source, target)
                    self._emit_progress(
                        "extracting",
                        f"Preparing update files ({index} of {len(extractable)})...",
                        88 + (8.0 * index / max(1, len(extractable))),
                    )
                required = {"main.py", "lan_sync.py", "updater.py", "storage_tools.py", "scam_intel.py", "update.json"}
                if not required.issubset(names):
                    raise RuntimeError("The update package is missing required NetZero Mail files.")

            update_info = json.loads((temp_stage / "update.json").read_text(encoding="utf-8-sig"))
            if int(update_info.get("update_format", 0)) != 1:
                raise RuntimeError("The update package format is not supported by this app version.")
            package_version = str(update_info.get("version", ""))
            if _version_tuple(package_version) != _version_tuple(latest_version):
                raise RuntimeError("The update package version does not match its GitHub release tag.")
            source_text = (temp_stage / "main.py").read_text(encoding="utf-8-sig")
            source_match = re.search(r'APP_VERSION\s*=\s*"([^"]+)"', source_text)
            if not source_match or _version_tuple(source_match.group(1)) != _version_tuple(latest_version):
                raise RuntimeError("The update package's main.py version does not match its release tag; refusing a mismatched or older build.")
            if self.frozen and not (temp_stage / "NetZeroMail.exe").is_file():
                raise RuntimeError("This EXE installation needs a release package containing NetZeroMail.exe.")

            self.staged_root.mkdir(parents=True, exist_ok=True)
            final_stage = self.staged_root / latest_version
            if final_stage.exists():
                shutil.rmtree(final_stage, ignore_errors=True)
            os.replace(temp_stage, final_stage)
            pending = {
                "version": latest_version,
                "stage_dir": str(final_stage),
                "release_url": str(release.get("html_url", "")),
                "sha256": actual_hash,
            }
            pending_temp = self.updates_dir / "pending.json.tmp"
            pending_temp.write_text(json.dumps(pending, indent=2), encoding="utf-8")
            os.replace(pending_temp, self.updates_dir / "pending.json")
            status = f"NetZero Mail {latest_version} downloaded, verified, and ready to install."
            self._emit_progress("ready", status, 100)
            return {
                "ready": True,
                "status": status,
                "version": latest_version,
                "stage_dir": str(final_stage),
                "release_url": str(release.get("html_url", "")),
            }
        finally:
            try:
                temporary_zip.unlink(missing_ok=True)
            except OSError:
                pass
            if temp_stage.exists():
                shutil.rmtree(temp_stage, ignore_errors=True)

    def schedule_install(self, parent_pid: int, restart: bool = True) -> tuple[bool, str]:
        result = self._last_result
        if not result.get("ready"):
            return False, "There is no downloaded update to install."
        stage_dir = Path(str(result.get("stage_dir", ""))).resolve()
        if not stage_dir.is_dir():
            return False, "The staged update files could not be found."

        mode = "frozen" if self.frozen else "source"
        if self.frozen and (not self.executable or not (stage_dir / "NetZeroMail.exe").is_file()):
            return False, "The release does not contain an EXE update for this installation."
        if not self.frozen and not all((stage_dir / name).is_file() for name in ("main.py", "lan_sync.py", "updater.py", "storage_tools.py", "scam_intel.py")):
            return False, "The staged source update is incomplete."

        helper = self.updates_dir / "apply_update.ps1"
        helper.write_text(_APPLY_SCRIPT, encoding="utf-8")
        self._log(f"Preparing visible restart for update {result.get('version')}.")
        # Restart visibly after an update. The old --background argument hid
        # the newly installed app in the tray, making a successful update look
        # like the updater had simply closed NetZero Mail.
        restart_target = str(self.executable if self.frozen else Path(sys.executable).resolve())
        restart_args = [] if self.frozen else [str(self.install_dir / "main.py")]
        job = {
            "parent_pid": int(parent_pid),
            "mode": mode,
            "version": str(result.get("version", "")),
            "stage_dir": str(stage_dir),
            "install_dir": str(self.install_dir),
            "data_dir": str(self.data_dir),
            "target_exe": str(self.executable or ""),
            "restart": bool(restart),
            "restart_target": restart_target,
            "restart_args": restart_args,
        }
        job_file = self.updates_dir / f"apply-job-{os.getpid()}.json"
        job_file.write_text(json.dumps(job, indent=2), encoding="utf-8")
        powershell = shutil.which("powershell.exe") or shutil.which("powershell")
        if not powershell:
            return False, "PowerShell was not found; the downloaded update remains staged."
        # NetZero Mail requests UAC elevation at startup. This detached PowerShell
        # helper inherits the elevated parent token, including update file writes.
        creation_flags = 0
        if os.name == "nt":
            creation_flags = getattr(subprocess, "DETACHED_PROCESS", 0x00000008) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
        helper_console_log = self.updates_dir / "apply-helper-output.log"
        helper_ready_file = self.updates_dir / "apply-window-ready.json"
        helper_ready_file.unlink(missing_ok=True)
        try:
            # Keep the helper detached from the main app, but do not hide its
            # own Windows Forms status window. Capture PowerShell startup
            # output so policy/AV launch failures are diagnosable.
            with helper_console_log.open("ab") as helper_output:
                helper_process = subprocess.Popen(
                    [
                        powershell,
                        "-NoProfile",
                        "-NonInteractive",
                        "-STA",
                        "-ExecutionPolicy",
                        "RemoteSigned",
                        "-File",
                        str(helper),
                        "-JobFile",
                        str(job_file),
                    ],
                    cwd=str(self.install_dir),
                    stdin=subprocess.DEVNULL,
                    stdout=helper_output,
                    stderr=subprocess.STDOUT,
                    close_fds=True,
                    creationflags=creation_flags,
                )

            # Do not close NetZero Mail until the helper confirms that its
            # visible status window is actually open. This also detects a
            # PowerShell startup failure or a security-software block.
            ready_payload = None
            for _attempt in range(30):
                if helper_ready_file.is_file():
                    try:
                        ready_payload = json.loads(helper_ready_file.read_text(encoding="utf-8-sig"))
                    except (OSError, ValueError):
                        ready_payload = None
                    if ready_payload is not None:
                        break
                if helper_process.poll() is not None:
                    break
                time.sleep(0.2)

            if not ready_payload or not ready_payload.get("window_available"):
                startup_output = ""
                try:
                    startup_output = helper_console_log.read_text(encoding="utf-8", errors="replace")[-4000:].strip()
                except OSError:
                    pass
                if helper_process.poll() is None:
                    try:
                        helper_process.terminate()
                        helper_process.wait(timeout=2)
                    except (OSError, subprocess.TimeoutExpired):
                        pass
                if ready_payload and not ready_payload.get("window_available"):
                    detail = "PowerShell started, but the Windows installer status window could not be created."
                elif helper_process.poll() is not None:
                    detail = f"Update helper exited before opening its status window (code {helper_process.returncode})."
                else:
                    detail = "The update helper did not confirm that its status window opened within 6 seconds."
                if startup_output:
                    detail += f" PowerShell output: {startup_output}"
                raise RuntimeError(detail)

            self._log(
                f"Started visible update helper PID {helper_process.pid} for version "
                f"{result.get('version')}; its status window confirmed ready."
            )
            return True, (
                f"Update {result.get('version')} is queued. The installer status window is open "
                "and will show progress and any errors after NetZero Mail closes."
            )
        except Exception as exc:
            self._log(f"Could not start update helper: {exc}")
            return False, (
                f"Could not start the update installer: {exc}. "
                "Check apply-helper-output.log and your antivirus Protection History "
                "for a blocked PowerShell process. Do not turn off antivirus protection."
            )
