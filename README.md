# NetZero Mail

NetZero Mail is a Windows desktop POP3/SMTP client with local mail storage and encrypted LAN synchronization.

## Windows security permissions and compatibility

NetZero Mail requests administrator permission through the normal Windows UAC prompt when it starts. Microsoft Defender's on-demand command-line scanner requires an elevated process; the background updater downloads and its separate installation helper run within that same approved elevated session. The installer itself remains a per-user install and does not need administrator permission to copy the program into the user's profile. Declining UAC closes the application. Running an email client with administrator privileges increases the impact a software vulnerability could have, so approve the prompt only for a copy of NetZero Mail you trust.

The Defender scanner lookup supports Windows 10 and Windows 11 and checks the installed Defender platform-version directory plus the usual native and 32-bit program locations. Windows 10 and Windows 11 both report NT major version 10; Windows 10 requires build 10240 or newer for this compatibility check. Microsoft ended general Windows 10 support on October 14, 2025; use an eligible Extended Security Updates or LTSC edition, or move to a supported Windows version, to keep receiving operating-system security fixes.

## Scam detection and Scam Review

Incoming messages are checked against a locally cached copy of the Phishing.Database active phishing-domain list. NetZero verifies the feed using its published SHA-256 checksum before replacing the cache. A match against that maintained public list automatically moves the message to **Scam Review** and blocks opening a matching link from the preview. Scam Review has its own folder in encrypted LAN sync; moving and restoring a message there does not discard the email.

NetZero also checks message links and simple warning patterns, such as a displayed link name that differs from its actual destination, urgent requests for account/payment information, internationalized lookalike domains, and a Reply-To domain that differs from the sender. These patterns are warnings, not proof. A clean or unflagged message is never guaranteed safe.

The **Report Scam** button opens a GitHub report for the user to review and submit. Only normalized website domains are included; message bodies, subjects, sender/recipient email addresses, attachment names and files are not uploaded. Reports become **unverified community warnings** in the public threat_intel/community_reports.json feed, so every NetZero Mail installation can use them regardless of its NetZero email account or LAN pairing. One user report does not automatically block a domain or move every message; it displays a caution until the domain is independently present in the maintained public feed. A GitHub account is required to submit a report, and GitHub displays the issue reporter on the issue page.

## Automatic attachment antivirus checks

When NetZero Mail receives an email with attachments, it quietly queues a background custom scan of a temporary local copy using Microsoft Defender Antivirus when its command-line scanner is available. The scan allows Defender's normal remediation; if Defender removes or changes the staged file, NetZero records the attachment as blocked rather than clean. A successful scan is called clean only when the staged file remains unchanged. Detections and scan errors are not treated as clean; inconclusive results include the scanner's reported reason in the email preview and are retried after a short cooldown. Temporary copies are kept isolated in the local quarantine when possible, and NetZero blocks the normal Save Attachments action for a matching reported detection. Existing received emails without a current verdict, including older inconclusive results, are checked again in the background.

Scan verdicts, attachment names, content fingerprints, and concise status details are saved with the email metadata and synced to paired computers through the existing encrypted LAN sync. A fingerprint ensures that a verdict is only reused for the same attachment contents. PC-specific quarantine paths and separate scan copies are never sent to other computers. The actual email and its attachments continue to use the existing encrypted mailbox sync.

Attachment contents are not uploaded to a scanning website or sent to NetZero Mail's developer. NetZero Mail can request an on-demand scan from Microsoft Defender; Windows does not provide one universal on-demand API for every third-party antivirus product. If Defender's scanner is unavailable, NetZero Mail marks the attachment **unverified** rather than claiming it is safe. Windows or your installed antivirus may still perform its normal real-time check when a file is written. Keep real-time protection enabled. A clean result is not a guarantee that a file is harmless.

## Storage monitoring and cleanup

NetZero Mail checks the free space on the drive containing its program and the drive containing its mail data every five minutes. When space becomes low, it first tries to reclaim space from regenerable email-render caches, abandoned updater downloads and staging folders, older update rollback copies (while retaining the newest rollback copy), and oversized application logs. The **Storage** button shows the current drive-space report and lets you run the same safe cleanup manually. The app also continues its separate idle email-compression pass.

Storage cleanup never deletes stored email, drafts, contacts, account settings, saved credentials, LAN pairing information, or exported attachments. If available space remains low after safe cleanup, NetZero Mail reports that additional space must be freed in Windows or by moving other files.

## Version 1.8.0: background updates

The app now checks the public GitHub Releases feed for stable updates every six hours. It downloads a release package in a background thread, verifies the package SHA-256 checksum, validates the ZIP contents, and stages the files under `%APPDATA%\NetZeroMail\updates`.

Updates do not overwrite the mailbox data directory. Existing email, contacts, account settings, saved credentials, and LAN pairing keys remain in `%APPDATA%\NetZeroMail` and are not part of the release package. When an update is staged, choose **Updates → Install Update** to restart and install it. If you do not install immediately, the staged update is installed the next time you fully exit NetZero Mail. Closing the main window only minimizes to the tray; use the tray menu's **Exit** action to install a staged update.

The installer helper waits for the app to exit, saves a backup of the prior source files or executable, installs only the expected application files, and restarts NetZero Mail. During installation it opens a separate Windows status window with live stages, progress, and error details; the window stays open until closed. The helper is no longer launched with a hidden-window setting. PowerShell startup output is captured separately in `%APPDATA%\NetZeroMail\updates\apply-helper-output.log`; installation progress and errors are recorded in `apply.log`. In EXE installations, the updater uses the canonical executable path recorded by setup, redirects stale shortcuts to that copy, removes older per-user NetZero Mail installations when possible, and updates the Installed Apps version entry. Mailbox data and settings are never part of this cleanup. If the status window does not appear, inspect the helper output log and your antivirus Protection History; do not disable protection or add broad exclusions.

## GitHub repository and first release

The updater is configured for:

- Repository: <https://github.com/thdev-afk/NetZeroMail>
- Release feed: `https://api.github.com/repos/thdev-afk/NetZeroMail/releases/latest`

A public repository is used so every installation can retrieve release metadata and assets without embedding a GitHub personal access token in the email client. The app does not need a GitHub login.

### One-time publishing setup

1. Install [Git for Windows](https://git-scm.com/download/win) and [GitHub CLI](https://cli.github.com/).
2. Extract this project ZIP into its own folder.
3. Open PowerShell in that folder.
4. Double-click `Create_GitHub_Repository.bat`, or run the PowerShell script directly:

   ```powershell
   .\publish_to_github.ps1
   ```

5. Sign in to GitHub in the browser if prompted. The script creates the public `thdev-afk/NetZeroMail` repository, pushes the source, and pushes the `v1.8.0` release tag.
6. GitHub Actions builds the Windows EXE, the manual installer `NetZeroMail-Setup.exe`, and the verified updater ZIP. The release includes SHA-256 checksum files for the installer and updater package. Watch the Actions page linked by the script.
7. When the workflow completes, open the GitHub **Releases** page. Download `NetZeroMail-Setup.exe` for a normal manual installation, or use NetZero Mail → **Updates → Check Now** for the in-app update path.

The GitHub connector available to this session can manage files and existing repositories but does not offer a create-new-repository operation, so the included GitHub CLI script performs that one-time repository creation under the connected account.

### Manual Windows installation

Every GitHub release includes [`NetZeroMail-Setup.exe`](https://github.com/thdev-afk/NetZeroMail/releases/latest/download/NetZeroMail-Setup.exe) and its `NetZeroMail-Setup.exe.sha256` checksum. Download and run the setup file to install NetZero Mail without Python or a separate dependency setup. The installer is per-user by default (no administrator account required), installs under `%LOCALAPPDATA%\Programs\NetZero Mail`, adds a Start Menu shortcut, and offers an optional desktop shortcut. You can choose another install folder.

The installer displays a data-preservation information page, detects the app's existing Windows mutex before install or uninstall, and avoids force-closing the running app. It uses a separate mutex to prevent two setup processes from running together. It only manages program files and shortcuts. It does not delete, move, or replace `%APPDATA%\NetZeroMail`, which holds mail, contacts, account settings, saved credentials, LAN pairing information, and update state. Uninstalling the application also leaves that data folder intact. During an upgrade it also checks for duplicate older per-user NetZero Mail uninstall entries, quietly removes obsolete installs when possible, and records the current executable path so old shortcuts forward to the current version.

### Publishing future versions

Update `APP_VERSION` in `main.py`, commit the changes, create a new version tag, and push it:

```powershell
git add .
git commit -m "NetZero Mail update"
git tag -a v1.8.1 -m "NetZero Mail v1.8.1"
git push origin main
git push origin v1.8.1
```

The tag-triggered Windows workflow compiles `NetZeroMail.exe`, builds `NetZeroMail-Setup.exe` with Inno Setup, creates the verified update ZIP, calculates SHA-256 checksums, and publishes all assets to the GitHub release. The manual installer defaults to a per-user installation under `%LOCALAPPDATA%\Programs\NetZero Mail`, adds a Start Menu shortcut, offers an optional desktop shortcut, and does not delete or overwrite the separate mailbox and settings data under `%APPDATA%\NetZeroMail`. Keep the tag version and `APP_VERSION` equal.

## Keyboard shortcuts

- **Ctrl+N** — Compose a new email.
- **Ctrl+F** — Focus the current-folder search box.
- **Ctrl+R** — Check mail now.
- **Ctrl+1** — Inbox; **Ctrl+2** — Outbox; **Ctrl+3** — Sent; **Ctrl+4** — Deleted; **Ctrl+5** — Saved Archive.
- **Delete** — Delete the selected email.
- **Escape** — Clear all email checkboxes.

Mailbox buttons show total message counts and unread counts when applicable.

## Development

Python 3.12 is used for the Windows release build. Install dependencies and run from source:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python main.py
```

Run checks:

```powershell
python -m py_compile main.py lan_sync.py updater.py
python -m unittest discover -s tests -v
```

## Security notes

- The updater uses HTTPS GitHub release metadata and assets.
- The downloaded archive is checked against the release's SHA-256 sidecar before extraction.
- The archive is constrained to the expected application file names and a maximum uncompressed size.
- No mailbox password, DPAPI credential file, LAN setup code, or local mail data is uploaded to GitHub.
- Do not commit local data or secrets. `.gitignore` excludes common app-data and credential files.
- The public repository is the trust root for application releases. Protect the GitHub account with strong account security and review changes before publishing them.
