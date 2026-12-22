# NetZero Mail

NetZero Mail is a Windows desktop POP3/SMTP client with local mail storage and encrypted LAN synchronization.

## Version 1.8.0: background updates

The app now checks the public GitHub Releases feed for stable updates every six hours. It downloads a release package in a background thread, verifies the package SHA-256 checksum, validates the ZIP contents, and stages the files under `%APPDATA%\NetZeroMail\updates`.

Updates do not overwrite the mailbox data directory. Existing email, contacts, account settings, saved credentials, and LAN pairing keys remain in `%APPDATA%\NetZeroMail` and are not part of the release package. When an update is staged, choose **Updates → Install Update** to restart and install it. If you do not install immediately, the staged update is installed the next time you fully exit NetZero Mail. Closing the main window only minimizes to the tray; use the tray menu's **Exit** action to install a staged update.

The installer helper waits for the app to exit, saves a backup of the prior source files or executable, installs only the expected application files, and restarts NetZero Mail. Update logs are written to `%APPDATA%\NetZeroMail\updates\update.log` and `apply.log`.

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
6. GitHub Actions builds the Windows EXE and publishes `NetZeroMail_Update.zip` plus its SHA-256 file. Watch the Actions page linked by the script.
7. When the workflow completes, open NetZero Mail and choose **Updates → Check Now**.

The GitHub connector available to this session can manage files and existing repositories but does not offer a create-new-repository operation, so the included GitHub CLI script performs that one-time repository creation under the connected account.

### Publishing future versions

Update `APP_VERSION` in `main.py`, commit the changes, create a new version tag, and push it:

```powershell
git add .
git commit -m "NetZero Mail update"
git tag -a v1.8.1 -m "NetZero Mail v1.8.1"
git push origin main
git push origin v1.8.1
```

The tag-triggered Windows workflow compiles `NetZeroMail.exe`, creates the update ZIP containing the executable and Python source files, calculates its SHA-256 checksum, and publishes the GitHub release. Keep the tag version and `APP_VERSION` equal.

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
