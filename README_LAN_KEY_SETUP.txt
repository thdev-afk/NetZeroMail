NetZero Mail 1.7.1 - Solo POP3 Fallback + Independent LAN Key
================================================

WHAT CHANGED
------------
LAN encryption no longer uses the NetZero email address or NetZero password.
Each sync group uses:
  * a randomly generated 128-bit group ID; and
  * a randomly generated 256-bit AES-256-GCM key.

The pairing data is stored locally in lan_sync_key.dpapi, protected using
Windows DPAPI for the current Windows user. That DPAPI file is NOT portable
between computers. Use the setup code in the app to transfer the pairing data.

CONNECT TWO COMPUTERS
---------------------
1. Install this 1.7.1 version on both computers and close older instances.
2. Open NetZero Mail on the first computer and sign in to the mailbox.
3. Open LAN Settings and click "Copy setup code".
4. On the second computer, open NetZero Mail and sign in to the same mailbox.
5. Open LAN Settings, click "Import setup code", paste the code, and import it.
6. In LAN Diagnostics, confirm both computers show the same LAN protocol (6)
   and the same 8-character Sync group value.
7. Allow NetZeroMail through Windows Defender Firewall on Private networks
   for TCP 49751 and UDP 49752, as in the previous release.

The setup code is a secret: anyone who obtains it can join that LAN sync group.
Only share it with trusted computers. Do not post it publicly or send it to
support. The email password is not part of the setup code.

IMPORTANT VERSION NOTES
----------------------
* Use version 1.7.1 on all computers for consistent solo-downloader behavior.
  Version 1.7.0 uses the same protocol 6 pairing keys and can communicate, but
  it does not include the solo fallback behavior. Version 1.6.7 uses protocol
  5 and account-derived keys, so it cannot communicate with protocol 6.
* Use the same mailbox on each computer. The LAN key itself is independent of
  the mailbox account.
* Generate new key creates a new sync group. Every other computer must then
  import the new setup code. Keep the old setup code somewhere safe until the
  other computers have been updated, if you may need to return to it.
* Do not enable LAN sync on public Wi-Fi. Use it only on a trusted private LAN.
* After the initial discovery period, a computer with no discovered paired
  clients temporarily becomes the solo POP3 downloader. It keeps advertising
  itself and looking for peers. When a valid paired beacon appears, solo POP3
  pauses until authenticated TCP sync and the normal membership/election
  process finish. If an announced peer cannot authenticate or peer membership
  does not converge, POP3 remains paused rather than starting another downloader.
* Version 1.7.1 does not change LAN protocol 6 or your existing pairing key.
  You do not need to generate a new setup code or re-import the key.

INSTALLING THE SOURCE UPDATE
----------------------------
Replace the existing main.py and lan_sync.py with the two files in this ZIP.
Keep the rest of your current NetZero Mail project files and data folders.
Install/retain the cryptography package in the Python environment used by the
app. If you normally run from source, restart the app with your usual command.
If you normally use a PyInstaller EXE, rebuild the EXE from the updated source
using your existing build configuration; this ZIP is a source update, not an
installer or prebuilt EXE.

The update does not delete your email, contacts, or existing account password
file. On first launch, if no LAN pairing key is present, the app creates a new
random key. Existing 1.7.0 pairing keys are retained by this update.


VERSION 1.8.0 UPDATE NOTE
-------------------------
NetZero Mail 1.8.0 adds a GitHub Releases background updater. It checks the
public stable release feed every six hours, downloads updates in a worker
thread, verifies the ZIP SHA-256 sidecar, and stages files outside the mail
data folder. Use the Updates button to check now or install a staged update.
The updater supports Python-source installs and release-built Windows EXEs.
See README.md for the one-time GitHub publishing steps.
