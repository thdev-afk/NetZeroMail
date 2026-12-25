import os
import sys
import re
import html
import base64
import mimetypes
import webbrowser
import subprocess
import tempfile
from html.parser import HTMLParser
from urllib.parse import urlsplit
import json
import gzip
import uuid
import secrets
import hashlib
import shutil
import poplib
import smtplib
import threading
import time
import ctypes
import ctypes.wintypes
import tkinter as tk
from pathlib import Path
from datetime import datetime, timedelta, timezone
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.header import decode_header, make_header
from email.utils import parsedate_to_datetime, make_msgid
from tkinter import ttk, messagebox, filedialog
from storage_tools import cleanup_safe_storage, format_bytes, get_storage_report

try:
    from scam_intel import ThreatIntel, build_report_issue_url
except Exception as _scam_intel_import_error:
    ThreatIntel = None
    build_report_issue_url = None
    _SCAM_INTEL_IMPORT_ERROR = str(_scam_intel_import_error)
else:
    _SCAM_INTEL_IMPORT_ERROR = ""

try:
    from tkinterweb import HtmlFrame
except Exception:
    HtmlFrame = None

try:
    import pystray
except Exception:
    pystray = None

try:
    from PIL import Image, ImageDraw
except Exception:
    Image = None
    ImageDraw = None


APP_NAME = "NetZero Mail"
APP_VERSION = "1.8.28"
UPDATE_CHECK_INTERVAL_MS = 6 * 60 * 60 * 1000
SHUTDOWN_EVENT_NAME = r"Local\NetZeroMail_1_6_Shutdown"
POP_SERVER = "pop.netzero.com"
POP_PORT = 995
SMTP_SERVER = "smtp.netzero.com"
SMTP_PORT = 465
CHECK_INTERVAL_MS = 5 * 60 * 1000
IDLE_COMPRESSION_DELAY_SECONDS = 120
OUTBOX_POLL_INTERVAL_MS = 20 * 1000
OUTBOX_RETRY_BASE_SECONDS = 60
OUTBOX_RETRY_MAX_SECONDS = 30 * 60
COMPRESSION_CHECK_INTERVAL_MS = 30 * 1000
STORAGE_CHECK_INTERVAL_MS = 5 * 60 * 1000
STORAGE_AUTO_CLEAN_COOLDOWN_SECONDS = 30 * 60
RETENTION_DAYS = 30

APPDATA = Path(os.environ.get("APPDATA", Path.home()))
BASE = APPDATA / "NetZeroMail"
INBOX = BASE / "emails" / "inbox"
SENT = BASE / "emails" / "sent"
OUTBOX = BASE / "emails" / "outbox"
TRASH = BASE / "emails" / "trash"
SAVED = BASE / "emails" / "saved"
SCAM = BASE / "emails" / "scam"
DRAFTS = BASE / "drafts"
RENDER_CACHE = BASE / "render_cache"
QUARANTINE = BASE / "quarantine"
CONFIG_FILE = BASE / "config.json"
IDS_FILE = BASE / "message_ids.json"
CONTACTS_FILE = BASE / "contacts.json"
LAN_STATE_FILE = BASE / "lan_state.json"
PASSWORD_FILE = BASE / "credentials.dpapi"
LAN_SYNC_KEY_FILE = BASE / "lan_sync_key.dpapi"
LOG_DIR = BASE / "logs"
CONNECTION_LOG = LOG_DIR / "connection.log"

# Protect JSON read/modify/write operations shared by the UI, POP3 worker,
# compose window, and idle storage worker.
STORAGE_LOCK = threading.RLock()

for folder in (INBOX, SENT, OUTBOX, TRASH, SAVED, SCAM, DRAFTS, RENDER_CACHE, QUARANTINE):
    folder.mkdir(parents=True, exist_ok=True)

try:
    SCAM_INTEL = ThreatIntel(BASE / "security") if ThreatIntel is not None else None
except Exception as _scam_intel_start_error:
    SCAM_INTEL = None
    _SCAM_INTEL_IMPORT_ERROR = str(_scam_intel_start_error)

if not CONTACTS_FILE.exists():
    CONTACTS_FILE.write_text('{"contacts": {}, "tombstones": {}}', encoding="utf-8")

try:
    from lan_sync import LanSyncManager, LanSyncError, lan_standalone_pop_allowed
except Exception as _lan_import_error:
    LanSyncManager = None
    LanSyncError = RuntimeError
    lan_standalone_pop_allowed = lambda enabled, ready: not bool(enabled)
    _LAN_IMPORT_ERROR_TEXT = str(_lan_import_error)
else:
    _LAN_IMPORT_ERROR_TEXT = ""

try:
    from updater import GitHubUpdater
except Exception as _updater_import_error:
    GitHubUpdater = None
    _UPDATER_IMPORT_ERROR_TEXT = str(_updater_import_error)
else:
    _UPDATER_IMPORT_ERROR_TEXT = ""


# ----------------------------------------------------------------------
# Windows DPAPI password storage. The encrypted file is tied to the
# current Windows user profile and cannot be read as plain text.
# ----------------------------------------------------------------------

class DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", ctypes.wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_byte)),
    ]


def _make_blob(data: bytes):
    buffer = ctypes.create_string_buffer(data)
    blob = DATA_BLOB(
        len(data),
        ctypes.cast(buffer, ctypes.POINTER(ctypes.c_byte))
    )
    return blob, buffer


def dpapi_encrypt(data: bytes) -> bytes:
    if os.name != "nt":
        raise RuntimeError("Windows DPAPI is available only on Windows.")

    source, keepalive = _make_blob(data)
    output = DATA_BLOB()
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(DATA_BLOB), ctypes.c_wchar_p,
        ctypes.POINTER(DATA_BLOB), ctypes.c_void_p, ctypes.c_void_p,
        ctypes.wintypes.DWORD, ctypes.POINTER(DATA_BLOB),
    ]
    crypt32.CryptProtectData.restype = ctypes.wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    ok = crypt32.CryptProtectData(
        ctypes.byref(source),
        "NetZero Mail credentials",
        None,
        None,
        None,
        1,  # CRYPTPROTECT_UI_FORBIDDEN
        ctypes.byref(output),
    )
    if not ok:
        raise ctypes.WinError()

    try:
        return ctypes.string_at(output.pbData, output.cbData)
    finally:
        kernel32.LocalFree(output.pbData)


def dpapi_decrypt(data: bytes) -> bytes:
    if os.name != "nt":
        raise RuntimeError("Windows DPAPI is available only on Windows.")

    source, keepalive = _make_blob(data)
    output = DATA_BLOB()
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(DATA_BLOB), ctypes.POINTER(ctypes.c_wchar_p),
        ctypes.POINTER(DATA_BLOB), ctypes.c_void_p, ctypes.c_void_p,
        ctypes.wintypes.DWORD, ctypes.POINTER(DATA_BLOB),
    ]
    crypt32.CryptUnprotectData.restype = ctypes.wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    ok = crypt32.CryptUnprotectData(
        ctypes.byref(source),
        None,
        None,
        None,
        None,
        1,  # CRYPTPROTECT_UI_FORBIDDEN
        ctypes.byref(output),
    )
    if not ok:
        raise ctypes.WinError()

    try:
        return ctypes.string_at(output.pbData, output.cbData)
    finally:
        kernel32.LocalFree(output.pbData)


def save_password(password: str):
    encrypted = dpapi_encrypt(password.encode("utf-8"))
    PASSWORD_FILE.parent.mkdir(parents=True, exist_ok=True)
    temp = PASSWORD_FILE.with_suffix(".tmp")
    temp.write_bytes(encrypted)
    os.replace(temp, PASSWORD_FILE)


def load_password():
    if not PASSWORD_FILE.exists():
        return None
    return dpapi_decrypt(PASSWORD_FILE.read_bytes()).decode("utf-8")


def clear_password():
    try:
        PASSWORD_FILE.unlink(missing_ok=True)
    except OSError:
        pass


def get_registered_install_executable():
    """Find the current installed EXE, preferring the installer's canonical path."""
    if os.name != "nt":
        return None
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\NetZeroMail") as key:
            value, _ = winreg.QueryValueEx(key, "ExecutablePath")
        candidate = Path(str(value)).expanduser()
        if candidate.is_file():
            return candidate.resolve()
    except Exception:
        pass

    # Older installs did not record a canonical path. Fall back to their
    # Windows uninstall registrations and select the highest installed version.
    try:
        import winreg
        uninstall_root = r"Software\Microsoft\Windows\CurrentVersion\Uninstall"
        candidates = []
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, uninstall_root) as root:
            count = winreg.QueryInfoKey(root)[0]
            for index in range(count):
                try:
                    subkey_name = winreg.EnumKey(root, index)
                    with winreg.OpenKey(root, subkey_name) as entry:
                        display_name = winreg.QueryValueEx(entry, "DisplayName")[0]
                        publisher = winreg.QueryValueEx(entry, "Publisher")[0]
                        if str(display_name).casefold() != APP_NAME.casefold():
                            continue
                        if str(publisher).casefold() != "thdev-afk":
                            continue
                        display_icon = ""
                        install_location = ""
                        display_version = ""
                        try:
                            display_icon = str(winreg.QueryValueEx(entry, "DisplayIcon")[0])
                        except OSError:
                            pass
                        try:
                            install_location = str(winreg.QueryValueEx(entry, "InstallLocation")[0])
                        except OSError:
                            pass
                        try:
                            display_version = str(winreg.QueryValueEx(entry, "DisplayVersion")[0])
                        except OSError:
                            pass

                    exe_text = display_icon.split(",", 1)[0].strip().strip('"')
                    candidate = Path(exe_text).expanduser() if exe_text else Path()
                    if not candidate.is_file() and install_location:
                        candidate = Path(install_location).expanduser() / "NetZeroMail.exe"
                    if not candidate.is_file():
                        continue
                    match = re.search(r"(\d+(?:\.\d+){1,3})", display_version)
                    version = tuple(int(part) for part in match.group(1).split(".")) if match else (0,)
                    candidates.append((version, str(candidate.resolve())))
                except (OSError, ValueError, TypeError):
                    continue
        if candidates:
            return Path(max(candidates, key=lambda item: (item[0], item[1]))[1])
    except Exception:
        pass
    return None


def redirect_legacy_install_launch():
    """Redirect an old shortcut/auto-start EXE to the installer's current EXE."""
    if os.name != "nt" or not bool(getattr(sys, "frozen", False)):
        return False
    registered = get_registered_install_executable()
    if registered is None:
        return False
    try:
        current = Path(sys.executable).resolve()
        if os.path.normcase(str(current)) == os.path.normcase(str(registered)):
            return False
        subprocess.Popen(
            [str(registered), *sys.argv[1:]],
            cwd=str(registered.parent),
            close_fds=True,
        )
        return True
    except (OSError, ValueError):
        return False


# ----------------------------------------------------------------------
# Independent LAN pairing key. This is unrelated to the email/password.
# The secret is encrypted at rest with Windows DPAPI and shared only through
# the user's deliberate setup-code copy/import action.
# ----------------------------------------------------------------------

def _valid_lan_pair(pair):
    if not isinstance(pair, dict):
        return False
    group_id = str(pair.get("group_id", "")).lower()
    key_hex = str(pair.get("key", "")).lower()
    return bool(re.fullmatch(r"[0-9a-f]{32}", group_id) and re.fullmatch(r"[0-9a-f]{64}", key_hex))


def save_lan_sync_pair(pair):
    if not _valid_lan_pair(pair):
        raise ValueError("Invalid LAN sync pairing data.")
    payload = json.dumps({
        "format": 1,
        "group_id": str(pair["group_id"]).lower(),
        "key": str(pair["key"]).lower(),
    }, separators=(",", ":")).encode("utf-8")
    encrypted = dpapi_encrypt(payload)
    LAN_SYNC_KEY_FILE.parent.mkdir(parents=True, exist_ok=True)
    temp = LAN_SYNC_KEY_FILE.with_suffix(".tmp")
    try:
        temp.write_bytes(encrypted)
        os.replace(temp, LAN_SYNC_KEY_FILE)
    finally:
        temp.unlink(missing_ok=True)


def load_lan_sync_pair(create_if_missing=True):
    if LAN_SYNC_KEY_FILE.exists():
        try:
            payload = dpapi_decrypt(LAN_SYNC_KEY_FILE.read_bytes())
            pair = json.loads(payload.decode("utf-8"))
            if pair.get("format") != 1 or not _valid_lan_pair(pair):
                raise ValueError("Unexpected pairing-key format.")
            return {"group_id": pair["group_id"].lower(), "key": pair["key"].lower()}
        except Exception as exc:
            raise RuntimeError(
                "The saved LAN sync key could not be opened by this Windows user. "
                "Do not delete it until you have another PC's setup code. Details: " + str(exc)
            ) from exc
    if not create_if_missing:
        return None
    pair = {"group_id": secrets.token_hex(16), "key": secrets.token_hex(32)}
    save_lan_sync_pair(pair)
    return pair


def make_lan_setup_code(pair):
    if not _valid_lan_pair(pair):
        raise ValueError("Invalid LAN sync pairing data.")
    body = f"NZM6:{pair['group_id'].lower()}:{pair['key'].lower()}"
    check = hashlib.sha256(body.encode("ascii")).hexdigest()[:10].upper()
    return body + ":" + check


def parse_lan_setup_code(code):
    parts = str(code or "").strip().upper().split(":")
    if len(parts) != 4 or parts[0] != "NZM6":
        raise ValueError("This is not a NetZero Mail protocol 6 LAN setup code.")
    group_id, key_hex, check = parts[1].lower(), parts[2].lower(), parts[3]
    pair = {"group_id": group_id, "key": key_hex}
    if not _valid_lan_pair(pair):
        raise ValueError("The setup code is incomplete or has an invalid format.")
    body = f"NZM6:{group_id}:{key_hex}"
    expected = hashlib.sha256(body.encode("ascii")).hexdigest()[:10].upper()
    if check != expected:
        raise ValueError("The setup code check failed. Copy it again from the other PC.")
    return pair


# ----------------------------------------------------------------------
# JSON and message helpers
# ----------------------------------------------------------------------

def read_json(path: Path, default):
    """Read primary JSON, falling back to the last known-good backup."""
    with STORAGE_LOCK:
        backup = path.with_name(path.name + ".bak")
        for candidate in (path, backup):
            if not candidate.exists():
                continue
            try:
                with candidate.open("r", encoding="utf-8") as f:
                    value = json.load(f)
                if candidate == backup and not path.exists():
                    # Restore an absent primary file from the known-good backup.
                    try:
                        shutil.copy2(backup, path)
                    except OSError:
                        pass
                return value
            except (OSError, json.JSONDecodeError, UnicodeDecodeError):
                continue
        return default


def write_json(path: Path, data):
    """Atomically write JSON and retain a backup of the prior valid copy."""
    with STORAGE_LOCK:
        path.parent.mkdir(parents=True, exist_ok=True)
        token = f"{os.getpid()}.{threading.get_ident()}.{uuid.uuid4().hex}"
        temp = path.with_name(path.name + f".{token}.tmp")
        backup = path.with_name(path.name + ".bak")
        backup_temp = path.with_name(path.name + f".{token}.bak.tmp")
        try:
            with temp.open("w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, ensure_ascii=False)
                f.flush()
                os.fsync(f.fileno())

            # Preserve only a parseable previous file as the backup.
            if path.is_file():
                try:
                    with path.open("r", encoding="utf-8") as previous:
                        json.load(previous)
                    shutil.copy2(path, backup_temp)
                    os.replace(backup_temp, backup)
                except (OSError, json.JSONDecodeError, UnicodeDecodeError):
                    pass

            os.replace(temp, path)
        finally:
            for leftover in (temp, backup_temp):
                try:
                    leftover.unlink(missing_ok=True)
                except OSError:
                    pass


def decode_header_text(value):
    if not value:
        return ""
    try:
        return str(make_header(decode_header(str(value))))
    except Exception:
        return str(value)


def uidl_key(uidl: str) -> str:
    import hashlib
    return hashlib.sha256(uidl.encode("utf-8", errors="replace")).hexdigest()


def message_path(uidl: str, folder: Path) -> Path:
    return folder / (uidl_key(uidl) + ".eml.gz")


def save_compressed_message(raw: bytes, path: Path):
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(path.suffix + ".tmp")
    with gzip.open(temp, "wb", compresslevel=6) as f:
        f.write(raw)
    os.replace(temp, path)


def load_compressed_message(path: Path):
    with gzip.open(path, "rb") as f:
        return BytesParser(policy=policy.default).parsebytes(f.read())


def optimize_compressed_message(path: Path):
    """Recompress one stored .eml.gz at gzip level 9 using a temporary file.

    Existing messages are already gzip-compressed when downloaded. This idle
    pass tries a denser representation without ever replacing the original
    unless the new file is smaller and fully written.
    """
    if not path.is_file() or path.name.endswith('.tmp'):
        return False, 0, 0

    old_size = path.stat().st_size
    temp_path = path.with_name(path.name + '.compact.tmp')

    try:
        with gzip.open(path, 'rb') as source, temp_path.open('wb') as raw_target:
            with gzip.GzipFile(
                filename='', mode='wb', fileobj=raw_target,
                compresslevel=9, mtime=0
            ) as target:
                shutil.copyfileobj(source, target, length=1024 * 1024)

        new_size = temp_path.stat().st_size
        if new_size < old_size:
            os.replace(temp_path, path)
            return True, old_size, new_size

        temp_path.unlink(missing_ok=True)
        return True, old_size, old_size
    except Exception:
        try:
            temp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def get_email_date(msg):
    try:
        dt = parsedate_to_datetime(msg.get("Date", ""))
        if dt is None:
            raise ValueError("No date")
        return dt.strftime("%Y-%m-%d %H:%M")
    except Exception:
        return "Unknown date"




class EmailHTMLTextExtractor(HTMLParser):
    """Extract readable message text for fallback when rich rendering is unavailable."""
    HIDDEN = {"script", "style", "title", "head", "noscript", "iframe", "object"}
    BLOCKS = {
        "address", "article", "blockquote", "br", "dd", "div", "dl", "dt",
        "h1", "h2", "h3", "h4", "h5", "h6", "hr", "li", "ol", "p",
        "section", "table", "tr", "ul"
    }
    VOID = {"br", "hr", "img", "meta", "link", "base", "input", "source", "col", "wbr"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.hidden_stack = []
        self.parts = []

    def handle_starttag(self, tag, attrs):
        tag = tag.lower()
        if tag in self.HIDDEN:
            if tag not in self.VOID:
                self.hidden_stack.append(tag)
            return
        if not self.hidden_stack and tag in self.BLOCKS:
            self.parts.append("\n")
        if not self.hidden_stack and tag == "img":
            alt = dict(attrs).get("alt")
            if alt:
                self.parts.append(f" [{alt}] ")

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag.lower() not in self.VOID:
            self.handle_endtag(tag)

    def handle_endtag(self, tag):
        tag = tag.lower()
        if tag in self.hidden_stack:
            for index in range(len(self.hidden_stack) - 1, -1, -1):
                if self.hidden_stack[index] == tag:
                    del self.hidden_stack[index:]
                    break
            return
        if not self.hidden_stack and tag in self.BLOCKS:
            self.parts.append("\n")

    def handle_data(self, data):
        if not self.hidden_stack:
            self.parts.append(data)

    def text(self):
        value = "".join(self.parts)
        value = re.sub(r"[\t\r\f\v ]+", " ", value)
        value = re.sub(r" *\n *", "\n", value)
        value = re.sub(r"\n{3,}", "\n\n", value)
        return value.strip()


def html_email_to_text(source: str) -> str:
    extractor = EmailHTMLTextExtractor()
    try:
        extractor.feed(str(source)[:2_000_000])
        extractor.close()
        return extractor.text()
    except Exception:
        # Last-resort plain-text fallback; never return an empty body silently.
        text = re.sub(r"(?is)<(script|style|head|title).*?>.*?</\1>", "", str(source))
        text = re.sub(r"(?i)<br\s*/?>", "\n", text)
        text = re.sub(r"(?i)</(p|div|tr|h[1-6]|li)\s*>", "\n", text)
        return html.unescape(re.sub(r"<[^>]+>", " ", text)).strip()


def get_message_body(msg):
    plain_parts = []
    html_parts = []

    parts = msg.walk() if msg.is_multipart() else [msg]
    for part in parts:
        if part.get_content_disposition() == "attachment":
            continue
        content_type = part.get_content_type()
        if content_type not in ("text/plain", "text/html"):
            continue
        try:
            content = part.get_content()
        except Exception:
            continue
        if content_type == "text/plain":
            plain_parts.append(str(content))
        else:
            html_parts.append(str(content))

    if plain_parts:
        return "\n\n".join(plain_parts)
    if html_parts:
        text = "\n\n".join(html_parts)
        readable = html_email_to_text(text)
        return readable or "(This HTML email has no extractable text. Try the formatted reader or load its images.)"
    return "(No readable message body)"


def get_attachments(msg):
    items = []
    for part in msg.walk() if msg.is_multipart() else []:
        if part.get_content_disposition() == "attachment" or part.get_filename():
            items.append((decode_header_text(part.get_filename() or "attachment"), part))
    return items


# ----------------------------------------------------------------------
# Safe HTML email rendering. Active content, forms, embedded objects,
# scripts, remote stylesheets, and remote images are blocked by default.
# Inline images referenced by Content-ID are extracted as local PNG files.
# ----------------------------------------------------------------------

ALLOWED_HTML_TAGS = {
    # Common email markup and layout tags. Unknown wrapper tags are ignored,
    # but their safe child content is still displayed.
    "div", "span", "p", "br", "hr", "b", "strong",
    "i", "em", "u", "s", "strike", "small", "big", "sub", "sup",
    "blockquote", "pre", "code", "ul", "ol", "li", "dl", "dt", "dd",
    "table", "caption", "colgroup", "col", "thead", "tbody", "tfoot",
    "tr", "td", "th", "h1", "h2", "h3", "h4", "h5", "h6",
    "a", "img", "center", "font", "section", "article", "header",
    "footer", "main", "figure", "figcaption", "address", "abbr",
    "cite", "del", "ins", "mark", "time", "wbr"
}
VOID_HTML_TAGS = {"br", "hr", "img", "col", "wbr"}
BLOCKED_HTML_TAGS = {
    "script", "iframe", "frame", "frameset", "object", "embed", "form",
    "input", "button", "textarea", "select", "option", "applet", "svg",
    "math", "video", "audio", "source", "link", "meta", "base", "title"
}
# These blocked HTML elements are void elements: they have no closing tag.
# Pushing them onto blocked_stack would hide every part of the email after
# a normal <meta>, <link>, or <input> element. This was the main blank-email bug.
BLOCKED_VOID_HTML_TAGS = {
    "meta", "link", "base", "input", "source", "track", "area",
    "param", "wbr", "col"
}
DANGEROUS_EXTENSIONS = {
    ".exe", ".com", ".scr", ".bat", ".cmd", ".ps1", ".psm1", ".vbs",
    ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".msi", ".msp",
    ".dll", ".sys", ".reg", ".lnk", ".iso", ".img", ".jar", ".cpl",
    ".ocx", ".pif", ".application", ".appref-ms", ".py", ".pyw", ".sh",
    ".desktop", ".appx", ".msix", ".scf", ".url", ".website", ".html",
    ".htm", ".xhtml", ".svg", ".mht", ".mhtml"
}
MACRO_EXTENSIONS = {".docm", ".xlsm", ".pptm", ".dotm", ".xltm", ".potm"}
SAFE_INTERMEDIATE_EXTENSIONS = {
    ".pdf", ".jpg", ".jpeg", ".png", ".gif", ".txt", ".doc", ".docx",
    ".xls", ".xlsx", ".ppt", ".pptx", ".zip", ".rar", ".7z", ".html",
    ".htm", ".svg", ".mht", ".mhtml"
}
EICAR_MARKER = (
    b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
)


def safe_attachment_name(name: str) -> str:
    """Strip path components and Windows-invalid/control characters."""
    name = str(name or "attachment").replace("\\", "/").split("/")[-1]
    name = re.sub(r"[<>:\"/\\|?*\x00-\x1f]", "_", name).strip(" .")
    return name[:180] or "attachment"


def attachment_payload(part) -> bytes:
    try:
        return part.get_payload(decode=True) or b""
    except Exception:
        return b""


def inspect_attachment(filename: str, part):
    """Return (risk_level, warnings). Heuristics only; not a full antivirus."""
    name = safe_attachment_name(filename)
    lower = name.lower()
    suffixes = [suffix.lower() for suffix in Path(lower).suffixes]
    final_ext = suffixes[-1] if suffixes else ""
    content_type = (part.get_content_type() or "application/octet-stream").lower()
    payload = attachment_payload(part)
    warnings = []
    risk = "normal"

    if len(payload) > 50 * 1024 * 1024:
        warnings.append("Large attachment (over 50 MB).")
        risk = "warning"

    if len(suffixes) >= 2 and final_ext in DANGEROUS_EXTENSIONS and suffixes[-2] in SAFE_INTERMEDIATE_EXTENSIONS:
        warnings.append(
            f"Double extension detected ({suffixes[-2]}{final_ext}): this may disguise an executable file."
        )
        risk = "high"
    elif final_ext in DANGEROUS_EXTENSIONS:
        warnings.append(f"Potentially executable or active file type: {final_ext}")
        risk = "high"

    if final_ext in MACRO_EXTENSIONS:
        warnings.append("Office file type can contain macros.")
        risk = "high" if risk != "critical" else risk

    if EICAR_MARKER in payload:
        warnings.append("Known antivirus test signature detected (EICAR). Do not save or open this attachment.")
        risk = "critical"

    # Check a few reliable file signatures. Unknown types are not treated as clean.
    signatures = {
        ".pdf": (b"%PDF-",),
        ".png": (b"\x89PNG\r\n\x1a\n",),
        ".jpg": (b"\xff\xd8\xff",),
        ".jpeg": (b"\xff\xd8\xff",),
        ".gif": (b"GIF87a", b"GIF89a"),
        ".zip": (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"),
        ".exe": (b"MZ",),
        ".dll": (b"MZ",),
    }
    expected_signatures = signatures.get(final_ext)
    if expected_signatures and payload and not any(payload.startswith(sig) for sig in expected_signatures):
        warnings.append("File contents do not match the extension's expected file signature.")
        if risk != "critical":
            risk = "high"

    guessed_type, _encoding = mimetypes.guess_type(name)
    if guessed_type and content_type not in (guessed_type, "application/octet-stream"):
        # Avoid flagging common generic MIME types as mismatches.
        if not (guessed_type.startswith("text/") and content_type.startswith("text/")):
            warnings.append(f"Filename type ({guessed_type}) differs from the email MIME type ({content_type}).")
            if risk == "normal":
                risk = "warning"

    return risk, warnings


def is_supported_windows_security_platform(version=None):
    """Windows 10 and 11 report NT major version 10; build 10240 is Windows 10 RTM."""
    if os.name != "nt":
        return False
    try:
        version = version or sys.getwindowsversion()
        return int(version.major) == 10 and int(version.build) >= 10240
    except Exception:
        return False


def is_process_elevated():
    if os.name != "nt":
        return True
    try:
        shell32 = ctypes.windll.shell32
        shell32.IsUserAnAdmin.argtypes = []
        shell32.IsUserAnAdmin.restype = ctypes.wintypes.BOOL
        return bool(shell32.IsUserAnAdmin())
    except Exception:
        return False


def ensure_admin_or_relaunch():
    """Restart this app under the interactive UAC consent prompt when needed."""
    if os.name != "nt" or is_process_elevated():
        return True
    if not is_supported_windows_security_platform():
        try:
            user32 = ctypes.windll.user32
            user32.MessageBoxW.argtypes = [
                ctypes.wintypes.HWND, ctypes.wintypes.LPCWSTR,
                ctypes.wintypes.LPCWSTR, ctypes.wintypes.UINT,
            ]
            user32.MessageBoxW.restype = ctypes.c_int
            user32.MessageBoxW(
                None,
                "NetZero Mail's enhanced security features require Windows 10 or Windows 11.",
                APP_NAME,
                0x10,
            )
        except Exception:
            pass
        return False

    if bool(getattr(sys, "frozen", False)):
        executable = str(Path(sys.executable).resolve())
        arguments = list(sys.argv[1:])
    else:
        executable = str(Path(sys.executable).resolve())
        arguments = [str(Path(__file__).resolve()), *sys.argv[1:]]
    parameters = subprocess.list2cmdline(arguments)
    try:
        shell32 = ctypes.windll.shell32
        shell32.ShellExecuteW.argtypes = [
            ctypes.wintypes.HWND, ctypes.wintypes.LPCWSTR,
            ctypes.wintypes.LPCWSTR, ctypes.wintypes.LPCWSTR,
            ctypes.wintypes.LPCWSTR, ctypes.c_int,
        ]
        shell32.ShellExecuteW.restype = ctypes.c_void_p
        result = shell32.ShellExecuteW(
            None, "runas", executable, parameters, str(Path.cwd()), 1
        )
        result_code = int(result or 0)
        if result_code > 32:
            # The elevated replacement process owns the UI, Defender scans,
            # updater downloads, and its PowerShell installer helper.
            return False
        if result_code == 5:
            detail = "Windows denied the administrator request. Approve the UAC prompt to use Defender's on-demand scanner."
        elif result_code == 1223:
            detail = "The administrator request was cancelled."
        else:
            detail = f"Windows could not start the elevated application (ShellExecute code {result_code})."
    except Exception as exc:
        detail = f"Could not request administrator permission: {exc}"
    try:
        user32 = ctypes.windll.user32
        user32.MessageBoxW.argtypes = [
            ctypes.wintypes.HWND, ctypes.wintypes.LPCWSTR,
            ctypes.wintypes.LPCWSTR, ctypes.wintypes.UINT,
        ]
        user32.MessageBoxW.restype = ctypes.c_int
        user32.MessageBoxW(None, detail, APP_NAME, 0x10)
    except Exception:
        pass
    return False


def find_defender_cli():
    """Find the newest installed Microsoft Defender command-line scanner."""
    if os.name != "nt":
        return None

    program_data = Path(os.environ.get("ProgramData", r"C:\ProgramData"))
    platform_dir = program_data / "Microsoft" / "Windows Defender" / "Platform"
    if not is_supported_windows_security_platform():
        return None
    candidates = list(platform_dir.glob("*/MpCmdRun.exe"))

    # Compare platform version numbers numerically. Lexical sorting can select
    # an older engine when version components have different digit lengths.
    def version_key(path):
        return tuple(int(value) for value in re.findall(r"\d+", path.parent.name))

    candidates.sort(key=version_key, reverse=True)
    program_files = Path(
        os.environ.get("ProgramW6432")
        or os.environ.get("ProgramFiles")
        or r"C:\Program Files"
    )
    candidates.append(program_files / "Windows Defender" / "MpCmdRun.exe")
    program_files_x86 = os.environ.get("ProgramFiles(x86)")
    if program_files_x86:
        candidates.append(Path(program_files_x86) / "Windows Defender" / "MpCmdRun.exe")

    seen = set()
    for candidate in candidates:
        key = os.path.normcase(str(candidate))
        if key in seen:
            continue
        seen.add(key)
        if candidate.is_file():
            return candidate
    return None


def _defender_output_indicates_detection(output):
    """Recognize common Defender output variants without treating errors as clean."""
    text = re.sub(r"[\r\n\t]+", " ", str(output or "")).casefold()
    count_match = re.search(
        r"\b(?:threats?|malware|viruses?)(?:\s*\(s\))?\s+found\s*[:=]?\s*(\d+)\b",
        text,
    )
    if count_match:
        return int(count_match.group(1)) > 0

    no_threat_report = any(marker in text for marker in (
        "zero threats", "no threats", "no threat found", "no threats found",
        "zero malware", "no malware", "no malware found",
        "zero viruses", "no viruses", "no virus found", "no viruses found",
    ))
    if no_threat_report:
        return False

    patterns = (
        r"\b(?:threat|malware|virus)(?:s|\s*\(s\))?\s+(?:found|detected|identified)\b",
        r"\b(?:found|detected|identified)\s+\d+\s+(?:threat|malware|virus)",
        r"\b(?:infected|malicious)\s+(?:file|object|item)\b",
        r"\b(?:threat|malware|virus)\s+(?:name|id)\s*:",
    )
    return any(re.search(pattern, text) for pattern in patterns)


def _file_sha256(path):
    try:
        digest = hashlib.sha256()
        with Path(path).open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return None


def scan_file_with_defender(path: Path, timeout_seconds=180):
    """Return (status, detail): clean, flagged, unavailable, or error."""
    path = Path(path)
    scanner = find_defender_cli()
    if scanner is None:
        return "unavailable", "Microsoft Defender command-line scanner was not found."

    # Real-time protection may intercept a file as it is written. A missing
    # staged copy must never be interpreted as a clean scan.
    before_hash = _file_sha256(path)
    if before_hash is None:
        return "flagged", "The local antivirus removed or isolated the temporary attachment before the on-demand scan began."

    try:
        result = subprocess.run(
            [str(scanner), "-Scan", "-ScanType", "3", "-File", str(path)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_seconds,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            cwd=str(scanner.parent),
        )
    except subprocess.TimeoutExpired:
        return "error", "Microsoft Defender custom scan timed out before it could report a result."
    except OSError as exc:
        return "error", f"Could not start Microsoft Defender: {exc}"

    output = ((result.stdout or "") + "\n" + (result.stderr or "")).strip()
    after_hash = _file_sha256(path)

    # Microsoft's documented exit code 0 includes either no detection or a
    # detection that Defender successfully remediated. Remediation is enabled
    # here, so compare the staged file before/after to distinguish those cases.
    if after_hash is None or after_hash != before_hash:
        detail = "Microsoft Defender removed or changed the staged file while remediating a detection."
        if output:
            detail += " Defender output: " + output
        return "flagged", detail[:700]

    if result.returncode == 0:
        return "clean", output or "Microsoft Defender custom scan completed with no reported detection."

    # Microsoft's exit code 2 can mean a detection OR a scanning error. Only
    # classify it as a detection when Defender's output actually reports one.
    if result.returncode == 2 and _defender_output_indicates_detection(output):
        return "flagged", output or "Microsoft Defender reported a detection."

    if result.returncode == 2:
        detail = output or "Microsoft Defender returned exit code 2 (a scan error or a detection that was not remediated)."
        return "error", detail[:700]

    detail = output or f"Microsoft Defender returned exit code {result.returncode}."
    return "error", detail[:700]


def attachment_set_fingerprint(msg) -> str:
    """Hash attachment names and contents so old LAN verdicts cannot bless changed files."""
    entries = []
    for filename, part in get_attachments(msg):
        safe_name = safe_attachment_name(filename).casefold()
        payload = attachment_payload(part)
        entries.append((safe_name, hashlib.sha256(payload).hexdigest()))
    entries.sort()
    digest = hashlib.sha256()
    for name, content_hash in entries:
        digest.update(name.encode("utf-8", errors="replace"))
        digest.update(b"\\0")
        digest.update(content_hash.encode("ascii"))
        digest.update(b"\\n")
    return digest.hexdigest() if entries else ""


def sanitize_attachment_scan_record(record: dict) -> dict:
    """Keep only portable verdict metadata; never sync a local filesystem path."""
    if not isinstance(record, dict):
        return {"status": "pending", "items": []}
    allowed_statuses = {"pending", "scanning", "clean", "flagged", "inconclusive", "unavailable", "none"}
    status = str(record.get("status", "pending")).lower()
    if status not in allowed_statuses:
        status = "inconclusive"
    fingerprint = str(record.get("attachment_set_sha256", ""))
    if fingerprint and not re.fullmatch(r"[0-9a-f]{64}", fingerprint):
        fingerprint = ""
    result = {
        "status": status,
        "scanner": str(record.get("scanner", "Microsoft Defender Antivirus"))[:100],
        "checked_at": str(record.get("checked_at", ""))[:80],
        "started_at": str(record.get("started_at", ""))[:80],
        "attachment_set_sha256": fingerprint,
        "items": [],
    }
    raw_items = record.get("items", [])
    for item in (raw_items[:100] if isinstance(raw_items, list) else []):
        if not isinstance(item, dict):
            continue
        item_status = str(item.get("status", "inconclusive")).lower()
        if item_status not in {"clean", "flagged", "inconclusive", "unavailable"}:
            item_status = "inconclusive"
        item_hash = str(item.get("sha256", ""))
        if item_hash and not re.fullmatch(r"[0-9a-f]{64}", item_hash):
            item_hash = ""
        warnings = item.get("warnings", [])
        result["items"].append({
            "name": safe_attachment_name(item.get("name", "attachment")),
            "status": item_status,
            "sha256": item_hash,
            "detail": str(item.get("detail", ""))[:700],
            "warnings": [str(value)[:240] for value in warnings[:12]] if isinstance(warnings, list) else [],
        })
    if record.get("detail"):
        result["detail"] = str(record.get("detail"))[:700]
    return result


def scan_attachment_with_defender(filename: str, part):
    """Scan a temporary local copy with Defender; do not upload it to a scanning website."""
    safe_name = safe_attachment_name(filename)
    payload = attachment_payload(part)
    content_hash = hashlib.sha256(payload).hexdigest() if payload else ""
    risk, warnings = inspect_attachment(safe_name, part)

    if not payload:
        return {
            "name": safe_name, "status": "inconclusive",
            "detail": "The attachment payload was empty or could not be decoded.",
            "sha256": content_hash, "warnings": warnings,
        }
    if risk == "critical":
        return {
            "name": safe_name, "status": "flagged",
            "detail": "A known antivirus test signature was detected by NetZero Mail's local safety check.",
            "sha256": content_hash, "warnings": warnings,
        }

    QUARANTINE.mkdir(parents=True, exist_ok=True)
    stage = QUARANTINE / ("incoming_scan_" + uuid.uuid4().hex + "_" + safe_name[:90])
    try:
        stage.write_bytes(payload)
        scan_status, detail = scan_file_with_defender(stage)

        if scan_status in ("flagged", "error"):
            # A detection or an incomplete scan is never treated as clean.
            # Keep the staged bytes isolated locally for review; only the verdict
            # metadata (not this path or file) is sent to LAN peers.
            blocked = QUARANTINE / ("blocked_" + uuid.uuid4().hex + "_" + safe_name[:90] + ".blocked")
            try:
                if stage.exists():
                    os.replace(stage, blocked)
            except OSError:
                try:
                    stage.unlink(missing_ok=True)
                except OSError:
                    pass
            status = "flagged" if scan_status == "flagged" else "inconclusive"
            return {
                "name": safe_name, "status": status,
                "detail": str(detail or "The local antivirus scan did not complete.")[:700],
                "sha256": content_hash, "warnings": warnings,
            }

        try:
            stage.unlink(missing_ok=True)
        except OSError:
            pass

        return {
            "name": safe_name,
            "status": "unavailable" if scan_status == "unavailable" else "clean",
            "detail": str(detail or "")[:700],
            "sha256": content_hash, "warnings": warnings,
        }
    except Exception as exc:
        try:
            if stage.exists():
                blocked = QUARANTINE / ("blocked_" + uuid.uuid4().hex + "_" + safe_name[:90] + ".blocked")
                os.replace(stage, blocked)
        except OSError:
            try:
                stage.unlink(missing_ok=True)
            except OSError:
                pass
        return {
            "name": safe_name, "status": "inconclusive",
            "detail": f"Could not complete local antivirus scan: {exc}"[:700],
            "sha256": content_hash, "warnings": warnings,
        }


def scan_message_attachments_with_defender(msg):
    """Return portable per-attachment scan metadata for the encrypted LAN mailbox sync."""
    attachments = get_attachments(msg)
    fingerprint = attachment_set_fingerprint(msg)
    items = [scan_attachment_with_defender(name, part) for name, part in attachments]
    statuses = [item.get("status") for item in items]
    if not items:
        overall = "none"
    elif "flagged" in statuses:
        overall = "flagged"
    elif "inconclusive" in statuses:
        overall = "inconclusive"
    elif "unavailable" in statuses:
        overall = "unavailable"
    else:
        overall = "clean"
    return sanitize_attachment_scan_record({
        "status": overall,
        "scanner": "Microsoft Defender Antivirus",
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "attachment_set_sha256": fingerprint,
        "items": items,
    })


def sanitize_inline_css(value: str) -> str:
    """Keep basic presentation styles while removing resource/script-capable CSS."""
    allowed = {
        "color", "background-color", "font-family", "font-size", "font-weight",
        "font-style", "text-align", "text-decoration", "border", "border-color",
        "border-width", "border-style", "padding", "padding-left", "padding-right",
        "padding-top", "padding-bottom", "margin", "margin-left", "margin-right",
        "margin-top", "margin-bottom", "width", "max-width", "height", "vertical-align",
        "white-space", "line-height", "display", "min-width", "min-height",
        "max-height", "border-collapse", "border-spacing", "table-layout",
        "word-break", "overflow-wrap", "list-style-type", "direction"
    }
    safe = []
    for declaration in str(value).split(";"):
        if ":" not in declaration:
            continue
        prop, val = declaration.split(":", 1)
        prop, val = prop.strip().lower(), val.strip()
        lowered = val.lower()
        if prop not in allowed or not val or len(val) > 180:
            continue
        if any(token in lowered for token in ("url(", "expression", "javascript:", "@import", "behavior", "-moz-binding")):
            continue
        safe.append(f"{prop}: {val}")
    return "; ".join(safe)


def sanitize_email_stylesheet(css_text: str) -> str:
    """Keep simple local styling only; reject imports, fonts, and URL loads."""
    css_text = re.sub(r"/\*.*?\*/", "", str(css_text), flags=re.S)
    safe_rules = []
    for selector, declarations in re.findall(r"([^{}]+)\{([^{}]*)\}", css_text):
        selector = selector.strip()
        if not selector or selector.startswith("@") or len(selector) > 240:
            continue
        if re.search(r"[^a-zA-Z0-9_#.\-:* >+~(),\[\]=\"']", selector):
            continue
        if any(token in selector.lower() for token in ("script", "iframe", "object")):
            continue
        safe_declarations = sanitize_inline_css(declarations)
        if safe_declarations:
            safe_rules.append(f"{selector} {{{safe_declarations}}}")
    return "\n".join(safe_rules)


class SafeEmailHTMLParser(HTMLParser):
    def __init__(self, cid_images, allow_remote_images=False, render_dir=None):
        super().__init__(convert_charrefs=True)
        self.cid_images = cid_images
        self.allow_remote_images = allow_remote_images
        self.render_dir = Path(render_dir) if render_dir else None
        self.data_image_index = 0
        self.output = []
        self.blocked_stack = []
        self.in_style = False
        self.style_buffer = []

    def _save_data_image(self, src):
        if Image is None or self.render_dir is None or len(src) > 12 * 1024 * 1024:
            return None
        match = re.fullmatch(
            r"data:image/(png|jpeg|jpg|gif|webp);base64,([A-Za-z0-9+/=\s]+)",
            src,
            flags=re.I,
        )
        if not match:
            return None
        try:
            payload = base64.b64decode(re.sub(r"\s+", "", match.group(2)), validate=True)
            if not payload or len(payload) > 8 * 1024 * 1024:
                return None
            from io import BytesIO
            with Image.open(BytesIO(payload)) as image:
                image.verify()
            with Image.open(BytesIO(payload)) as image:
                if image.width < 1 or image.height < 1 or image.width * image.height > 20_000_000:
                    return None
                image = image.convert("RGBA")
                self.render_dir.mkdir(parents=True, exist_ok=True)
                self.data_image_index += 1
                target = self.render_dir / f"embedded_{self.data_image_index:03d}.png"
                image.save(target, format="PNG", optimize=True)
                return target.resolve().as_uri()
        except Exception:
            return None

    def handle_starttag(self, tag, attrs):
        tag = tag.lower()
        attrs = dict(attrs)
        if tag == "style":
            self.in_style = True
            self.style_buffer = []
            return
        if tag in BLOCKED_HTML_TAGS:
            # Void elements never have end tags. Ignore them without entering
            # blocked mode, otherwise standard email <meta>/<link> tags can
            # suppress the entire body of the message.
            if tag not in BLOCKED_VOID_HTML_TAGS:
                self.blocked_stack.append(tag)
            return
        if self.blocked_stack or tag not in ALLOWED_HTML_TAGS:
            return

        clean_attrs = []
        if tag == "img":
            src = str(attrs.get("src", "")).strip()
            safe_src = None
            if src.lower().startswith("cid:"):
                key = src[4:].strip().strip("<>").lower()
                safe_src = self.cid_images.get(key)
            elif src.lower().startswith("data:image/"):
                safe_src = self._save_data_image(src)
            elif self.allow_remote_images:
                parsed = urlsplit(src)
                if parsed.scheme in ("http", "https") and parsed.netloc:
                    safe_src = src
            if not safe_src:
                alt = html.escape(str(attrs.get("alt", "Image blocked")))
                self.output.append(f'<span>[Image blocked: {alt}]</span>')
                return
            clean_attrs.append(("src", safe_src))
            if attrs.get("alt"):
                clean_attrs.append(("alt", str(attrs["alt"])[:300]))
            for dimension in ("width", "height"):
                if str(attrs.get(dimension, "")).isdigit():
                    clean_attrs.append((dimension, str(min(2000, int(attrs[dimension])))))
        elif tag == "a":
            href = str(attrs.get("href", "")).strip()
            parsed = urlsplit(href)
            if parsed.scheme in ("http", "https", "mailto"):
                clean_attrs.append(("href", href))
        else:
            for attr in ("colspan", "rowspan", "align", "valign", "title", "color", "size", "face", "class", "id", "bgcolor", "border", "cellpadding", "cellspacing", "width", "height", "dir", "lang", "scope", "nowrap"):
                if attrs.get(attr) is not None:
                    value = str(attrs[attr])[:200]
                    if attr in ("colspan", "rowspan", "border", "cellpadding", "cellspacing", "width", "height") and not re.fullmatch(r"[0-9]{1,5}%?", value):
                        continue
                    if attr in ("align", "valign", "dir", "scope") and not re.fullmatch(r"[A-Za-z-]{1,30}", value):
                        continue
                    if attr in ("class", "id") and not re.fullmatch(r"[A-Za-z0-9_ -]{1,120}", value):
                        continue
                    clean_attrs.append((attr, value))
            style = sanitize_inline_css(attrs.get("style", ""))
            if style:
                clean_attrs.append(("style", style))

        rendered = "".join(
            f' {name}="{html.escape(value, quote=True)}"'
            for name, value in clean_attrs
        )
        self.output.append(f"<{tag}{rendered}>")

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag.lower() not in VOID_HTML_TAGS:
            self.handle_endtag(tag)

    def handle_endtag(self, tag):
        tag = tag.lower()
        if tag == "style":
            cleaned_css = sanitize_email_stylesheet("".join(self.style_buffer))
            if cleaned_css:
                self.output.append("<style>" + cleaned_css + "</style>")
            self.in_style = False
            self.style_buffer = []
            return
        if tag in BLOCKED_HTML_TAGS:
            if tag in BLOCKED_VOID_HTML_TAGS:
                return
            for index in range(len(self.blocked_stack) - 1, -1, -1):
                if self.blocked_stack[index] == tag:
                    del self.blocked_stack[index:]
                    break
            return
        if self.blocked_stack or tag not in ALLOWED_HTML_TAGS or tag in VOID_HTML_TAGS:
            return
        self.output.append(f"</{tag}>")

    def handle_data(self, data):
        if self.in_style:
            self.style_buffer.append(data)
        elif not self.blocked_stack:
            self.output.append(html.escape(data))

    def get_html(self):
        return "".join(self.output)


def extract_html_and_plain(msg):
    html_parts = []
    plain_parts = []
    parts = msg.walk() if msg.is_multipart() else [msg]
    for part in parts:
        if part.get_content_disposition() == "attachment":
            continue
        kind = part.get_content_type()
        if kind not in ("text/html", "text/plain"):
            continue
        try:
            value = part.get_content()
        except Exception:
            continue
        if kind == "text/html":
            html_parts.append(str(value))
        else:
            plain_parts.append(str(value))
    return "\n".join(html_parts), "\n\n".join(plain_parts)


def extract_inline_images(msg, render_dir: Path):
    """Extract only raster inline images with a Content-ID, validating via Pillow."""
    result = {}
    if Image is None:
        return result
    render_dir.mkdir(parents=True, exist_ok=True)
    index = 0
    for part in msg.walk() if msg.is_multipart() else []:
        content_id = str(part.get("Content-ID", "")).strip().strip("<>").lower()
        if not content_id or not part.get_content_type().startswith("image/"):
            continue
        payload = attachment_payload(part)
        if not payload or len(payload) > 20 * 1024 * 1024:
            continue
        try:
            from io import BytesIO
            with Image.open(BytesIO(payload)) as img:
                img.verify()
            with Image.open(BytesIO(payload)) as img:
                if img.width < 1 or img.height < 1 or img.width * img.height > 20_000_000:
                    continue
                img = img.convert("RGBA")
                index += 1
                target = render_dir / f"inline_{index:03d}.png"
                img.save(target, format="PNG", optimize=True)
                result[content_id] = target.resolve().as_uri()
        except Exception:
            continue
    return result


def render_safe_email_html(msg, render_dir: Path, allow_remote_images=False):
    html_source, plain_source = extract_html_and_plain(msg)
    if not html_source:
        body = html.escape(plain_source or "(No readable message body)")
        body = body.replace("\n", "<br>")
        return f"<html><body><div style='white-space: pre-wrap; font-family: Segoe UI, sans-serif'>{body}</div></body></html>", False
    cid_images = extract_inline_images(msg, render_dir)
    parser = SafeEmailHTMLParser(
        cid_images,
        allow_remote_images=allow_remote_images,
        render_dir=render_dir,
    )
    try:
        parser.feed(html_source[:2_000_000])
        parser.close()
        content = parser.get_html()
        # Some malformed marketing/newsletter templates have content outside
        # recognized wrappers. If the sanitized result is empty, show escaped
        # readable text instead of a blank reader.
        meaningful = re.sub(r"(?is)<[^>]+>", "", content).strip()
        if not meaningful and "<img" not in content.lower():
            fallback_text = html_email_to_text(html_source) or "(No readable message content was found in this HTML email.)"
            content = "<pre style='white-space: pre-wrap; font-family: Segoe UI, sans-serif'>" + html.escape(fallback_text) + "</pre>"
    except Exception:
        fallback_text = html_email_to_text(html_source)
        if fallback_text:
            content = "<pre style='white-space: pre-wrap; font-family: Segoe UI, sans-serif'>" + html.escape(fallback_text) + "</pre>"
        else:
            content = "<pre>Could not safely render this HTML email. No readable text was extracted.</pre>"
    wrapper = (
        "<html><body style='font-family: Segoe UI, sans-serif; color: #222; background: #fff'>"
        "<div style='padding: 8px; max-width: 100%'>" + content + "</div></body></html>"
    )
    return wrapper, True


# ----------------------------------------------------------------------
# POP3 connection diagnostics
# ----------------------------------------------------------------------

class MailConnectionError(RuntimeError):
    """A connection/authentication/protocol error with a useful POP3 phase."""


def log_connection_failure(phase: str, exc: Exception):
    """Write diagnostics without recording the username, password, or message data."""
    try:
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now().astimezone().isoformat(timespec="seconds")
        line = (
            f"{stamp} | POP3 server={POP_SERVER}:{POP_PORT} | "
            f"phase={phase} | exception={type(exc).__name__} | "
            f"response={str(exc)[:500]}\n"
        )
        with CONNECTION_LOG.open("a", encoding="utf-8") as log:
            log.write(line)
    except OSError:
        pass


def explain_pop_error(phase: str, exc: Exception) -> str:
    detail = str(exc).strip() or repr(exc)
    lower = detail.lower()
    prefix = f"POP3 connection failed during: {phase}."

    if "service unavailable" in lower:
        return (
            prefix + "\n\nNetZero's POP3 server replied 'Service unavailable'. "
            "This is a response from the mail server, not an application startup failure. "
            "The client will retry automatically. Check whether NetZero Webmail works; "
            "if Webmail works but POP3 keeps returning this response, NetZero support "
            "needs to investigate the POP3 service for the account.\n\n"
            f"Server response: {detail}"
        )
    if "authentication" in lower or "password" in lower or "user" in lower:
        return (
            prefix + "\n\nNetZero rejected the login. Verify that the username is the "
            "NetZero Member ID without @netzero.com and that the password is current.\n\n"
            f"Server response: {detail}"
        )
    if isinstance(exc, (TimeoutError, OSError)):
        return (
            prefix + "\n\nThe computer could not complete the connection. Check the "
            "internet connection, firewall/VPN settings, and whether port 995 is reachable.\n\n"
            f"Details: {detail}"
        )
    return prefix + f"\n\nServer/client response: {detail}"


# ----------------------------------------------------------------------
# Account and storage
# ----------------------------------------------------------------------

class NetZeroAccount:
    def __init__(self, username: str, email_address: str, password: str):
        self.username = username
        self.email_address = email_address
        self.password = password

    def connect_pop(self):
        server = None
        phase = "opening SSL connection and waiting for the server greeting"
        try:
            # POP3_SSL reads the POP3 greeting during construction.
            server = poplib.POP3_SSL(POP_SERVER, POP_PORT, timeout=60)

            phase = "sending the NetZero Member ID (POP3 USER command)"
            server.user(self.username)

            phase = "authenticating the password (POP3 PASS command)"
            server.pass_(self.password)

            phase = "checking mailbox access (POP3 STAT command)"
            server.stat()
            return server
        except Exception as exc:
            if server is not None:
                try:
                    server.close()
                except Exception:
                    pass
            log_connection_failure(phase, exc)
            raise MailConnectionError(explain_pop_error(phase, exc)) from exc

    def send(self, msg: EmailMessage):
        with smtplib.SMTP_SSL(SMTP_SERVER, SMTP_PORT, timeout=60) as server:
            server.login(self.username, self.password)
            server.send_message(msg)


class MailStorage:
    def __init__(self):
        self.data = read_json(IDS_FILE, {"messages": {}})
        if not isinstance(self.data, dict) or not isinstance(self.data.get("messages"), dict):
            self.data = {"messages": {}}

    def reload(self):
        with STORAGE_LOCK:
            self.data = read_json(IDS_FILE, {"messages": {}})
            if not isinstance(self.data, dict) or not isinstance(self.data.get("messages"), dict):
                self.data = {"messages": {}}

    def save(self):
        with STORAGE_LOCK:
            write_json(IDS_FILE, self.data)

    def list_messages(self, folder_name: str):
        with STORAGE_LOCK:
            rows = [
                (uidl, info)
                for uidl, info in self.data["messages"].items()
                if info.get("folder") == folder_name
            ]
            rows.sort(key=lambda row: row[1].get("received", ""), reverse=True)
            return rows

    def add_incoming(self, uidl: str, raw: bytes):
        with STORAGE_LOCK:
            self.reload()
            if uidl in self.data["messages"]:
                return False

            msg = BytesParser(policy=policy.default).parsebytes(raw)
            try:
                scam_detection = SCAM_INTEL.analyze_message(msg) if SCAM_INTEL is not None else {"level": "clear", "reasons": [], "links": []}
            except Exception as exc:
                scam_detection = {"level": "unknown", "reasons": [f"Scam detection unavailable: {str(exc)[:180]}"], "links": []}
            auto_scam = scam_detection.get("level") == "confirmed"
            target_folder = SCAM if auto_scam else INBOX
            save_compressed_message(raw, message_path(uidl, target_folder))
            self.data["messages"][uidl] = {
                "folder": "scam" if auto_scam else "inbox",
                "scam_from": "inbox" if auto_scam else None,
                "scam_detection": scam_detection,
                "subject": decode_header_text(msg.get("Subject", "(No subject)")),
                "sender": decode_header_text(msg.get("From", "")),
                "date": get_email_date(msg),
                "received": datetime.now(timezone.utc).isoformat(),
                "updated_at": datetime.now(timezone.utc).isoformat(),
                "content_updated_at": datetime.now(timezone.utc).isoformat(),
                "deleted_at": None,
                "delete_after": None,
                "compression_optimized": False,
                "is_read": False,
                "starred": False,
                "attachment_scan": {
                    "status": "pending" if get_attachments(msg) else "none",
                    "items": [],
                },
            }
            self.save()
            return True

    def repair_missing_message(self, uidl: str, raw: bytes):
        """Restore a missing local file without changing its mailbox/deletion state."""
        with STORAGE_LOCK:
            self.reload()
            info = self.data["messages"].get(uidl)
            if not info:
                return False
            folder_map = {"inbox": INBOX, "trash": TRASH, "saved": SAVED, "scam": SCAM}
            folder = folder_map.get(info.get("folder"))
            if folder is None:
                return False
            msg = BytesParser(policy=policy.default).parsebytes(raw)
            save_compressed_message(raw, message_path(uidl, folder))
            try:
                info["scam_detection"] = SCAM_INTEL.analyze_message(msg) if SCAM_INTEL is not None else info.get("scam_detection", {"level": "unknown"})
            except Exception:
                info.setdefault("scam_detection", {"level": "unknown"})
            info.update({
                "subject": decode_header_text(msg.get("Subject", "(No subject)")),
                "sender": decode_header_text(msg.get("From", "")),
                "date": get_email_date(msg),
                "compression_optimized": False,
                "attachment_scan": {
                    "status": "pending" if get_attachments(msg) else "none",
                    "items": [],
                },
            })
            self.save()
            return True

    def add_sent(self, msg: EmailMessage):
        with STORAGE_LOCK:
            self.reload()
            local_id = "sent-" + uuid.uuid4().hex
            raw = msg.as_bytes(policy=policy.SMTP)
            save_compressed_message(raw, message_path(local_id, SENT))
            self.data["messages"][local_id] = {
                "folder": "sent",
                "subject": decode_header_text(msg.get("Subject", "(No subject)")),
                "sender": decode_header_text(msg.get("From", "")),
                "date": datetime.now().strftime("%Y-%m-%d %H:%M"),
                "received": datetime.now(timezone.utc).isoformat(),
                "updated_at": datetime.now(timezone.utc).isoformat(),
                "content_updated_at": datetime.now(timezone.utc).isoformat(),
                "deleted_at": None,
                "delete_after": None,
                "compression_optimized": False,
                "is_read": True,
                "starred": False,
            }
            self.save()

    def queue_outgoing(self, msg: EmailMessage):
        """Persist an outgoing email before attempting SMTP, so failures survive restart."""
        with STORAGE_LOCK:
            self.reload()
            if not msg.get("Message-ID"):
                msg["Message-ID"] = make_msgid(domain="netzeromail.local")
            local_id = "outbox-" + uuid.uuid4().hex
            raw = msg.as_bytes(policy=policy.SMTP)
            save_compressed_message(raw, message_path(local_id, OUTBOX))
            now = datetime.now(timezone.utc)
            self.data["messages"][local_id] = {
                "folder": "outbox",
                "subject": decode_header_text(msg.get("Subject", "(No subject)")),
                "sender": decode_header_text(msg.get("From", "")),
                "date": now.astimezone().strftime("%Y-%m-%d %H:%M"),
                "received": now.isoformat(),
                "updated_at": now.isoformat(),
                "content_updated_at": now.isoformat(),
                "deleted_at": None,
                "delete_after": None,
                "compression_optimized": False,
                "is_read": True,
                "starred": False,
                "outbox_attempts": 0,
                "outbox_next_attempt": now.isoformat(),
                "outbox_last_error": "",
                "outbox_last_attempt": None,
            }
            self.save()
            return local_id

    def due_outbox(self, force=False):
        with STORAGE_LOCK:
            self.reload()
            now = datetime.now(timezone.utc)
            due = []
            for uidl, info in self.data["messages"].items():
                if info.get("folder") != "outbox":
                    continue
                if force:
                    due.append(uidl)
                    continue
                raw_due = info.get("outbox_next_attempt")
                try:
                    deadline = datetime.fromisoformat(raw_due) if raw_due else now
                except (TypeError, ValueError):
                    deadline = now
                if deadline <= now:
                    due.append(uidl)
            due.sort(key=lambda uid: self.data["messages"].get(uid, {}).get("received", ""))
            return due

    def mark_outbox_failed(self, uidl: str, error: str):
        with STORAGE_LOCK:
            self.reload()
            info = self.data["messages"].get(uidl)
            if not info or info.get("folder") != "outbox":
                return None
            attempts = int(info.get("outbox_attempts", 0)) + 1
            delay = min(
                OUTBOX_RETRY_BASE_SECONDS * (2 ** min(attempts - 1, 10)),
                OUTBOX_RETRY_MAX_SECONDS,
            )
            now = datetime.now(timezone.utc)
            next_try = now + timedelta(seconds=delay)
            info.update({
                "updated_at": now.isoformat(),
                "outbox_attempts": attempts,
                "outbox_last_attempt": now.isoformat(),
                "outbox_next_attempt": next_try.isoformat(),
                "outbox_last_error": str(error)[:1000],
            })
            self.save()
            return attempts, delay

    def mark_outbox_sent(self, uidl: str):
        """Move a successfully SMTP-accepted message into Sent without changing its ID."""
        with STORAGE_LOCK:
            self.reload()
            info = self.data["messages"].get(uidl)
            if not info or info.get("folder") != "outbox":
                return False
            old_path = message_path(uidl, OUTBOX)
            new_path = message_path(uidl, SENT)
            if not old_path.is_file():
                raise FileNotFoundError(f"Queued message file is missing: {old_path}")
            shutil.move(str(old_path), str(new_path))
            previous = dict(info)
            now = datetime.now(timezone.utc)
            info.update({
                "folder": "sent",
                "date": now.astimezone().strftime("%Y-%m-%d %H:%M"),
                "sent_at": now.isoformat(),
                "updated_at": now.isoformat(),
                "is_read": True,
            })
            for key in ("outbox_attempts", "outbox_next_attempt", "outbox_last_error", "outbox_last_attempt"):
                info.pop(key, None)
            try:
                self.save()
            except Exception:
                self.data["messages"][uidl] = previous
                try:
                    shutil.move(str(new_path), str(old_path))
                except OSError:
                    pass
                raise
            return True

    def set_attachment_scan(self, uidl: str, result: dict):
        """Save a portable verdict; the encrypted LAN manifest shares this metadata."""
        with STORAGE_LOCK:
            self.reload()
            info = self.data["messages"].get(uidl)
            if not info:
                return False
            info["attachment_scan"] = sanitize_attachment_scan_record(result)
            # Keep content_updated_at unchanged: only message metadata changed.
            info["updated_at"] = datetime.now(timezone.utc).isoformat()
            self.save()
            return True

    def set_read(self, uidl: str, is_read: bool):
        with STORAGE_LOCK:
            self.reload()
            info = self.data["messages"].get(uidl)
            if not info:
                return False
            info["is_read"] = bool(is_read)
            info["updated_at"] = datetime.now(timezone.utc).isoformat()
            self.save()
            return True

    def toggle_starred(self, uidl: str):
        with STORAGE_LOCK:
            self.reload()
            info = self.data["messages"].get(uidl)
            if not info:
                return False
            info["starred"] = not bool(info.get("starred", False))
            info["updated_at"] = datetime.now(timezone.utc).isoformat()
            self.save()
            return bool(info["starred"])

    def move_to_trash(self, uidl: str):
        with STORAGE_LOCK:
            self.reload()
            info = self.data["messages"].get(uidl)
            if not info or info.get("folder") not in ("inbox", "sent", "outbox", "scam"):
                return False
            source_map = {"inbox": INBOX, "sent": SENT, "outbox": OUTBOX, "scam": SCAM}
            original_folder = info.get("folder", "inbox")
            old = message_path(uidl, source_map[original_folder])
            new = message_path(uidl, TRASH)
            if not old.exists():
                return False
            shutil.move(str(old), str(new))
            now = datetime.now(timezone.utc)
            info.update({
                "folder": "trash",
                "trash_from": original_folder,
                "updated_at": now.isoformat(),
                "deleted_at": now.isoformat(),
                "delete_after": (now + timedelta(days=RETENTION_DAYS)).isoformat(),
            })
            self.save()
            return True

    def move_to_scam(self, uidl: str, analysis=None):
        """Move an email to Scam Review while preserving its original folder."""
        with STORAGE_LOCK:
            self.reload()
            info = self.data["messages"].get(uidl)
            if not info or info.get("folder") not in ("inbox", "sent", "outbox", "saved"):
                return False
            source_map = {"inbox": INBOX, "sent": SENT, "outbox": OUTBOX, "saved": SAVED}
            original_folder = info.get("folder")
            old = message_path(uidl, source_map[original_folder])
            new = message_path(uidl, SCAM)
            if not old.is_file():
                return False
            if analysis is not None:
                info["scam_detection"] = analysis
            shutil.move(str(old), str(new))
            info.update({
                "folder": "scam",
                "scam_from": original_folder,
                "updated_at": datetime.now(timezone.utc).isoformat(),
            })
            info.pop("trash_from", None)
            info.pop("deleted_at", None)
            info.pop("delete_after", None)
            self.save()
            return True

    def restore_from_scam(self, uidl: str):
        with STORAGE_LOCK:
            self.reload()
            info = self.data["messages"].get(uidl)
            if not info or info.get("folder") != "scam":
                return False
            original_folder = info.get("scam_from", "inbox")
            destinations = {"inbox": INBOX, "sent": SENT, "outbox": OUTBOX, "saved": SAVED}
            if original_folder not in destinations:
                original_folder = "inbox"
            old = message_path(uidl, SCAM)
            new = message_path(uidl, destinations[original_folder])
            if not old.is_file():
                return False
            shutil.move(str(old), str(new))
            info.update({"folder": original_folder, "updated_at": datetime.now(timezone.utc).isoformat()})
            info.pop("scam_from", None)
            self.save()
            return True

    def restore(self, uidl: str):
        with STORAGE_LOCK:
            self.reload()
            info = self.data["messages"].get(uidl)
            if not info or info.get("folder") != "trash":
                return False
            original_folder = info.get("trash_from")
            destinations = {
                "inbox": INBOX, "sent": SENT, "outbox": OUTBOX,
                "scam": SCAM, "saved": SAVED,
            }
            if original_folder not in destinations:
                if uidl.startswith("sent-"):
                    original_folder = "sent"
                elif uidl.startswith("outbox-"):
                    original_folder = "outbox"
                else:
                    original_folder = "inbox"
            old = message_path(uidl, TRASH)
            new = message_path(uidl, destinations[original_folder])
            if not old.exists():
                return False
            shutil.move(str(old), str(new))
            info.update({
                "folder": original_folder,
                "deleted_at": None,
                "delete_after": None,
                "updated_at": datetime.now(timezone.utc).isoformat(),
            })
            info.pop("trash_from", None)
            self.save()
            return True

    def save_permanently(self, uidl: str):
        with STORAGE_LOCK:
            self.reload()
            info = self.data["messages"].get(uidl)
            if not info or info.get("folder") != "trash":
                return False
            old = message_path(uidl, TRASH)
            new = message_path(uidl, SAVED)
            if not old.exists():
                return False
            shutil.move(str(old), str(new))
            original_folder = info.get("trash_from", "inbox")
            info.update({"folder": "saved", "saved_from": original_folder, "deleted_at": None, "delete_after": None, "updated_at": datetime.now(timezone.utc).isoformat()})
            info.pop("trash_from", None)
            self.save()
            return True
    def expired_trash(self):
        with STORAGE_LOCK:
            self.reload()
            now = datetime.now(timezone.utc)
            expired = []
            for uidl, info in self.data["messages"].items():
                if info.get("folder") != "trash" or not info.get("delete_after"):
                    continue
                try:
                    deadline = datetime.fromisoformat(info["delete_after"])
                    if deadline <= now:
                        expired.append(uidl)
                except (TypeError, ValueError):
                    continue
            return expired
    def permanently_remove(self, uidl: str):
        with STORAGE_LOCK:
            self.reload()
            if uidl not in self.data["messages"]:
                return
            for folder in (INBOX, SENT, OUTBOX, TRASH, SAVED, SCAM):
                message_path(uidl, folder).unlink(missing_ok=True)
            del self.data["messages"][uidl]
            self.data.setdefault("tombstones", {})[uidl] = datetime.now(timezone.utc).isoformat()
            self.save()


# ----------------------------------------------------------------------
# POP3 synchronization. The server deletion is committed only by QUIT.
# Local expired copies are retained if the connection/QUIT fails.
# ----------------------------------------------------------------------

class MailSynchronizer:
    def __init__(self, account: NetZeroAccount, progress_callback=None, lan_manager=None):
        self.account = account
        self.storage = MailStorage()
        self.progress_callback = progress_callback
        self.lan_manager = lan_manager

    def _progress(self, message):
        if self.progress_callback:
            try:
                self.progress_callback(message)
            except Exception:
                pass

    def synchronize(self):
        server = None
        downloaded = 0
        repaired = 0
        removed_local = []
        failed_messages = []
        failed_deletions = []
        expired = self.storage.expired_trash()
        # Sent and cancelled Outbox items are local-only, so their 30-day
        # purge does not require a working POP3 server connection.
        local_sent_expired = [
            uidl for uidl in expired
            if self.storage.data["messages"].get(uidl, {}).get("trash_from") in ("sent", "outbox")
            or uidl.startswith(("sent-", "outbox-"))
        ]
        for uidl in local_sent_expired:
            self.storage.permanently_remove(uidl)
        expired = [uidl for uidl in expired if uidl not in local_sent_expired]

        try:
            self._progress("Connecting to NetZero POP3...")
            server = self.account.connect_pop()
            try:
                _response, lines, _octets = server.uidl()
            except Exception as exc:
                phase = "requesting the server message list (POP3 UIDL command)"
                log_connection_failure(phase, exc)
                raise MailConnectionError(explain_pop_error(phase, exc)) from exc

            server_map = {}
            for line in lines:
                parts = line.decode("ascii", errors="replace").split()
                if len(parts) >= 2:
                    try:
                        server_map[parts[1]] = int(parts[0])
                    except ValueError:
                        continue

            to_fetch = []
            for uidl, number in server_map.items():
                info = self.storage.data["messages"].get(uidl)
                if info:
                    folder_map = {"inbox": INBOX, "trash": TRASH, "saved": SAVED, "scam": SCAM}
                    folder = folder_map.get(info.get("folder"))
                    if folder is None:
                        continue
                    if message_path(uidl, folder).is_file():
                        continue
                    to_fetch.append((uidl, number, True))
                else:
                    to_fetch.append((uidl, number, False))

            total = len(to_fetch)
            self._progress(
                f"Found {len(server_map)} server message(s); "
                f"{total} new or missing local message(s) to download..."
            )

            for index, (uidl, number, is_repair) in enumerate(to_fetch, start=1):
                self._progress(f"Downloading email {index} of {total}...")
                try:
                    _response, message_lines, _octets = server.retr(number)
                    raw = b"\r\n".join(message_lines) + b"\r\n"
                    if not raw.strip():
                        raise RuntimeError("The server returned an empty message.")

                    if is_repair:
                        if self.storage.repair_missing_message(uidl, raw):
                            repaired += 1
                    else:
                        if self.storage.add_incoming(uidl, raw):
                            downloaded += 1

                except Exception as exc:
                    failed_messages.append((uidl, str(exc)))
                    # A bad/oversized individual message should not prevent
                    # later messages from being attempted when POP3 remains connected.
                    self._progress(
                        f"Email {index} of {total} could not be downloaded; "
                        "continuing with the remaining messages..."
                    )

            # Delete expired server copies only after their 30-day deadline.
            # Local copies are removed only after QUIT confirms the POP3 update.
            for uidl in expired:
                if uidl not in server_map:
                    removed_local.append(uidl)
                    continue
                try:
                    server.dele(server_map[uidl])
                    removed_local.append(uidl)
                except Exception as exc:
                    failed_deletions.append((uidl, str(exc)))

            self._progress("Finishing synchronization and committing server deletions...")
            try:
                server.quit()
                server = None
            except Exception as exc:
                phase = "closing the POP3 session (POP3 QUIT command)"
                log_connection_failure(phase, exc)
                raise MailConnectionError(explain_pop_error(phase, exc)) from exc

            for uidl in removed_local:
                self.storage.permanently_remove(uidl)

            if self.lan_manager is not None:
                try:
                    self.lan_manager.record_pop_success(server_map.keys())
                except Exception as exc:
                    self._progress(f"POP3 succeeded; LAN freshness update will retry: {exc}")

            detail_parts = [
                f"Synchronization complete: {downloaded} new email(s) downloaded",
                f"{repaired} missing local copy/copies repaired",
                f"{len(removed_local)} expired email(s) removed",
            ]
            if failed_messages:
                detail_parts.append(
                    f"{len(failed_messages)} message(s) could not be downloaded and will be retried"
                )
            if failed_deletions:
                detail_parts.append(
                    f"{len(failed_deletions)} server deletion(s) failed and will be retried"
                )
            return True, downloaded, len(removed_local), "; ".join(detail_parts) + "."

        except Exception as exc:
            if server is not None:
                try:
                    server.close()
                except Exception:
                    pass
            # Each successful download is already atomically saved to disk.
            # Report the partial count so the UI still refreshes and shows it.
            return (
                False,
                downloaded,
                0,
                f"Synchronization stopped after saving {downloaded} new email(s) "
                f"and repairing {repaired} local copy/copies: {exc}",
            )


# ----------------------------------------------------------------------
# Compose window
# ----------------------------------------------------------------------

class ComposeWindow:
    def __init__(self, parent, account, on_queue, contacts_provider=None):
        self.account = account
        self.on_queue = on_queue
        self.contacts_provider = contacts_provider
        self.attachments = []
        self.window = tk.Toplevel(parent)
        self.window.title("Compose Email")
        self.window.geometry("700x590")
        self.window.minsize(520, 420)
        self._build()

    def _build(self):
        frame = ttk.Frame(self.window, padding=12)
        frame.pack(fill="both", expand=True)
        frame.columnconfigure(1, weight=1)
        frame.rowconfigure(3, weight=1)

        ttk.Label(frame, text="To:").grid(row=0, column=0, sticky="w", padx=(0, 8), pady=5)
        self.to_entry = ttk.Entry(frame)
        self.to_entry.grid(row=0, column=1, sticky="ew", pady=5)

        ttk.Label(frame, text="Cc:").grid(row=1, column=0, sticky="w", padx=(0, 8), pady=5)
        self.cc_entry = ttk.Entry(frame)
        self.cc_entry.grid(row=1, column=1, sticky="ew", pady=5)

        ttk.Label(frame, text="Subject:").grid(row=2, column=0, sticky="w", padx=(0, 8), pady=5)
        self.subject_entry = ttk.Entry(frame)
        self.subject_entry.grid(row=2, column=1, sticky="ew", pady=5)

        ttk.Label(frame, text="Message:").grid(row=3, column=0, sticky="nw", padx=(0, 8), pady=5)
        self.body = tk.Text(frame, wrap="word", font=("Segoe UI", 10))
        self.body.grid(row=3, column=1, sticky="nsew", pady=5)

        self.attachment_label = ttk.Label(frame, text="No attachments")
        self.attachment_label.grid(row=4, column=1, sticky="w", pady=4)

        buttons = ttk.Frame(frame)
        buttons.grid(row=5, column=1, sticky="e", pady=8)
        ttk.Button(buttons, text="Choose Contact", command=self.choose_contact).pack(side="left", padx=4)
        ttk.Button(buttons, text="Add Attachment", command=self.add_attachment).pack(side="left", padx=4)
        ttk.Button(buttons, text="Send", command=self.send).pack(side="left", padx=4)

    def choose_contact(self):
        contacts = self.contacts_provider() if self.contacts_provider else []
        if not contacts:
            messagebox.showinfo("Contacts", "No contacts saved yet. Add contacts from the Contacts button.", parent=self.window)
            return
        picker = tk.Toplevel(self.window)
        picker.title("Choose a Contact")
        picker.geometry("440x360")
        picker.transient(self.window)
        tree = ttk.Treeview(picker, columns=("name", "email"), show="headings", height=12)
        tree.heading("name", text="Name")
        tree.heading("email", text="Email")
        tree.column("name", width=150)
        tree.column("email", width=240)
        tree.pack(fill="both", expand=True, padx=10, pady=10)
        for contact in contacts:
            tree.insert("", "end", iid=contact["email"], values=(contact.get("name", ""), contact["email"]))
        def choose(_event=None):
            selection = tree.selection()
            if not selection:
                return
            address = selection[0]
            current = self.to_entry.get().strip()
            self.to_entry.delete(0, "end")
            self.to_entry.insert(0, (current + ", " if current else "") + address)
            picker.destroy()
        tree.bind("<Double-1>", choose)
        ttk.Button(picker, text="Add Selected", command=choose).pack(anchor="e", padx=10, pady=(0, 10))

    def add_attachment(self):
        files = filedialog.askopenfilenames(parent=self.window, title="Choose attachments")
        if files:
            self.attachments.extend(files)
            self.attachment_label.config(text=f"{len(self.attachments)} attachment(s) selected")

    def send(self):
        to_text = self.to_entry.get().strip()
        cc_text = self.cc_entry.get().strip()
        subject = self.subject_entry.get().strip()
        body = self.body.get("1.0", "end-1c")
        recipients = [x.strip() for x in re.split(r"[,;]", to_text) if x.strip()]
        cc_recipients = [x.strip() for x in re.split(r"[,;]", cc_text) if x.strip()]
        if not recipients:
            messagebox.showerror("Missing recipient", "Enter at least one To email address.", parent=self.window)
            return

        msg = EmailMessage()
        msg["From"] = self.account.email_address
        msg["To"] = ", ".join(recipients)
        if cc_recipients:
            msg["Cc"] = ", ".join(cc_recipients)
        msg["Subject"] = subject
        msg.set_content(body)

        import mimetypes
        for filename in self.attachments:
            file_path = Path(filename)
            try:
                data = file_path.read_bytes()
            except OSError as exc:
                messagebox.showerror("Attachment error", f"Could not read {file_path.name}: {exc}", parent=self.window)
                return
            mime, _encoding = mimetypes.guess_type(str(file_path))
            maintype, subtype = mime.split("/", 1) if mime else ("application", "octet-stream")
            msg.add_attachment(data, maintype=maintype, subtype=subtype, filename=file_path.name)

        try:
            queued_id = self.on_queue(msg)
            messagebox.showinfo(
                "Email queued",
                "Your email was saved to Outbox. Sending uses SMTP, which is separate from POP3 receiving. NetZero Mail will try SMTP now and keep retrying in the background if the SMTP server or network is unavailable. A POP3 receiving outage will not block sending when SMTP is available.\n\nYou can view its status in the Outbox folder.",
                parent=self.window,
            )
            self.window.destroy()
        except Exception as exc:
            messagebox.showerror("Could not queue email", str(exc), parent=self.window)


# ----------------------------------------------------------------------
# Main application
# ----------------------------------------------------------------------

class NetZeroMailApp:
    def __init__(self, root):
        self.root = root
        self.root.title(f"{APP_NAME} {APP_VERSION}")
        self.root.geometry("1120x740")
        self.root.minsize(850, 560)
        self.storage = MailStorage()
        self.account = None
        self.lan_manager = None
        self.lan_poll_job_id = None
        self.current_folder = "inbox"
        self.selected_uidl = None
        self.checked_uids = set()
        self.sync_running = False
        self.outbox_running = False
        self.outbox_inflight = set()
        config_at_start = read_json(CONFIG_FILE, {})
        self.background_enabled = bool(config_at_start.get("background_enabled", True))
        self.auto_updates_enabled = bool(config_at_start.get("auto_updates_enabled", True))
        self.updater = None
        self._update_install_scheduled = False
        self.update_status_text = "Update checking has not run yet."
        self.update_window = None
        self.update_status_label = None
        self.update_install_button = None
        self.update_auto_var = None
        self.update_progress_bar = None
        self.update_percent_label = None
        self.update_progress_phase = "idle"
        self.update_progress_value = 0.0
        self.update_progress_running = False
        self.compression_running = False
        self.storage_monitor_running = False
        self.storage_last_auto_cleanup = 0.0
        self.storage_last_report = {"volumes": [], "low": False, "auto_cleanup": False, "critical": False}
        self.storage_button = None
        self.shutting_down = False
        self.pending_external_shutdown = False
        self.shutdown_event_handle = None
        self.search_job_id = None
        self.sort_column = "received"
        self.sort_reverse = True
        self.tray_icon = None
        self.background_job_id = None
        self.outbox_job_id = None
        self.retry_delay_ms = CHECK_INTERVAL_MS
        self.email_window = None
        self.email_window_uidl = None
        self.email_full_html = None
        self.email_full_text = None
        self.email_full_notice = None
        self.email_full_render_dir = None
        self.attachment_scan_running = False
        self.current_email_msg = None
        self.current_email_privacy_note = ""
        self.current_attachment_base_summary = ""
        self.current_render_dir = None
        self.current_html_source = ""
        self.last_activity = time.monotonic()
        self.last_sync_error = "No connection errors recorded in this session."
        self._setup_style()
        self._build_ui()
        self._initialize_updater()
        self.root.after(1600, self._show_update_completion_notice)
        self.root.after(2100, self._refresh_scam_intel_background)
        self.root.after(3500, self._start_pending_attachment_scans)
        self.root.after(60_000, self._attachment_scan_heartbeat)
        self.root.protocol("WM_DELETE_WINDOW", self.close_app)
        self.root.bind_all("<Any-KeyPress>", self._mark_activity, add="+")
        self.root.bind_all("<Any-ButtonPress>", self._mark_activity, add="+")
        self.root.bind_all("<MouseWheel>", self._mark_activity, add="+")
        self.root.bind_all("<Control-f>", lambda _e: (self.search_entry.focus_set(), "break"))
        self.root.bind_all("<Control-n>", lambda _e: (self.compose(), "break"))
        self.root.bind_all("<Control-r>", lambda _e: (self.sync_mail(background=False), "break"))
        for shortcut_index, shortcut_folder in enumerate(("inbox", "outbox", "sent", "trash", "saved", "scam"), start=1):
            self.root.bind_all(
                f"<Control-Key-{shortcut_index}>",
                lambda _e, folder=shortcut_folder: (self.change_folder(folder), "break"),
            )
        self.root.bind_all("<Delete>", lambda _e: (self.delete_selected(), "break"))
        self.root.bind_all("<Escape>", lambda _e: (self.clear_checked(), "break"))
        self._start_tray_icon()
        self._create_shutdown_event()
        self.root.after(150, self.initialize_account)
        self.root.after(2500, self._poll_lan_events)
        self._schedule_background(45_000)
        self.root.after(750, self._poll_external_shutdown)
        self.root.after(COMPRESSION_CHECK_INTERVAL_MS, self.background_compression_check)
        self.root.after(8_000, self._storage_monitor_tick)
        self._schedule_outbox(3_000)
        self.root.after(35_000, self._auto_update_check_tick)

    def _initialize_updater(self):
        if GitHubUpdater is None:
            self.update_status_text = f"Updater unavailable: {_UPDATER_IMPORT_ERROR_TEXT}"
            return
        try:
            frozen = bool(getattr(sys, "frozen", False))
            registered_executable = get_registered_install_executable() if frozen else None
            executable = registered_executable or (Path(sys.executable).resolve() if frozen else None)
            install_dir = executable.parent if executable is not None else Path(__file__).resolve().parent
            self.updater = GitHubUpdater(
                current_version=APP_VERSION,
                data_dir=BASE,
                install_dir=install_dir,
                frozen=frozen,
                executable=executable,
                on_result=self._on_update_result,
                on_progress=self._on_update_progress,
            )
            self._apply_update_result(self.updater.last_result, quiet=True)
        except Exception as exc:
            self.update_status_text = f"Could not initialize updater: {exc}"

    def _auto_update_check_tick(self):
        if self.shutting_down:
            return
        if self.auto_updates_enabled and self.updater is not None:
            self.updater.check_async()
        try:
            self.root.after(UPDATE_CHECK_INTERVAL_MS, self._auto_update_check_tick)
        except tk.TclError:
            pass

    def _on_update_result(self, result):
        try:
            self.root.after(0, lambda value=dict(result): self._apply_update_result(value))
        except tk.TclError:
            pass

    def _on_update_progress(self, progress):
        try:
            self.root.after(0, lambda value=dict(progress): self._apply_update_progress(value))
        except tk.TclError:
            pass

    def _apply_update_progress(self, progress):
        status = str(progress.get("status", self.update_status_text))
        phase = str(progress.get("phase", "working"))
        percent = progress.get("percent")
        self.update_status_text = status
        self.update_progress_phase = phase
        previous_progress = self.update_progress_value
        if phase == "error":
            self.update_progress_value = previous_progress if previous_progress is not None else 0.0
        else:
            try:
                self.update_progress_value = None if percent is None else max(0.0, min(100.0, float(percent)))
            except (TypeError, ValueError):
                self.update_progress_value = None

        if self.update_status_label is not None:
            try:
                self.update_status_label.config(text=status)
            except tk.TclError:
                self.update_status_label = None

        if self.update_progress_bar is not None:
            try:
                if phase == "error":
                    self.update_progress_bar.stop()
                    self.update_progress_running = False
                    self.update_progress_bar.configure(
                        mode="determinate", maximum=100,
                        value=self.update_progress_value,
                    )
                elif self.update_progress_value is None:
                    self.update_progress_bar.stop()
                    self.update_progress_bar.configure(mode="indeterminate")
                    if not self.update_progress_running:
                        self.update_progress_bar.start(12)
                        self.update_progress_running = True
                else:
                    self.update_progress_bar.stop()
                    self.update_progress_running = False
                    self.update_progress_bar.configure(
                        mode="determinate", maximum=100,
                        value=self.update_progress_value,
                    )
            except tk.TclError:
                self.update_progress_bar = None

        if self.update_percent_label is not None:
            try:
                if phase == "error":
                    label = "Failed"
                else:
                    label = f"{self.update_progress_value:.0f}%" if self.update_progress_value is not None else "Working..."
                self.update_percent_label.config(text=label)
            except tk.TclError:
                self.update_percent_label = None

        if phase not in ("idle", "complete", "ready") and hasattr(self, "status"):
            try:
                self.status.config(text=status[:150])
            except tk.TclError:
                pass

    def _show_update_completion_notice(self, retries=0):
        """Show a one-time success notice only after the newly installed version starts."""
        status_file = BASE / "updates" / "update-status.json"
        try:
            if not status_file.is_file():
                return
            state = json.loads(status_file.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError, TypeError):
            return

        if not state.get("installed") or str(state.get("version", "")) != APP_VERSION:
            return
        # The helper records "started" immediately after launching this process.
        # Retry briefly to avoid racing that final status write.
        if state.get("restart") != "started":
            if retries < 12 and not self.shutting_down:
                self.root.after(500, lambda: self._show_update_completion_notice(retries + 1))
            return
        if state.get("confirmation_shown"):
            return

        status = f"Update complete. NetZero Mail {APP_VERSION} is now running."
        try:
            messagebox.showinfo(
                "NetZero Mail Updated",
                f"NetZero Mail was updated successfully.\n\nYou are now running version {APP_VERSION}.",
                parent=self.root,
            )
        except tk.TclError:
            return

        # Mark the notice after it has been shown, using an atomic replacement.
        try:
            state["confirmation_shown"] = True
            state["confirmed_at"] = datetime.now(timezone.utc).isoformat()
            temporary = status_file.with_suffix(".json.tmp")
            temporary.write_text(json.dumps(state, indent=2), encoding="utf-8")
            os.replace(temporary, status_file)
        except OSError:
            pass
        self._apply_update_progress({"phase": "complete", "status": status, "percent": 100})

    def _apply_update_result(self, result, quiet=False):
        self.update_status_text = str(result.get("status", "Update check finished."))
        ready = bool(result.get("ready"))
        if hasattr(self, "updates_button"):
            self.updates_button.config(text="Install Update" if ready else "Updates")
        if self.update_status_label is not None:
            try:
                self.update_status_label.config(text=self.update_status_text)
            except tk.TclError:
                self.update_status_label = None
        if self.update_install_button is not None:
            try:
                self.update_install_button.config(state="normal" if ready else "disabled")
            except tk.TclError:
                self.update_install_button = None
        if ready:
            self._apply_update_progress({
                "phase": "ready",
                "status": self.update_status_text,
                "percent": 100,
            })
        elif result.get("error"):
            self._apply_update_progress({
                "phase": "error",
                "status": self.update_status_text,
                "percent": None,
            })
        elif "up to date" in self.update_status_text.lower():
            self._apply_update_progress({
                "phase": "complete",
                "status": self.update_status_text,
                "percent": 100,
            })
        if ready and not quiet and not self.shutting_down:
            version = result.get("version", "new version")
            try:
                self.status.config(text=f"NetZero Mail {version} is ready. Open Updates to install.")
            except tk.TclError:
                pass

    def open_updates(self):
        if self.update_window is not None:
            try:
                self.update_window.deiconify()
                self.update_window.lift()
                return
            except tk.TclError:
                self.update_window = None

        window = tk.Toplevel(self.root)
        self.update_window = window
        window.title("NetZero Mail Updates")
        window.geometry("520x300")
        window.resizable(False, False)
        window.transient(self.root)
        frame = ttk.Frame(window, padding=18)
        frame.pack(fill="both", expand=True)
        ttk.Label(frame, text=f"NetZero Mail {APP_VERSION}", font=("Segoe UI", 15, "bold")).pack(anchor="w")
        ttk.Label(frame, text="Updates are checked in the background every 6 hours. Downloads are staged separately from your mail and settings.", wraplength=450).pack(anchor="w", pady=(6, 12))
        self.update_status_label = ttk.Label(frame, text=self.update_status_text, wraplength=470, justify="left")
        self.update_status_label.pack(fill="x", anchor="w", pady=(0, 8))
        progress_row = ttk.Frame(frame)
        progress_row.pack(fill="x", pady=(0, 12))
        self.update_progress_bar = ttk.Progressbar(
            progress_row,
            mode="determinate",
            maximum=100,
            value=self.update_progress_value or 0,
        )
        self.update_progress_bar.pack(side="left", fill="x", expand=True)
        self.update_percent_label = ttk.Label(progress_row, text="0%", width=7, anchor="e")
        self.update_percent_label.pack(side="right", padx=(10, 0))
        self.update_auto_var = tk.BooleanVar(value=self.auto_updates_enabled)
        self._apply_update_progress({
            "phase": self.update_progress_phase,
            "status": self.update_status_text,
            "percent": self.update_progress_value,
        })

        def save_auto_setting():
            self.auto_updates_enabled = bool(self.update_auto_var.get())
            config = read_json(CONFIG_FILE, {})
            config["auto_updates_enabled"] = self.auto_updates_enabled
            write_json(CONFIG_FILE, config)

        ttk.Checkbutton(frame, text="Automatically check for and download stable updates", variable=self.update_auto_var, command=save_auto_setting).pack(anchor="w", pady=(0, 12))
        buttons = ttk.Frame(frame)
        buttons.pack(fill="x", side="bottom")
        ttk.Button(buttons, text="Check Now", command=self.check_updates_now).pack(side="left")
        self.update_install_button = ttk.Button(buttons, text="Install Update", command=self.install_staged_update, state="normal" if (self.updater and self.updater.has_staged_update) else "disabled")
        self.update_install_button.pack(side="right")
        window.protocol("WM_DELETE_WINDOW", self._close_updates_window)

    def _close_updates_window(self):
        window = self.update_window
        if self.update_progress_bar is not None:
            try:
                self.update_progress_bar.stop()
            except tk.TclError:
                pass
        self.update_progress_running = False
        self.update_window = None
        self.update_status_label = None
        self.update_install_button = None
        self.update_auto_var = None
        self.update_progress_bar = None
        self.update_percent_label = None
        if window is not None:
            try:
                window.destroy()
            except tk.TclError:
                pass

    def check_updates_now(self):
        if self.updater is None:
            self.update_status_text = f"Updater unavailable: {_UPDATER_IMPORT_ERROR_TEXT or 'module not loaded'}"
            self._apply_update_result({"status": self.update_status_text, "ready": False})
            return
        if not self.updater.check_async(force=True):
            self.update_status_text = "An update check is already running."
            self._apply_update_progress({"phase": "checking", "status": self.update_status_text, "percent": None})
        else:
            self.update_status_text = "Checking GitHub for a stable release..."
            self._apply_update_progress({"phase": "checking", "status": self.update_status_text, "percent": None})
        # Keep an already-staged update installable while a fresh check runs.
        if hasattr(self, "updates_button"):
            self.updates_button.config(text="Install Update" if self.updater.has_staged_update else "Updates")
        if self.update_install_button is not None:
            self.update_install_button.config(state="normal" if self.updater.has_staged_update else "disabled")

    def install_staged_update(self):
        if self.updater is None or not self.updater.has_staged_update:
            return
        version = self.updater.last_result.get("version", "the downloaded update")
        if messagebox.askyesno(
            "Install NetZero Mail Update",
            f"Install NetZero Mail {version} now? NetZero Mail will close, then a separate installer window will show live progress and any errors while it installs and restarts the app.",
            parent=self.update_window or self.root,
        ):
            try:
                ok, detail = self.updater.schedule_install(parent_pid=os.getpid(), restart=True)
            except Exception as exc:
                ok, detail = False, f"Could not prepare the update: {exc}"
            if not ok:
                messagebox.showerror("Update not started", detail, parent=self.update_window or self.root)
                self._apply_update_result(self.updater.last_result)
                return
            self._update_install_scheduled = True
            self.update_status_text = detail
            self._apply_update_progress({
                "phase": "installing",
                "status": f"Closing NetZero Mail and installing version {version}...",
                "percent": None,
            })
            self._apply_update_result({"status": detail, "ready": False})
            self.exit_application(force=True)

    def _setup_style(self):
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure("Treeview", rowheight=29, font=("Segoe UI", 10))
        style.configure("Treeview.Heading", font=("Segoe UI", 10, "bold"))

    def _build_ui(self):
        header = ttk.Frame(self.root, padding=10)
        header.pack(fill="x")
        ttk.Label(header, text=APP_NAME, font=("Segoe UI", 20, "bold")).pack(side="left")
        self.status = ttk.Label(header, text="Starting...")
        self.status.pack(side="right")
        self.lan_status_label = ttk.Label(header, text="LAN: starting...", foreground="#35678A")
        self.lan_status_label.pack(side="right", padx=14)

        toolbar = ttk.Frame(self.root, padding=(10, 0, 10, 8))
        toolbar.pack(fill="x")
        self.action_buttons = []
        self.sync_button = ttk.Button(toolbar, text="Check Mail", command=lambda: self.sync_mail(background=False))
        self.sync_button.pack(side="left", padx=3)
        for label, command in (
            ("Compose", self.compose),
            ("Contacts", self.open_contacts),
            ("LAN Sync", self.lan_settings),
            ("Updates", self.open_updates),
            ("Retry Outbox", lambda: self.process_outbox(force=True)),
            ("Delete", self.delete_selected),
            ("Restore", self.restore_selected),
            ("Save Permanently", self.save_selected),
            ("Save Attachments", self.save_attachments),
        ):
            button = ttk.Button(toolbar, text=label, command=command)
            button.pack(side="left", padx=3)
            self.action_buttons.append(button)
            if label == "Updates":
                self.updates_button = button

        bulkbar = ttk.Frame(self.root, padding=(10, 0, 10, 6))
        bulkbar.pack(fill="x")
        bulkbar_top = ttk.Frame(bulkbar)
        bulkbar_top.pack(fill="x")
        bulkbar_bottom = ttk.Frame(bulkbar)
        bulkbar_bottom.pack(fill="x", pady=(3, 0))
        bulk_actions = (
            ("Select All", self.select_all_visible),
            ("Clear Checks", self.clear_checked),
            ("Delete Checked", self.delete_checked),
            ("Restore Checked", self.restore_checked),
            ("Save Checked", self.save_checked),
            ("Toggle Read", self.toggle_read_checked),
            ("Export Checked", self.export_checked),
        )
        for index, (label, command) in enumerate(bulk_actions):
            target_bar = bulkbar_top if index < 5 else bulkbar_bottom
            button = ttk.Button(target_bar, text=label, command=command)
            button.pack(side="left", padx=3)
            self.action_buttons.append(button)

        filterbar = ttk.Frame(self.root, padding=(10, 0, 10, 8))
        filterbar.pack(fill="x")
        ttk.Label(filterbar, text="Search this folder:").pack(side="left", padx=(0, 6))
        self.search_var = tk.StringVar()
        self.search_entry = ttk.Entry(filterbar, textvariable=self.search_var, width=38)
        self.search_entry.pack(side="left", fill="x", expand=True)
        self.search_var.trace_add("write", self._schedule_filter_refresh)
        ttk.Button(filterbar, text="Clear", command=lambda: self.search_var.set("")).pack(side="left", padx=5)
        self.unread_only_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            filterbar,
            text="Unread only",
            variable=self.unread_only_var,
            command=self.refresh_list,
        ).pack(side="left", padx=8)
        self.background_button = ttk.Button(
            filterbar,
            text="Pause Auto-Check" if self.background_enabled else "Resume Auto-Check",
            command=self.toggle_background,
        )
        self.background_button.pack(side="right", padx=4)
        self.action_buttons.append(self.background_button)
        self.storage_button = ttk.Button(filterbar, text="Storage", command=self.open_storage_status)
        self.storage_button.pack(side="right", padx=4)
        self.action_buttons.append(self.storage_button)

        self.account_button = ttk.Button(toolbar, text="Account", command=self.account_settings)
        self.account_button.pack(side="right", padx=3)
        self.action_buttons.append(self.account_button)
        self.details_button = ttk.Button(toolbar, text="Connection Details", command=self.show_connection_details)
        self.details_button.pack(side="right", padx=3)

        split = ttk.PanedWindow(self.root, orient="horizontal")
        split.pack(fill="both", expand=True, padx=10, pady=5)

        sidebar = ttk.Frame(split, padding=8)
        split.add(sidebar, weight=1)
        ttk.Label(sidebar, text="Mailboxes", font=("Segoe UI", 11, "bold")).pack(anchor="w", pady=(0, 10))
        self.folder_buttons = {}
        for label, folder in (("Inbox", "inbox"), ("Outbox", "outbox"), ("Sent", "sent"), ("Deleted", "trash"), ("Saved Archive", "saved"), ("Scam Review", "scam")):
            button = ttk.Button(sidebar, text=label, command=lambda f=folder: self.change_folder(f))
            button.pack(fill="x", pady=3)
            self.folder_buttons[folder] = button

        right = ttk.Frame(split)
        split.add(right, weight=5)
        self.tree = ttk.Treeview(
            right,
            columns=("check", "star", "sender", "subject", "date"),
            show="headings",
            selectmode="browse",
        )
        self.tree.heading("check", text="✓")
        self.tree.heading("star", text="★")
        self.tree.heading("sender", text="From", command=lambda: self.sort_messages("sender"))
        self.tree.heading("subject", text="Subject", command=lambda: self.sort_messages("subject"))
        self.tree.heading("date", text="Date", command=lambda: self.sort_messages("received"))
        self.tree.column("check", width=40, minwidth=40, stretch=False, anchor="center")
        self.tree.column("star", width=34, minwidth=34, stretch=False, anchor="center")
        self.tree.column("sender", width=220)
        self.tree.column("subject", width=450)
        self.tree.column("date", width=140)
        self.tree.tag_configure("unread", font=("Segoe UI", 10, "bold"))
        self.tree.tag_configure("starred", foreground="#9A6500")
        self.tree.pack(fill="both", expand=True)
        self.tree.bind("<Button-1>", self._tree_click, add="+")
        self.tree.bind("<<TreeviewSelect>>", self.select_email)

        preview_frame = ttk.LabelFrame(right, text="Email Preview", padding=5)
        preview_frame.pack(fill="both", expand=True, pady=(8, 0))
        self.message_meta_label = ttk.Label(
            preview_frame,
            text="",
            justify="left",
            wraplength=900,
        )
        self.message_meta_label.pack(fill="x", anchor="w", pady=(0, 4))
        preview_toolbar = ttk.Frame(preview_frame)
        preview_toolbar.pack(fill="x", pady=(0, 4))
        self.preview_notice = ttk.Label(
            preview_toolbar,
            text="Remote images are blocked by default. Inline pictures are displayed when available.",
            wraplength=700,
        )
        self.preview_notice.pack(side="left", fill="x", expand=True)
        self.load_images_button = ttk.Button(
            preview_toolbar,
            text="Load Remote Images",
            command=self.load_remote_images,
            state="disabled",
        )
        self.load_images_button.pack(side="right", padx=3)
        self.report_scam_button = ttk.Button(
            preview_toolbar, text="Report Scam", command=self.report_selected_scam, state="disabled"
        )
        self.report_scam_button.pack(side="right", padx=3)
        self.move_scam_button = ttk.Button(
            preview_toolbar, text="Move to Scam", command=self.move_selected_to_scam, state="disabled"
        )
        self.move_scam_button.pack(side="right", padx=3)
        self.action_buttons.extend((self.report_scam_button, self.move_scam_button))
        self.preview_container = ttk.Frame(preview_frame)
        self.preview_container.pack(fill="both", expand=True)
        self.html_view = None
        self.preview = None
        if HtmlFrame is not None:
            try:
                self.html_view = HtmlFrame(
                    self.preview_container,
                    messages_enabled=False,
                    images_enabled=True,
                    stylesheets_enabled=True,
                    forms_enabled=False,
                    objects_enabled=False,
                    javascript_enabled=False,
                    events_enabled=False,
                    caches_enabled=False,
                    request_timeout=8,
                    vertical_scrollbar="auto",
                    horizontal_scrollbar="auto",
                    textwrap=True,
                    on_link_click=self._handle_html_link,
                )
                self.html_view.pack(fill="both", expand=True)
            except Exception:
                self.html_view = None
        if self.html_view is None:
            self.preview = tk.Text(
                self.preview_container,
                wrap="word",
                font=("Segoe UI", 10),
                height=13,
                state="disabled",
            )
            self.preview.pack(fill="both", expand=True)
            self.preview_notice.config(
                text="Rich HTML viewer unavailable. Install tkinterweb and Pillow to display formatted HTML and inline pictures."
            )

        self.footer = ttk.Label(self.root, text="", anchor="w", padding=(10, 4))
        self.footer.pack(fill="x")

    def _tree_click(self, event):
        region = self.tree.identify_region(event.x, event.y)
        column = self.tree.identify_column(event.x)
        row = self.tree.identify_row(event.y)
        if region == "heading" and column == "#1":
            self.select_all_visible()
            return "break"
        if row and column == "#1":
            if row in self.checked_uids:
                self.checked_uids.discard(row)
                value = "☐"
            else:
                self.checked_uids.add(row)
                value = "☑"
            self.tree.set(row, "check", value)
            self._update_footer()
            self.last_activity = time.monotonic()
            return "break"
        if row and column == "#2":
            self.storage.toggle_starred(row)
            self._notify_lan_change()
            self.refresh_list()
            self.last_activity = time.monotonic()
            return "break"
        return None

    def _schedule_filter_refresh(self, *_args):
        if self.search_job_id is not None:
            try:
                self.root.after_cancel(self.search_job_id)
            except tk.TclError:
                pass
        try:
            self.search_job_id = self.root.after(180, self.refresh_list)
        except tk.TclError:
            self.search_job_id = None

    def sort_messages(self, column):
        if self.sort_column == column:
            self.sort_reverse = not self.sort_reverse
        else:
            self.sort_column = column
            self.sort_reverse = column == "received"
        self.refresh_list()

    def toggle_read_checked(self):
        chosen = self._checked_in_folder()
        if not chosen and self.selected_uidl:
            chosen = [self.selected_uidl]
        if not chosen:
            messagebox.showinfo("Read Status", "Check or select one or more emails first.", parent=self.root)
            return
        self.storage.reload()
        all_read = all(self.storage.data["messages"].get(uidl, {}).get("is_read", True) for uidl in chosen)
        new_state = not all_read
        changed = 0
        for uidl in chosen:
            if self.storage.set_read(uidl, new_state):
                changed += 1
        if changed:
            self._notify_lan_change()
        self.refresh_list()
        self.status.config(text=f"Marked {changed} email(s) {'read' if new_state else 'unread'}")

    def export_checked(self):
        chosen = self._checked_in_folder()
        if not chosen and self.selected_uidl:
            chosen = [self.selected_uidl]
        if not chosen:
            messagebox.showinfo("Export Emails", "Check or select one or more emails first.", parent=self.root)
            return
        target = filedialog.askdirectory(parent=self.root, title="Choose a folder for exported .eml files")
        if not target:
            return
        folder_map = {"inbox": INBOX, "outbox": OUTBOX, "sent": SENT, "trash": TRASH, "saved": SAVED, "scam": SCAM}
        exported = 0
        errors = []
        for uidl in chosen:
            path = message_path(uidl, folder_map[self.current_folder])
            try:
                msg = load_compressed_message(path)
                subject = safe_attachment_name(decode_header_text(msg.get("Subject", "email")))
                base = re.sub(r"\s+", "_", subject)[:70] or "email"
                output = Path(target) / f"{base}_{uidl_key(uidl)[:8]}.eml"
                output.write_bytes(msg.as_bytes(policy=policy.default))
                exported += 1
            except Exception as exc:
                errors.append(f"{uidl[:24]}: {exc}")
        summary = f"Exported {exported} email(s) to .eml files."
        if errors:
            summary += "\n\nErrors:\n" + "\n".join(errors[:8])
        messagebox.showinfo("Export Emails", summary, parent=self.root)
        self.status.config(text=f"Exported {exported} email(s)")

    def select_all_visible(self):
        visible = list(self.tree.get_children())
        self.checked_uids.update(visible)
        self.refresh_list()
        self.status.config(text=f"Checked {len(visible)} visible email(s)")

    def clear_checked(self):
        self.checked_uids.clear()
        self.refresh_list()
        self.status.config(text="Email checkboxes cleared")

    def _checked_in_folder(self):
        visible = set(self.tree.get_children())
        return [uidl for uidl in self.checked_uids if uidl in visible]

    def delete_checked(self):
        if self.current_folder not in ("inbox", "sent", "outbox", "scam"):
            messagebox.showinfo("Delete Checked", "Checked deletion is available in Inbox, Outbox, Sent, and Scam Review.", parent=self.root)
            return
        chosen = self._checked_in_folder()
        if not chosen:
            messagebox.showinfo("Delete Checked", "Check one or more emails first.", parent=self.root)
            return
        if not messagebox.askyesno(
            "Delete Multiple Emails",
            f"Move {len(chosen)} selected email(s) to Deleted?\n\nThey will be kept locally for 30 days. Inbox messages will also be queued for server deletion after the retention period.",
            parent=self.root,
        ):
            return
        blocked = [uidl for uidl in chosen if uidl in self.outbox_inflight]
        if blocked:
            messagebox.showwarning("Outbox Busy", f"{len(blocked)} queued email(s) are currently being sent and cannot be cancelled yet.", parent=self.root)
            chosen = [uidl for uidl in chosen if uidl not in self.outbox_inflight]
        if not chosen:
            return
        moved = sum(1 for uidl in chosen if self.storage.move_to_trash(uidl))
        if moved:
            self._notify_lan_change()
        self.checked_uids.difference_update(chosen)
        self.selected_uidl = None
        self.refresh_list()
        self.status.config(text=f"Moved {moved} email(s) to Deleted")

    def restore_checked(self):
        if self.current_folder not in ("trash", "scam"):
            messagebox.showinfo("Restore Checked", "Open Deleted or Scam Review and check the emails to restore.", parent=self.root)
            return
        chosen = self._checked_in_folder()
        if not chosen:
            messagebox.showinfo("Restore Checked", "Check one or more deleted emails first.", parent=self.root)
            return
        restore_one = self.storage.restore_from_scam if self.current_folder == "scam" else self.storage.restore
        restored = sum(1 for uidl in chosen if restore_one(uidl))
        if restored:
            self._notify_lan_change()
        self.checked_uids.difference_update(chosen)
        self.selected_uidl = None
        self.refresh_list()
        self.status.config(text=f"Restored {restored} email(s)")

    def save_checked(self):
        if self.current_folder != "trash":
            messagebox.showinfo("Save Checked", "Open Deleted and check the emails to save permanently.", parent=self.root)
            return
        chosen = self._checked_in_folder()
        if not chosen:
            messagebox.showinfo("Save Checked", "Check one or more deleted emails first.", parent=self.root)
            return
        if not messagebox.askyesno(
            "Save Multiple Emails",
            f"Move {len(chosen)} selected email(s) into Saved Archive and keep them on this computer?",
            parent=self.root,
        ):
            return
        saved = sum(1 for uidl in chosen if self.storage.save_permanently(uidl))
        if saved:
            self._notify_lan_change()
        self.checked_uids.difference_update(chosen)
        self.selected_uidl = None
        self.refresh_list()
        self.status.config(text=f"Saved {saved} email(s) permanently")

    def show_connection_details(self):
        log_text = "No connection log has been created yet."
        try:
            if CONNECTION_LOG.exists():
                log_text = CONNECTION_LOG.read_text(encoding="utf-8", errors="replace")[-8000:]
        except OSError as exc:
            log_text = f"Could not read connection log: {exc}"

        window = tk.Toplevel(self.root)
        window.title("NetZero Connection Details")
        window.geometry("760x430")
        window.transient(self.root)
        frame = ttk.Frame(window, padding=10)
        frame.pack(fill="both", expand=True)
        ttk.Label(
            frame,
            text="Latest synchronization result (credentials and message contents are not logged):",
            wraplength=720,
        ).pack(anchor="w", pady=(0, 6))
        text_box = tk.Text(frame, wrap="word", font=("Consolas", 9))
        text_box.pack(fill="both", expand=True)
        text_box.insert("1.0", self.last_sync_error + "\n\n--- Connection log ---\n" + log_text)
        text_box.config(state="disabled")
        ttk.Label(
            frame,
            text=f"Log file: {CONNECTION_LOG}",
            wraplength=720,
        ).pack(anchor="w", pady=(6, 0))

    def _start_lan_sync(self):
        """Start/restart the encrypted LAN sync service for the active account."""
        if self.lan_manager is not None:
            try:
                self.lan_manager.stop()
            except Exception:
                pass
            self.lan_manager = None

        config = read_json(CONFIG_FILE, {})
        if not bool(config.get("lan_sync_enabled", True)):
            self.lan_status_label.config(text="LAN: disabled")
            return
        if LanSyncManager is None:
            self.lan_status_label.config(text="LAN: unavailable (missing cryptography)")
            self.status.config(text="LAN sync unavailable: " + (_LAN_IMPORT_ERROR_TEXT or "install cryptography"))
            return
        if not self.account:
            self.lan_status_label.config(text="LAN: waiting for account")
            return
        try:
            pairing = load_lan_sync_pair(create_if_missing=True)
            self.lan_manager = LanSyncManager(
                BASE,
                pairing["group_id"],
                pairing["key"],
                storage_lock=STORAGE_LOCK,
                on_change=self._lan_data_changed,
                on_status=self._lan_status_changed,
            )
            self.lan_manager.start()
            self.lan_status_label.config(text="LAN: discovering peers (encrypted)")
            self.status.config(text="Encrypted LAN sync is starting; POP3 election will finish shortly...")
        except Exception as exc:
            self.lan_manager = None
            self.lan_status_label.config(text="LAN: startup failed")
            self.status.config(text=f"LAN sync could not start: {str(exc)[:160]}")

    def _lan_status_changed(self, message):
        if self.shutting_down:
            return
        def apply():
            if self.shutting_down:
                return
            short = message.replace("LAN sync: ", "")
            self.lan_status_label.config(text=("LAN: " + short)[:105])
        try:
            self.root.after(0, apply)
        except tk.TclError:
            pass

    def _notify_lan_change(self):
        manager = self.lan_manager
        if manager is not None:
            try:
                manager.notify_local_change()
            except Exception:
                pass

    def _lan_data_changed(self):
        if self.shutting_down:
            return
        def apply():
            if self.shutting_down:
                return
            self.storage.reload()
            self.refresh_list()
            self._start_pending_attachment_scans()
            if self.lan_manager is not None:
                self.lan_manager.notify_local_change()
        try:
            self.root.after(0, apply)
        except tk.TclError:
            pass

    def _poll_lan_events(self):
        if self.shutting_down:
            return
        manager = self.lan_manager
        if manager is not None:
            try:
                # The LAN service is monitored even while the user is idle.
                # This second-line watchdog repairs dead listener/worker threads
                # if the manager's own supervisor ever exits unexpectedly.
                manager.ensure_running()
                manager.maintain_pop_lease()
                manager.maintain_smtp_lease()
                health = manager.service_diagnostics()
                settled, is_leader, detail = manager.election_status()
                if not health.get("ready"):
                    self.lan_status_label.config(text="LAN: listener recovering; POP paused")
                elif settled:
                    peers = len(manager.active_peers(verified_only=True))
                    if is_leader and peers == 0:
                        self.lan_status_label.config(text="LAN: solo POP3 downloader; watching for peers")
                    else:
                        self.lan_status_label.config(text=f"LAN: {'POP downloader' if is_leader else 'peer sync'} | {peers} peer(s)")
                else:
                    self.lan_status_label.config(text=("LAN: " + detail)[:105])
                if manager.consume_pop_request() and settled and is_leader and not self.sync_running:
                    self.status.config(text="Another NetZero Mail computer requested a POP3 check.")
                    self.sync_mail(background=True)
            except Exception as exc:
                self.lan_status_label.config(text=f"LAN: error ({str(exc)[:50]})")
        try:
            self.lan_poll_job_id = self.root.after(3000, self._poll_lan_events)
        except tk.TclError:
            self.lan_poll_job_id = None

    def show_lan_diagnostics(self):
        """Display listener/worker health and recent peer heartbeat data."""
        manager = self.lan_manager
        window = tk.Toplevel(self.root)
        window.title("NetZero Mail - LAN Diagnostics")
        window.geometry("700x480")
        window.minsize(560, 340)
        window.transient(self.root)
        frame = ttk.Frame(window, padding=12)
        frame.pack(fill="both", expand=True)
        ttk.Label(frame, text="LAN Service Diagnostics", font=("Segoe UI", 15, "bold")).pack(anchor="w")
        text_frame = ttk.Frame(frame)
        text_frame.pack(fill="both", expand=True, pady=10)
        report = tk.Text(text_frame, wrap="word", font=("Consolas", 9), height=18)
        scroll = ttk.Scrollbar(text_frame, orient="vertical", command=report.yview)
        report.configure(yscrollcommand=scroll.set, state="normal")
        report.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")

        def refresh():
            report.configure(state="normal")
            report.delete("1.0", "end")
            if manager is None:
                report.insert("end", "LAN manager is not running.\n")
            else:
                try:
                    data = manager.lan_diagnostics()
                except Exception as exc:
                    data = {"error": str(exc)}
                lines = [
                    f"Overall ready: {data.get('ready', False)}",
                    f"Status: {data.get('status', 'unknown')}",
                    f"LAN protocol: {data.get('protocol', 'unknown')} | Sync group: {data.get('sync_group_id_prefix', 'unknown')}",
                    f"Error: {data.get('error') or 'None'}",
                    f"TCP listener :{data.get('tcp_port')}: {data.get('tcp_listener')}",
                    f"UDP listener :{data.get('udp_port')}: {data.get('udp_listener')}",
                    f"Encrypted beacon interval: {data.get('discovery_interval_seconds')} sec",
                    f"Authenticated heartbeat interval: {data.get('heartbeat_interval_seconds')} sec",
                    f"Mailbox/contact sync interval: {data.get('sync_interval_seconds')} sec",
                    f"Advertiser worker: {data.get('advertiser')}",
                    f"Heartbeat worker: {data.get('heartbeat_worker')}",
                    f"Mailbox sync worker: {data.get('sync_worker')}",
                    f"Watchdog worker: {data.get('supervisor')}",
                    f"Peers: {data.get('peer_count', 0)} discovered; {data.get('verified_peer_count', 0)} authenticated",
                    f"Peer membership converged: {data.get('peer_view_converged', False)} | stable {data.get('peer_view_stable_seconds', 0):.1f}s",
                    f"Election data stable: {data.get('candidate_view_stable', False)} | {data.get('candidate_stable_seconds', 0):.1f}s",
                    f"Last beacon sent: {data.get('last_discovery_sent_seconds_ago')}s ago",
                    f"UDP send: {data.get('discovery_send_count', 0)} / {data.get('discovery_target_count', 0)} targets | failures={data.get('discovery_send_failures', 0)}",
                    f"UDP receive: packets={data.get('discovery_packets_received', 0)} | accepted={data.get('discovery_beacons_accepted', 0)} | auth failures={data.get('discovery_auth_failures', 0)} | invalid={data.get('discovery_invalid_packets', 0)}",
                    f"UDP send error: {data.get('discovery_send_error') or 'None'}",
                    f"UDP receive error: {data.get('discovery_receive_error') or 'None'}",
                    f"Last rejected beacon: IP={data.get('last_discovery_rejected_ip') or 'None'} | type={data.get('last_discovery_rejected_type') or 'None'} | size={data.get('last_discovery_rejected_size', 0)} bytes",
                    f"Rejected beacons by sender: {', '.join(f"{ip}={count}" for ip, count in data.get('discovery_rejections_by_ip', {}).items()) or 'None'}",
                    f"Own broadcast packets ignored: {data.get('discovery_self_packets_ignored', 0)}",
                    f"Broadcast targets: {', '.join(data.get('discovery_targets', []))}",
                    f"Last beacon received: {data.get('last_discovery_received_seconds_ago')}s ago",
                    f"Last heartbeat cycle: {data.get('last_heartbeat_cycle_seconds_ago')}s ago",
                    f"Known peer view: {', '.join(data.get('peer_view', []))}",
                    f"Election settled: {data.get('election_settled', False)} | downloader: {data.get('election_is_downloader', False)}",
                    f"Solo downloader mode: {data.get('solo_downloader_mode', False)}",
                    f"Election detail: {data.get('election_detail', 'unknown')}",
                    "",
                    "PEERS",
                ]
                for peer in data.get("peers", []):
                    lines.append(
                        f"- {peer.get('node_id')} @ {peer.get('ip')} | "
                        f"verified={peer.get('verified')} | "
                        f"beacon age={peer.get('last_seen_seconds')}s | "
                        f"heartbeat age={peer.get('last_heartbeat_seconds')}s | "
                        f"peer-view size={peer.get('peer_view_count', 0)} | "
                        f"error={peer.get('error') or 'None'}"
                    )
                lines.extend(["", f"Log: {BASE / 'logs' / 'lan_service.log'}"])
                report.insert("end", "\n".join(lines))
            report.configure(state="disabled")

        buttons = ttk.Frame(frame)
        buttons.pack(fill="x")
        ttk.Button(buttons, text="Refresh", command=refresh).pack(side="left")
        ttk.Button(buttons, text="Copy Report", command=lambda: self.root.clipboard_append(report.get("1.0", "end-1c"))).pack(side="left", padx=6)
        ttk.Button(buttons, text="Close", command=window.destroy).pack(side="right")
        refresh()

        def periodic_refresh():
            if not window.winfo_exists():
                return
            refresh()
            try:
                window.after(2500, periodic_refresh)
            except tk.TclError:
                pass

        window.after(2500, periodic_refresh)

    def lan_settings(self):
        config = read_json(CONFIG_FILE, {})
        try:
            pairing = load_lan_sync_pair(create_if_missing=True)
        except Exception as exc:
            messagebox.showerror("LAN pairing key", str(exc), parent=self.root)
            return

        window = tk.Toplevel(self.root)
        window.title("Encrypted LAN Synchronization")
        window.geometry("620x510")
        window.minsize(560, 450)
        window.transient(self.root)
        frame = ttk.Frame(window, padding=18)
        frame.pack(fill="both", expand=True)

        enabled = tk.BooleanVar(value=bool(config.get("lan_sync_enabled", True)))
        ttk.Label(frame, text="Share this mailbox across your computers", font=("Segoe UI", 15, "bold")).pack(anchor="w", pady=(0, 8))
        ttk.Checkbutton(frame, text="Enable encrypted LAN synchronization", variable=enabled).pack(anchor="w", pady=5)

        key_frame = ttk.LabelFrame(frame, text="Independent LAN pairing key", padding=10)
        key_frame.pack(fill="x", pady=(8, 10))
        ttk.Label(
            key_frame,
            text="This random key is separate from your NetZero email address and password. "
                 "It is stored encrypted on this Windows account. Use the setup code to add another PC.",
            wraplength=545, justify="left",
        ).pack(anchor="w", pady=(0, 8))
        code_status = ttk.Label(key_frame, text=f"Sync group: {pairing['group_id'][:8]}…  |  Key: 256-bit random key")
        code_status.pack(anchor="w", pady=(0, 8))

        def copy_setup_code():
            try:
                current = load_lan_sync_pair(create_if_missing=True)
                code = make_lan_setup_code(current)
                window.clipboard_clear()
                window.clipboard_append(code)
                window.update_idletasks()
                messagebox.showinfo(
                    "Setup code copied",
                    "The LAN setup code was copied to the clipboard. On the other PC, open LAN Settings → Import setup code and paste it there. "
                    "Anyone with this code can join this sync group, so share it only with your own trusted computer.",
                    parent=window,
                )
            except Exception as exc:
                messagebox.showerror("Copy setup code", str(exc), parent=window)

        def import_setup_code():
            dialog = tk.Toplevel(window)
            dialog.title("Import LAN setup code")
            dialog.geometry("540x250")
            dialog.transient(window)
            dialog.grab_set()
            inner = ttk.Frame(dialog, padding=12)
            inner.pack(fill="both", expand=True)
            ttk.Label(inner, text="Paste the setup code copied from the other PC:").pack(anchor="w", pady=(0, 6))
            code_box = tk.Text(inner, height=4, wrap="word")
            code_box.pack(fill="both", expand=True)

            def apply_import():
                code = code_box.get("1.0", "end").strip()
                try:
                    imported = parse_lan_setup_code(code)
                except Exception as exc:
                    messagebox.showerror("Invalid setup code", str(exc), parent=dialog)
                    return
                if not messagebox.askyesno(
                    "Replace LAN pairing key?",
                    "This computer will join the imported sync group. Its current pairing key will be replaced. Continue?",
                    parent=dialog,
                ):
                    return
                try:
                    save_lan_sync_pair(imported)
                    self._start_lan_sync()
                    code_status.config(text=f"Sync group: {imported['group_id'][:8]}…  |  Key: 256-bit random key")
                    dialog.destroy()
                    messagebox.showinfo("LAN key imported", "This PC is now configured to join the other PC's LAN sync group. Update both computers to NetZero Mail 1.7.1 for the new solo-downloader behavior.", parent=window)
                except Exception as exc:
                    messagebox.showerror("Import failed", str(exc), parent=dialog)

            buttons = ttk.Frame(inner)
            buttons.pack(fill="x", pady=(8, 0))
            ttk.Button(buttons, text="Import", command=apply_import).pack(side="right")
            ttk.Button(buttons, text="Cancel", command=dialog.destroy).pack(side="right", padx=6)

        def generate_new_key():
            if not messagebox.askyesno(
                "Generate a new LAN key?",
                "This creates a different sync group on this PC. Other PCs will stop connecting until they import the new setup code. Continue?",
                parent=window,
            ):
                return
            try:
                fresh = {"group_id": secrets.token_hex(16), "key": secrets.token_hex(32)}
                save_lan_sync_pair(fresh)
                code_status.config(text=f"Sync group: {fresh['group_id'][:8]}…  |  Key: 256-bit random key")
                self._start_lan_sync()
                messagebox.showinfo("New LAN key created", "A new random key was created. Click Copy setup code and import it on every other PC that should sync.", parent=window)
            except Exception as exc:
                messagebox.showerror("New key failed", str(exc), parent=window)

        key_buttons = ttk.Frame(key_frame)
        key_buttons.pack(fill="x")
        ttk.Button(key_buttons, text="Copy setup code", command=copy_setup_code).pack(side="left")
        ttk.Button(key_buttons, text="Import setup code", command=import_setup_code).pack(side="left", padx=6)
        ttk.Button(key_buttons, text="Generate new key", command=generate_new_key).pack(side="left")

        explanation = (
            "How to connect two PCs:\n"
            "1. On the first PC, click Copy setup code.\n"
            "2. On the second PC, open this screen, click Import setup code, and paste it.\n"
            "3. Repeat the import on any additional PC that should join this group.\n\n"
            "The setup code contains a random 256-bit encryption key and a random group ID. "
            "The key is encrypted at rest with Windows DPAPI. It is not derived from or sent with the NetZero password. "
            "Use this only between trusted computers that access the same mailbox.\n\n"
            "The freshest connected computer is elected as the only POP3 downloader. If no other paired client is found "
            "after startup discovery, this PC temporarily downloads mail by itself while continuing to search. "
            "When another paired client appears, POP3 pauses until authentication and the normal single-downloader "
            "election finish. Other computers receive mailbox, read/star state, Outbox, and contacts over encrypted "
            "LAN sync. If a peer is detected but authentication or membership convergence fails, POP3 remains paused.\n\n"
            "Allow NetZeroMail.exe through Windows Defender Firewall on Private networks for TCP 49751 and UDP 49752. "
            "Do not enable LAN sync on public Wi-Fi. Update all computers to the same 1.7.1 release for consistent "
            "solo-downloader behavior. Version 1.7.0 uses the same protocol 6 pairing keys and can communicate, "
            "but does not include this solo fallback. Version 1.6.7 uses the old account-derived protocol and "
            "cannot connect to this version."
        )
        ttk.Label(frame, text=explanation, wraplength=565, justify="left").pack(fill="both", expand=True, pady=6)

        def save():
            updated = read_json(CONFIG_FILE, {})
            updated["lan_sync_enabled"] = bool(enabled.get())
            write_json(CONFIG_FILE, updated)
            self._start_lan_sync()
            window.destroy()
        buttons = ttk.Frame(frame)
        buttons.pack(fill="x", side="bottom", pady=(8, 0))
        ttk.Button(buttons, text="Save", command=save).pack(side="right")
        ttk.Button(buttons, text="Cancel", command=window.destroy).pack(side="right", padx=6)
        ttk.Button(buttons, text="Diagnostics", command=self.show_lan_diagnostics).pack(side="left")

    def get_contacts(self):
        data = read_json(CONTACTS_FILE, {"contacts": {}, "tombstones": {}})
        contacts = data.get("contacts", {}) if isinstance(data, dict) else {}
        if not isinstance(contacts, dict):
            return []
        return sorted(
            [dict(value, email=value.get("email", key)) for key, value in contacts.items() if isinstance(value, dict)],
            key=lambda item: (item.get("name", "").casefold(), item.get("email", "").casefold()),
        )

    def open_contacts(self):
        window = tk.Toplevel(self.root)
        window.title("NetZero Mail Contacts")
        window.geometry("620x440")
        window.minsize(500, 320)
        window.transient(self.root)
        frame = ttk.Frame(window, padding=12)
        frame.pack(fill="both", expand=True)
        ttk.Label(frame, text="Contacts", font=("Segoe UI", 16, "bold")).pack(anchor="w", pady=(0, 8))
        tree = ttk.Treeview(frame, columns=("name", "email"), show="headings", selectmode="browse")
        tree.heading("name", text="Name")
        tree.heading("email", text="Email address")
        tree.column("name", width=190)
        tree.column("email", width=340)
        tree.pack(fill="both", expand=True)

        def refresh():
            tree.delete(*tree.get_children())
            for contact in self.get_contacts():
                tree.insert("", "end", iid=contact["email"], values=(contact.get("name", ""), contact["email"]))

        def edit_contact(existing=None):
            dialog = tk.Toplevel(window)
            dialog.title("Edit Contact" if existing else "Add Contact")
            dialog.geometry("380x210")
            dialog.transient(window)
            box = ttk.Frame(dialog, padding=14)
            box.pack(fill="both", expand=True)
            ttk.Label(box, text="Name:").pack(anchor="w")
            name_entry = ttk.Entry(box)
            name_entry.pack(fill="x", pady=(2, 8))
            ttk.Label(box, text="Email address:").pack(anchor="w")
            email_entry = ttk.Entry(box)
            email_entry.pack(fill="x", pady=(2, 10))
            if existing:
                name_entry.insert(0, existing.get("name", ""))
                email_entry.insert(0, existing.get("email", ""))

            def save():
                name = name_entry.get().strip()
                email = email_entry.get().strip().casefold()
                if not email or not re.fullmatch(r"[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+", email):
                    messagebox.showerror("Contact", "Enter a valid email address.", parent=dialog)
                    return
                with STORAGE_LOCK:
                    data = read_json(CONTACTS_FILE, {"contacts": {}, "tombstones": {}})
                    data.setdefault("contacts", {})
                    data.setdefault("tombstones", {})
                    if existing:
                        old_email = str(existing.get("email", "")).strip().casefold()
                        if old_email and old_email != email:
                            data["contacts"].pop(old_email, None)
                            data["tombstones"][old_email] = datetime.now(timezone.utc).isoformat()
                    data["contacts"][email] = {"name": name[:200], "email": email, "updated_at": datetime.now(timezone.utc).isoformat()}
                    data["tombstones"].pop(email, None)
                    write_json(CONTACTS_FILE, data)
                if self.lan_manager:
                    self.lan_manager.notify_local_change()
                refresh()
                dialog.destroy()
            ttk.Button(box, text="Save Contact", command=save).pack(anchor="e")

        def add():
            edit_contact()

        def edit():
            selected = tree.selection()
            if not selected:
                return
            data = next((item for item in self.get_contacts() if item["email"] == selected[0]), None)
            if data:
                edit_contact(data)

        def delete():
            selected = tree.selection()
            if not selected:
                return
            email = selected[0]
            if not messagebox.askyesno("Delete Contact", f"Delete {email} from synced contacts?", parent=window):
                return
            with STORAGE_LOCK:
                data = read_json(CONTACTS_FILE, {"contacts": {}, "tombstones": {}})
                data.setdefault("contacts", {}).pop(email, None)
                data.setdefault("tombstones", {})[email] = datetime.now(timezone.utc).isoformat()
                write_json(CONTACTS_FILE, data)
            if self.lan_manager:
                self.lan_manager.notify_local_change()
            refresh()

        buttons = ttk.Frame(frame)
        buttons.pack(fill="x", pady=(8, 0))
        ttk.Button(buttons, text="Add", command=add).pack(side="left", padx=3)
        ttk.Button(buttons, text="Edit", command=edit).pack(side="left", padx=3)
        ttk.Button(buttons, text="Delete", command=delete).pack(side="left", padx=3)
        ttk.Label(buttons, text="Contacts sync automatically over encrypted LAN").pack(side="right")
        tree.bind("<Double-1>", lambda _e: edit())
        refresh()

    def initialize_account(self):
        config = read_json(CONFIG_FILE, {})
        self.background_enabled = bool(config.get("background_enabled", self.background_enabled))
        self._update_background_button()
        username = config.get("username", "")
        email_address = config.get("email", "")
        password = None
        if username and email_address:
            try:
                password = load_password()
            except Exception:
                password = None
        if username and email_address and password:
            self.account = NetZeroAccount(username, email_address, password)
            self.status.config(text=f"Account: {email_address} | Initializing encrypted LAN sync...")
            self.refresh_list()
            self._start_lan_sync()
            # Allow LAN discovery/election before any machine attempts POP3.
            if self.background_enabled:
                self.root.after(11_500, lambda: self.sync_mail(background=True))
            else:
                self.status.config(text=f"Account: {email_address} | Automatic checks are paused")
            self.root.after(12_000, lambda: self.process_outbox(force=False))
        else:
            self.account_settings(initial=True)

    def account_settings(self, initial=False):
        config = read_json(CONFIG_FILE, {})
        window = tk.Toplevel(self.root)
        window.title("NetZero Account Settings")
        window.geometry("480x390")
        window.resizable(False, False)
        window.transient(self.root)
        window.grab_set()

        frame = ttk.Frame(window, padding=18)
        frame.pack(fill="both", expand=True)
        ttk.Label(frame, text="NetZero Account", font=("Segoe UI", 15, "bold")).pack(anchor="w", pady=(0, 12))

        ttk.Label(frame, text="NetZero Member ID (without @netzero.com):").pack(anchor="w")
        username_entry = ttk.Entry(frame)
        username_entry.pack(fill="x", pady=(3, 9))
        username_entry.insert(0, config.get("username", ""))

        ttk.Label(frame, text="Full email address:").pack(anchor="w")
        email_entry = ttk.Entry(frame)
        email_entry.pack(fill="x", pady=(3, 9))
        email_entry.insert(0, config.get("email", ""))

        ttk.Label(frame, text="NetZero password:").pack(anchor="w")
        password_entry = ttk.Entry(frame, show="*")
        password_entry.pack(fill="x", pady=(3, 8))

        remember_var = tk.BooleanVar(value=PASSWORD_FILE.exists())
        ttk.Checkbutton(frame, text="Remember password securely on this Windows account", variable=remember_var).pack(anchor="w", pady=5)
        lan_var = tk.BooleanVar(value=bool(config.get("lan_sync_enabled", True)))
        ttk.Checkbutton(frame, text="Enable encrypted LAN sync for this email account", variable=lan_var).pack(anchor="w", pady=3)
        ttk.Label(
            frame,
            text="Your password is encrypted with Windows DPAPI, not stored in config.json. LAN encryption uses a separate random key managed from LAN Settings. Copy the LAN setup code from one PC and import it on the others.",
            wraplength=410,
        ).pack(anchor="w", pady=8)

        def save_account():
            username = username_entry.get().strip()
            email_address = email_entry.get().strip()
            password = password_entry.get()
            if not username or not email_address or "@" not in email_address:
                messagebox.showerror("Account", "Enter your NetZero Member ID and full email address.", parent=window)
                return
            if password:
                chosen_password = password
            elif self.account and self.account.username == username:
                chosen_password = self.account.password
            elif config.get("username") == username and config.get("email") == email_address:
                try:
                    chosen_password = load_password()
                except Exception:
                    chosen_password = None
            else:
                chosen_password = None
            if not chosen_password:
                messagebox.showerror("Account", "Enter your NetZero password.", parent=window)
                return
            self.account = NetZeroAccount(username, email_address, chosen_password)
            updated_config = read_json(CONFIG_FILE, {})
            updated_config.update({
                "username": username,
                "email": email_address,
                "background_enabled": bool(self.background_enabled),
                "lan_sync_enabled": bool(lan_var.get()),
            })
            write_json(CONFIG_FILE, updated_config)
            try:
                if remember_var.get():
                    save_password(chosen_password)
                else:
                    clear_password()
            except Exception as exc:
                messagebox.showerror("Password storage", str(exc), parent=window)
                return
            self.status.config(text=f"Account: {email_address}")
            window.destroy()
            self.refresh_list()
            self._start_lan_sync()
            self.root.after(11_500, lambda: self.sync_mail(background=True))
            self.root.after(12_000, lambda: self.process_outbox(force=False))

        buttons = ttk.Frame(frame)
        buttons.pack(fill="x", side="bottom", pady=(10, 0))
        ttk.Button(buttons, text="Save Account", command=save_account).pack(side="right")
        if not initial:
            ttk.Button(buttons, text="Cancel", command=window.destroy).pack(side="right", padx=6)

    def _clear_preview(self):
        self.current_email_msg = None
        self.current_html_source = ""
        self.message_meta_label.config(text="")
        self.load_images_button.config(state="disabled")
        if hasattr(self, "report_scam_button"):
            self.report_scam_button.config(state="disabled")
        if hasattr(self, "move_scam_button"):
            self.move_scam_button.config(state="disabled")
            self.move_scam_button.config(text="Move to Scam")
        if self.html_view is not None:
            try:
                self.html_view.load_html("<html><body></body></html>")
            except Exception:
                pass
        if self.preview is not None:
            self.preview.config(state="normal")
            self.preview.delete("1.0", "end")
            self.preview.config(state="disabled")
        if self.email_window is not None:
            try:
                self.email_window.destroy()
            except tk.TclError:
                pass
            self.email_window = None
        for render_dir in (self.current_render_dir, self.email_full_render_dir):
            if render_dir is not None:
                try:
                    shutil.rmtree(render_dir, ignore_errors=True)
                except OSError:
                    pass
            self.current_render_dir = None
        self.preview_notice.config(
            text="Remote images are blocked by default. Inline pictures are displayed when available."
        )

    def change_folder(self, folder):
        self.current_folder = folder
        self.selected_uidl = None
        self._clear_preview()
        self.refresh_list()

    def refresh_list(self):
        self.search_job_id = None
        self.storage.reload()
        self.tree.delete(*self.tree.get_children())
        query = self.search_var.get().strip().casefold() if hasattr(self, "search_var") else ""
        unread_only = bool(self.unread_only_var.get()) if hasattr(self, "unread_only_var") else False

        rows = self.storage.list_messages(self.current_folder)
        column = self.sort_column
        if column == "sender":
            rows.sort(key=lambda item: item[1].get("sender", "").casefold(), reverse=self.sort_reverse)
        elif column == "subject":
            rows.sort(key=lambda item: item[1].get("subject", "").casefold(), reverse=self.sort_reverse)
        else:
            rows.sort(key=lambda item: item[1].get("received", ""), reverse=self.sort_reverse)

        visible_count = 0
        for uidl, info in rows:
            sender = info.get("sender", "")
            subject_text = info.get("subject", "")
            date_text = info.get("date", "")
            is_read = bool(info.get("is_read", True))
            starred = bool(info.get("starred", False))
            searchable = f"{sender} {subject_text} {date_text}".casefold()
            if query and query not in searchable:
                continue
            if unread_only and is_read:
                continue

            subject = subject_text
            scam_info = info.get("scam_detection", {})
            if isinstance(scam_info, dict):
                scam_level = str(scam_info.get("level", "")).lower()
                if scam_level == "confirmed":
                    subject += "  [PUBLIC PHISHING MATCH]"
                elif scam_level == "community":
                    subject += "  [COMMUNITY REPORT]"
            if not is_read:
                subject = "● " + subject
            if self.current_folder == "trash":
                try:
                    expiry = datetime.fromisoformat(info.get("delete_after", ""))
                    days = max(0, (expiry - datetime.now(timezone.utc)).days)
                    subject += f"  [expires in {days} days]"
                except Exception:
                    subject += "  [30-day retention]"
            elif self.current_folder == "outbox":
                attempts = int(info.get("outbox_attempts", 0) or 0)
                if attempts:
                    subject += f"  [retry {attempts}; waiting for SMTP]"
                else:
                    subject += "  [queued]"

            tags = []
            if not is_read:
                tags.append("unread")
            if starred:
                tags.append("starred")
            check_mark = "☑" if uidl in self.checked_uids else "☐"
            self.tree.insert(
                "", "end", iid=uidl,
                values=(check_mark, "★" if starred else "☆", sender, subject, date_text),
                tags=tuple(tags),
            )
            visible_count += 1

        # Retain checks for other folders, but remove IDs that no longer exist.
        all_ids = set(self.storage.data["messages"].keys())
        self.checked_uids.intersection_update(all_ids)
        folder_labels = {
            "inbox": "Inbox",
            "outbox": "Outbox",
            "sent": "Sent",
            "trash": "Deleted",
            "saved": "Saved Archive",
            "scam": "Scam Review",
        }
        for folder, label in folder_labels.items():
            folder_rows = self.storage.list_messages(folder)
            total = len(folder_rows)
            unread = sum(1 for _uidl, info in folder_rows if not bool(info.get("is_read", True)))
            count_text = str(total)
            if unread:
                count_text += f" • {unread} unread"
            self.folder_buttons[folder].config(text=f"{label} ({count_text})")
        self._update_footer(visible_count)

    def _update_footer(self, visible_count=None):
        if not hasattr(self, "footer"):
            return
        if visible_count is None:
            visible_count = len(self.tree.get_children())
        unread = sum(
            1 for _uidl, info in self.storage.list_messages(self.current_folder)
            if not bool(info.get("is_read", True))
        )
        checked = len(self._checked_in_folder()) if hasattr(self, "tree") else 0
        total_bytes = 0
        for folder in (INBOX, SENT, OUTBOX, TRASH, SAVED, SCAM):
            try:
                total_bytes += sum(f.stat().st_size for f in folder.glob("*.eml.gz") if f.is_file())
            except OSError:
                pass
        mb = total_bytes / (1024 * 1024)
        self.footer.config(
            text=(f"Showing {visible_count} | Unread in {self.current_folder}: {unread} | "
                  f"Checked: {checked} | Local email storage: {mb:.1f} MB")
        )

    def _handle_html_link(self, url):
        parsed = urlsplit(str(url))
        if parsed.scheme not in ("http", "https", "mailto"):
            return
        extra_warning = ""
        if parsed.scheme in ("http", "https") and SCAM_INTEL is not None:
            try:
                result = SCAM_INTEL.check_url(str(url))
            except Exception:
                result = {"status": "unknown"}
            if result.get("status") == "confirmed":
                messagebox.showerror(
                    "Known phishing link blocked",
                    "This website is listed in the maintained public phishing feed. NetZero Mail will not open it.\n\n"
                    + str(result.get("domain", "")),
                    parent=self.root,
                )
                return
            if result.get("status") == "community":
                extra_warning = (
                    "\n\nCOMMUNITY WARNING (not independently confirmed): "
                    + str(result.get("domain", "")) + ". Treat this link with extra caution."
                )
        if not messagebox.askyesno(
            "Open Email Link?",
            "Email links can lead to unsafe websites. Only continue if you trust the sender."
            + extra_warning + "\n\nOpen this link?\n" + str(url)[:500],
            parent=self.root,
        ):
            return
        try:
            webbrowser.open(str(url))
        except Exception as exc:
            messagebox.showerror("Open Link", str(exc), parent=self.root)

    def _render_current_email(self, allow_remote_images=False):
        if self.current_email_msg is None or not self.selected_uidl:
            return
        render_dir = RENDER_CACHE / uidl_key(self.selected_uidl)
        if self.current_render_dir is not None and self.current_render_dir != render_dir:
            try:
                shutil.rmtree(self.current_render_dir, ignore_errors=True)
            except OSError:
                pass
        render_dir.mkdir(parents=True, exist_ok=True)
        self.current_render_dir = render_dir
        rendered, has_html = render_safe_email_html(
            self.current_email_msg,
            render_dir,
            allow_remote_images=allow_remote_images,
        )
        if self.html_view is not None:
            self.html_view.load_html(rendered, base_url=render_dir.resolve().as_uri() + "/")
        elif self.preview is not None:
            _html_source, plain_source = extract_html_and_plain(self.current_email_msg)
            display = plain_source or get_message_body(self.current_email_msg)
            self.preview.config(state="normal")
            self.preview.delete("1.0", "end")
            self.preview.insert("1.0", display)
            self.preview.config(state="disabled")
        self.load_images_button.config(state="normal" if has_html and not allow_remote_images else "disabled")

    def load_remote_images(self):
        if self.current_email_msg is None or not self.current_html_source:
            return
        approved = messagebox.askyesno(
            "Privacy Warning",
            "Load images hosted on the internet for this email?\n\nRemote images can tell the sender that the message was opened and may reveal your IP address. Scripts and active content will remain disabled.",
            parent=self.root,
        )
        if approved:
            try:
                self._render_current_email(allow_remote_images=True)
                self.preview_notice.config(text="Remote images were enabled for this message only. Scripts and embedded objects remain blocked.")
            except Exception as exc:
                messagebox.showerror("HTML Email", str(exc), parent=self.root)

    def select_email(self, _event=None):
        selection = self.tree.selection()
        if not selection:
            return
        uidl = selection[0]
        self.selected_uidl = uidl
        folder_map = {"inbox": INBOX, "outbox": OUTBOX, "sent": SENT, "trash": TRASH, "saved": SAVED, "scam": SCAM}
        path = message_path(uidl, folder_map[self.current_folder])
        if not path.exists():
            return
        try:
            msg = load_compressed_message(path)
            self.current_email_msg = msg
            self.current_html_source, _plain = extract_html_and_plain(msg)
            lines = [
                f"From: {decode_header_text(msg.get('From', ''))}",
                f"To: {decode_header_text(msg.get('To', ''))}",
                f"Cc: {decode_header_text(msg.get('Cc', ''))}",
                f"Subject: {decode_header_text(msg.get('Subject', ''))}",
                f"Date: {get_email_date(msg)}",
            ]
            info = self.storage.data["messages"].get(uidl, {})
            if self.current_folder == "trash":
                lines.extend([
                    f"Deleted: {info.get('deleted_at', '')}",
                    f"Server/local deletion deadline: {info.get('delete_after', '')}",
                ])
            self.message_meta_label.config(
                text=(
                    f"From: {decode_header_text(msg.get('From', ''))}    "
                    f"To: {decode_header_text(msg.get('To', ''))}    "
                    f"Subject: {decode_header_text(msg.get('Subject', ''))}\n"
                    f"Date: {get_email_date(msg)}"
                )
            )
            attachments = get_attachments(msg)
            warnings = []
            for name, part in attachments:
                risk, issues = inspect_attachment(name, part)
                if issues:
                    warnings.append(f"{safe_attachment_name(name)}: " + " ".join(issues))
            if warnings:
                summary = f"{len(attachments)} attachment(s); filename/content warnings: " + " | ".join(warnings[:4])
            elif attachments:
                summary = f"{len(attachments)} attachment(s); basic filename and file-signature checks found no obvious warning."
            else:
                summary = "No attachments."
            if self.current_html_source and self.html_view is None:
                privacy_note = "HTML viewer unavailable; displaying plain-text fallback."
            elif self.current_html_source:
                privacy_note = "Remote images blocked; inline images may display."
            else:
                privacy_note = "Plain-text email."
            self.current_email_privacy_note = privacy_note
            self.current_attachment_base_summary = summary
            scan_summary = self._attachment_scan_summary(attachments, info, msg)
            scam_summary = self._scam_summary(msg, info)
            self.move_scam_button.config(
                text="Restore from Scam" if self.current_folder == "scam" else "Move to Scam",
                state="normal",
            )
            try:
                reportable = bool(SCAM_INTEL and SCAM_INTEL.analyze_message(msg).get("links"))
            except Exception:
                reportable = False
            self.report_scam_button.config(state="normal" if reportable else "disabled")
            self.preview_notice.config(
                text=" ".join(value for value in (privacy_note, summary, scan_summary, scam_summary) if value)
            )
            self._render_current_email(allow_remote_images=False)
            self.open_email_full_window(uidl, msg)
            if self.current_folder == "inbox" and not bool(info.get("is_read", True)):
                self.storage.set_read(uidl, True)
                self._notify_lan_change()
                self.refresh_list()
                if self.tree.exists(uidl):
                    self.tree.selection_set(uidl)
                    self.tree.focus(uidl)
        except Exception as exc:
            messagebox.showerror("Email preview", str(exc), parent=self.root)

    def open_email_full_window(self, uidl, msg):
        """Open the selected email in a maximized, scrollable reading window."""
        if self.email_window is not None:
            try:
                if self.email_window.winfo_exists() and self.email_window_uidl == uidl:
                    self.email_window.deiconify()
                    self.email_window.lift()
                    return
                self.email_window.destroy()
            except tk.TclError:
                pass
            self.email_window = None
        if self.email_full_render_dir is not None:
            shutil.rmtree(self.email_full_render_dir, ignore_errors=True)
        self.email_full_html = None
        self.email_full_text = None
        self.email_full_notice = None

        render_dir = RENDER_CACHE / ("full_" + uidl_key(uidl))
        render_dir.mkdir(parents=True, exist_ok=True)
        self.email_full_render_dir = render_dir
        self.email_window_uidl = uidl

        win = tk.Toplevel(self.root)
        self.email_window = win
        win.title(decode_header_text(msg.get("Subject", "Email")) or "Email")
        win.minsize(760, 520)
        try:
            win.state("zoomed")
        except tk.TclError:
            win.geometry(f"{max(760, self.root.winfo_screenwidth()-80)}x{max(520, self.root.winfo_screenheight()-100)}+20+20")

        def close_reader():
            try:
                win.destroy()
            except tk.TclError:
                pass
            # Clear the row selection so clicking the same message again
            # reopens the full-window reader after it has been closed.
            try:
                if self.tree.exists(uidl):
                    self.tree.selection_remove(uidl)
            except (tk.TclError, AttributeError):
                pass
            if self.email_window is win:
                self.email_window = None
                self.email_window_uidl = None
                self.email_full_html = None
                self.email_full_text = None
                self.email_full_notice = None
                if self.email_full_render_dir is not None:
                    shutil.rmtree(self.email_full_render_dir, ignore_errors=True)
                self.email_full_render_dir = None

        win.protocol("WM_DELETE_WINDOW", close_reader)

        outer = ttk.Frame(win, padding=12)
        outer.pack(fill="both", expand=True)
        outer.columnconfigure(0, weight=1)
        outer.rowconfigure(3, weight=1)

        top = ttk.Frame(outer)
        top.grid(row=0, column=0, sticky="ew", pady=(0, 8))
        ttk.Button(top, text="← Back to Mail", command=close_reader).pack(side="left")
        ttk.Label(top, text="Email Message", font=("Segoe UI", 15, "bold")).pack(side="left", padx=12)

        subject = decode_header_text(msg.get("Subject", "(No subject)"))
        ttk.Label(
            outer,
            text=subject,
            font=("Segoe UI", 16, "bold"),
            wraplength=max(600, win.winfo_screenwidth()-100),
            justify="left",
        ).grid(row=1, column=0, sticky="ew", pady=(0, 6))

        meta_text = (
            f"From: {decode_header_text(msg.get('From', ''))}\n"
            f"To: {decode_header_text(msg.get('To', ''))}\n"
            f"Cc: {decode_header_text(msg.get('Cc', ''))}\n"
            f"Date: {get_email_date(msg)}"
        )
        meta = ttk.Label(outer, text=meta_text, justify="left", wraplength=max(600, win.winfo_screenwidth()-100))
        meta.grid(row=2, column=0, sticky="ew", pady=(0, 8))

        body_toolbar = ttk.Frame(outer)
        body_toolbar.grid(row=3, column=0, sticky="nsew")
        body_toolbar.rowconfigure(1, weight=1)
        body_toolbar.columnconfigure(0, weight=1)

        notice = ttk.Label(
            body_toolbar,
            text="Remote images are blocked by default. Inline pictures can load from the local message cache.",
            wraplength=900,
        )
        notice.grid(row=0, column=0, sticky="ew", pady=(0, 5))
        self.email_full_notice = notice

        body_host = ttk.Frame(body_toolbar)
        body_host.grid(row=1, column=0, sticky="nsew")
        body_host.rowconfigure(0, weight=1)
        body_host.columnconfigure(0, weight=1)

        html_widget = None
        if HtmlFrame is not None:
            try:
                html_widget = HtmlFrame(
                    body_host,
                    messages_enabled=False,
                    images_enabled=True,
                    stylesheets_enabled=True,
                    forms_enabled=False,
                    objects_enabled=False,
                    javascript_enabled=False,
                    events_enabled=False,
                    caches_enabled=False,
                    request_timeout=8,
                    vertical_scrollbar="auto",
                    horizontal_scrollbar="auto",
                    textwrap=True,
                    on_link_click=self._handle_html_link,
                )
                html_widget.grid(row=0, column=0, sticky="nsew")
                self.email_full_html = html_widget
            except Exception:
                html_widget = None

        if html_widget is None:
            text_widget = tk.Text(body_host, wrap="word", font=("Segoe UI", 11), undo=False)
            ybar = ttk.Scrollbar(body_host, orient="vertical", command=text_widget.yview)
            xbar = ttk.Scrollbar(body_host, orient="horizontal", command=text_widget.xview)
            text_widget.configure(yscrollcommand=ybar.set, xscrollcommand=xbar.set)
            text_widget.grid(row=0, column=0, sticky="nsew")
            ybar.grid(row=0, column=1, sticky="ns")
            xbar.grid(row=1, column=0, sticky="ew")
            _html, plain = extract_html_and_plain(msg)
            text_widget.insert("1.0", plain or get_message_body(msg))
            text_widget.configure(state="disabled")
            self.email_full_text = text_widget
            notice.config(text="Rich HTML renderer unavailable; showing plain text. Use the scrollbars to read the full message.")

        _html_source, _plain_source = extract_html_and_plain(msg)
        has_html = bool(_html_source)

        def load_remote_for_reader():
            approved = messagebox.askyesno(
                "Privacy Warning",
                "Load remote images for this message? The sender may learn that it was opened and may receive your IP address. Scripts and active content remain disabled.",
                parent=win,
            )
            if not approved:
                return
            try:
                rendered, _ = render_safe_email_html(msg, render_dir, allow_remote_images=True)
                if self.email_full_html is not None and self.email_window is win:
                    self.email_full_html.load_html(rendered, base_url=render_dir.resolve().as_uri() + "/")
                notice.config(text="Remote images enabled for this message only. Active content remains disabled.")
            except Exception as exc:
                messagebox.showerror("HTML Email", str(exc), parent=win)

        if html_widget is not None:
            if has_html:
                rendered, _has_html = render_safe_email_html(msg, render_dir, allow_remote_images=False)
                html_widget.load_html(rendered, base_url=render_dir.resolve().as_uri() + "/")
                ttk.Button(body_toolbar, text="Load Remote Images", command=load_remote_for_reader).grid(row=2, column=0, sticky="e", pady=(5, 0))
            else:
                _html, plain = extract_html_and_plain(msg)
                plain_display = plain or get_message_body(msg)
                safe_plain_html = (
                    "<html><body style='font-family: Segoe UI, sans-serif; padding: 14px; white-space: pre-wrap'>"
                    + html.escape(plain_display)
                    + "</body></html>"
                )
                html_widget.load_html(safe_plain_html, base_url=render_dir.resolve().as_uri() + "/")
                notice.config(text="Plain-text email. Use the scrollbars if the message extends beyond the window.")
        elif has_html:
            notice.config(text="This message contains HTML, but the rich renderer is unavailable. Displaying its plain-text alternative.")

        # Resizing the reader preserves a usable, scrollable content area.
        win.bind("<Escape>", lambda _event: close_reader())
        try:
            win.focus_force()
        except tk.TclError:
            pass

    def delete_selected(self):
        if self.current_folder not in ("inbox", "sent", "outbox", "scam") or not self.selected_uidl:
            messagebox.showinfo("Delete Email", "Select an email in Inbox, Outbox, Sent, or Scam Review first.", parent=self.root)
            return
        if self.selected_uidl in self.outbox_inflight:
            messagebox.showinfo("Outbox Busy", "This email is being sent right now. Wait for the current attempt to finish before deleting it.", parent=self.root)
            return
        if not messagebox.askyesno(
            "Delete Email",
            "Move this email to Deleted?\n\nIt will be kept locally for 30 days. Inbox messages will be queued for server deletion after 30 days. An Outbox message will be cancelled if it has not begun sending.",
            parent=self.root,
        ):
            return
        if self.storage.move_to_trash(self.selected_uidl):
            self._notify_lan_change()
            self.checked_uids.discard(self.selected_uidl)
            self.selected_uidl = None
            self.refresh_list()
            self.status.config(text="Email moved to the 30-day deletion queue")

    def restore_selected(self):
        if self.current_folder not in ("trash", "scam") or not self.selected_uidl:
            return
        uidl = self.selected_uidl
        restored = self.storage.restore_from_scam(uidl) if self.current_folder == "scam" else self.storage.restore(uidl)
        if restored:
            self._notify_lan_change()
            self.checked_uids.discard(uidl)
            self.selected_uidl = None
            self.refresh_list()
            self.status.config(text="Email restored to its original folder")

    def save_selected(self):
        if self.current_folder != "trash" or not self.selected_uidl:
            return
        if not messagebox.askyesno("Save Email", "Move this email to Saved Archive and keep it permanently on this computer?", parent=self.root):
            return
        uidl = self.selected_uidl
        if self.storage.save_permanently(uidl):
            self._notify_lan_change()
            self.checked_uids.discard(uidl)
            self.selected_uidl = None
            self.refresh_list()
            self.status.config(text="Email saved permanently on this computer")

    def save_attachments(self):
        if not self.selected_uidl:
            return
        if self.current_folder == "scam":
            messagebox.showwarning(
                "Scam Review",
                "Attachments in Scam Review cannot be saved directly. Restore the email only after checking that it is legitimate.",
                parent=self.root,
            )
            return
        folder_map = {"inbox": INBOX, "outbox": OUTBOX, "sent": SENT, "trash": TRASH, "saved": SAVED, "scam": SCAM}
        path = message_path(self.selected_uidl, folder_map[self.current_folder])
        if not path.exists():
            return
        try:
            msg = load_compressed_message(path)
            attachments = get_attachments(msg)
            if not attachments:
                messagebox.showinfo("Attachments", "This email has no attachments.", parent=self.root)
                return

            message_info = self.storage.data.get("messages", {}).get(self.selected_uidl, {})
            cached_scan = message_info.get("attachment_scan", {})
            if (isinstance(cached_scan, dict)
                    and cached_scan.get("status") == "flagged"
                    and cached_scan.get("attachment_set_sha256") == attachment_set_fingerprint(msg)):
                flagged_names = [
                    item.get("name", "attachment")
                    for item in cached_scan.get("items", [])
                    if isinstance(item, dict) and item.get("status") == "flagged"
                ]
                messagebox.showerror(
                    "Attachment blocked",
                    "The automatic local antivirus scan reported a possible threat"
                    + (": " + ", ".join(flagged_names) if flagged_names else "")
                    + ". The attachment will not be saved.",
                    parent=self.root,
                )
                return

            reports = []
            critical = []
            for name, part in attachments:
                risk, issues = inspect_attachment(name, part)
                if risk == "critical":
                    critical.append(name)
                if issues:
                    reports.append(f"{safe_attachment_name(name)} [{risk.upper()}]: " + " ".join(issues))

            if critical:
                messagebox.showerror(
                    "Attachment blocked",
                    "A known antivirus test signature was detected in: " + ", ".join(critical) +
                    "\n\nThe attachment will not be saved.",
                    parent=self.root,
                )
                return

            report_text = "\n\n".join(reports) if reports else "No obvious filename or file-signature warning was detected."
            if not messagebox.askyesno(
                "Attachment Security Check",
                report_text +
                "\n\nThese checks are not a guarantee that a file is safe. Continue to the Microsoft Defender scan and save step?",
                parent=self.root,
            ):
                return

            target = filedialog.askdirectory(parent=self.root, title="Choose where to save attachments")
            if not target:
                return
            target_dir = Path(target)
            defender_available = find_defender_cli() is not None
            if not defender_available and not messagebox.askyesno(
                "Defender Not Available",
                "Microsoft Defender's command-line scanner was not found. NetZero Mail can only perform basic filename and signature checks. Continue anyway?",
                parent=self.root,
            ):
                return

        except Exception as exc:
            messagebox.showerror("Attachment error", str(exc), parent=self.root)
            return

        self.attachment_scan_running = True
        self.status.config(text="Checking attachments before saving...")
        for button in self.action_buttons:
            button.config(state="disabled")

        def worker():
            saved_names = []
            quarantined_names = []
            errors = []
            scanner_notes = []
            for index, (name, part) in enumerate(attachments, start=1):
                safe_name = safe_attachment_name(name)
                payload = attachment_payload(part)
                if not payload:
                    errors.append(f"{safe_name}: empty or unreadable attachment")
                    continue
                stage = QUARANTINE / ("scan_" + uuid.uuid4().hex + "_" + safe_name)
                try:
                    QUARANTINE.mkdir(parents=True, exist_ok=True)
                    stage.write_bytes(payload)
                    scan_status, detail = scan_file_with_defender(stage)
                    if scan_status in ("flagged", "error"):
                        blocked_path = QUARANTINE / (uuid.uuid4().hex + "_" + safe_name + ".blocked")
                        os.replace(stage, blocked_path)
                        reason = "possible detection" if scan_status == "flagged" else "scan was inconclusive"
                        quarantined_names.append(
                            f"{safe_name} (Defender {reason}; held in quarantine for manual review)"
                        )
                        continue
                    if scan_status == "unavailable":
                        scanner_notes.append(
                            f"{safe_name}: Defender was unavailable; saved only after your explicit confirmation ({detail[:180]})"
                        )
                    output = target_dir / safe_name
                    if output.exists():
                        output = target_dir / f"{Path(safe_name).stem}_{uuid.uuid4().hex[:6]}{Path(safe_name).suffix}"
                    os.replace(stage, output)
                    saved_names.append(output.name)
                except Exception as exc:
                    errors.append(f"{safe_name}: {exc}")
                    try:
                        if stage.exists():
                            stage.unlink()
                    except OSError:
                        pass
                try:
                    self.root.after(0, lambda i=index, total=len(attachments): self.status.config(text=f"Security checking attachment {i} of {total}..."))
                except tk.TclError:
                    pass

            def finish():
                self.attachment_scan_running = False
                for button in self.action_buttons:
                    button.config(state="normal")
                self.status.config(text=f"Attachment check complete: {len(saved_names)} saved, {len(quarantined_names)} quarantined")
                details = []
                if saved_names:
                    details.append("Saved:\n" + "\n".join(saved_names))
                if quarantined_names:
                    details.append("Quarantined (do not open):\n" + "\n".join(quarantined_names))
                if scanner_notes:
                    details.append("Notes:\n" + "\n".join(scanner_notes))
                if errors:
                    details.append("Errors:\n" + "\n".join(errors))
                if not self.pending_external_shutdown:
                    messagebox.showinfo(
                        "Attachment Security Results",
                        "\n\n".join(details) if details else "No attachment files were saved.",
                        parent=self.root,
                    )
                if self.pending_external_shutdown:
                    self._complete_pending_shutdown()

            try:
                self.root.after(0, finish)
            except tk.TclError:
                pass

        threading.Thread(target=worker, daemon=True, name="NetZeroAttachmentScan").start()

    def compose(self):
        if not self.account:
            messagebox.showwarning("Account", "Set up your NetZero account first.", parent=self.root)
            return

        def queue_message(msg):
            uidl = self.storage.queue_outgoing(msg)
            self._notify_lan_change()
            self.refresh_list()
            self.status.config(text="Email saved to Outbox; starting an SMTP send attempt...")
            self.process_outbox(force=True)
            return uidl

        ComposeWindow(self.root, self.account, queue_message, contacts_provider=self.get_contacts)

    def _schedule_outbox(self, delay_ms=OUTBOX_POLL_INTERVAL_MS):
        """Run Outbox retries independently of POP3 inbox synchronization."""
        if self.shutting_down:
            return
        if self.outbox_job_id is not None:
            try:
                self.root.after_cancel(self.outbox_job_id)
            except tk.TclError:
                pass
        try:
            self.outbox_job_id = self.root.after(int(delay_ms), self._outbox_tick)
        except tk.TclError:
            self.outbox_job_id = None

    def _outbox_tick(self):
        self.outbox_job_id = None
        if self.shutting_down:
            return
        if self.account and not self.outbox_running:
            self.process_outbox(force=False)
        self._schedule_outbox(OUTBOX_POLL_INTERVAL_MS)

    def process_outbox(self, force=False):
        """Attempt queued SMTP sends without waiting for POP3 to be available."""
        if self.shutting_down or not self.account or self.outbox_running:
            return
        due = self.storage.due_outbox(force=force)
        if not due:
            return
        # SMTP delivery has its own distributed lease. It must not occupy the
        # POP3-download lease or prevent the elected downloader from syncing.
        lan_manager = self.lan_manager
        if lan_manager is not None:
            settled, is_leader, _detail = lan_manager.election_status()
            if not settled or not is_leader or not lan_manager.claim_smtp_lease():
                return

        self.outbox_running = True
        self.outbox_inflight = set(due)
        account = self.account
        if hasattr(self, "status"):
            self.status.config(text=f"Sending {len(due)} queued email(s) through SMTP...")

        def worker():
            sent = 0
            failed = []
            try:
                for uidl in due:
                    try:
                        path = message_path(uidl, OUTBOX)
                        if not path.is_file():
                            raise FileNotFoundError(f"Queued email file is missing: {path}")
                        msg = load_compressed_message(path)
                        account.send(msg)  # SMTP does not depend on POP3 availability.
                        self.storage.mark_outbox_sent(uidl)
                        sent += 1
                    except Exception as exc:
                        try:
                            result = self.storage.mark_outbox_failed(uidl, exc)
                        except Exception as storage_exc:
                            result = None
                            log_connection_failure("saving an Outbox retry", storage_exc)
                        attempts = result[0] if result else 0
                        delay = result[1] if result else OUTBOX_RETRY_MAX_SECONDS
                        failed.append((uidl, attempts, delay, str(exc)))
            finally:
                if lan_manager is not None:
                    try:
                        lan_manager.release_smtp_lease()
                    except Exception:
                        pass

            def finish():
                self.outbox_running = False
                self.outbox_inflight.clear()
                if self.shutting_down:
                    if self.pending_external_shutdown:
                        self._complete_pending_shutdown()
                    return
                self.storage.reload()
                self.refresh_list()
                pending = len(self.storage.list_messages("outbox"))
                if sent and failed:
                    self.status.config(text=f"Sent {sent} email(s); {pending} remain queued for retry.")
                elif sent:
                    self.status.config(text=f"Successfully sent {sent} queued email(s).")
                elif failed:
                    earliest = min(item[2] for item in failed)
                    self.status.config(text=f"{pending} email(s) remain in Outbox. SMTP retry is scheduled; latest delay {earliest} seconds.")
                else:
                    self.status.config(text=f"Outbox checked; {pending} email(s) pending.")
                if self.pending_external_shutdown:
                    self._complete_pending_shutdown()

            try:
                self.root.after(0, finish)
            except tk.TclError:
                self.outbox_running = False
                self.outbox_inflight.clear()

        threading.Thread(target=worker, daemon=True, name="NetZeroSMTPOutbox").start()

    def _update_background_button(self):
        if hasattr(self, "background_button"):
            self.background_button.config(
                text="Pause Auto-Check" if self.background_enabled else "Resume Auto-Check"
            )

    def toggle_background(self):
        self.background_enabled = not self.background_enabled
        config = read_json(CONFIG_FILE, {})
        config["background_enabled"] = self.background_enabled
        write_json(CONFIG_FILE, config)
        self._update_background_button()
        if self.background_enabled:
            self.retry_delay_ms = CHECK_INTERVAL_MS
            self._schedule_background(1500)
            self.status.config(text="Automatic mail checking resumed")
        else:
            if self.background_job_id is not None:
                try:
                    self.root.after_cancel(self.background_job_id)
                except tk.TclError:
                    pass
                self.background_job_id = None
            self.status.config(text="Automatic mail checking paused; manual Check Mail still works")

    def _set_controls_enabled(self, enabled):
        state = "normal" if enabled else "disabled"
        try:
            self.sync_button.config(state=state)
            for button in self.action_buttons:
                button.config(state=state)
        except tk.TclError:
            pass

    def _schedule_background(self, delay_ms=None):
        if self.shutting_down or not self.background_enabled:
            return
        if self.background_job_id is not None:
            try:
                self.root.after_cancel(self.background_job_id)
            except tk.TclError:
                pass
        delay = int(delay_ms if delay_ms is not None else self.retry_delay_ms)
        try:
            self.background_job_id = self.root.after(delay, self.background_check)
        except tk.TclError:
            self.background_job_id = None

    def _scam_summary(self, message, info=None):
        """Explain public-feed, community, and heuristic signals separately."""
        if SCAM_INTEL is None:
            return "Scam-intelligence feed unavailable; keep treating unexpected links cautiously."
        try:
            analysis = SCAM_INTEL.analyze_message(message)
        except Exception as exc:
            return "Scam analysis unavailable: " + str(exc)[:180]
        level = str(analysis.get("level", "unknown")).lower()
        reasons = " ".join(str(item) for item in analysis.get("reasons", [])[:4])
        if level == "confirmed":
            return "SCAM ALERT: A link matches the maintained public phishing-domain list. This message is in Scam Review. Do not open its links." + ((" " + reasons) if reasons else "")
        if level == "community":
            return "COMMUNITY WARNING: A link matches a user-reported domain that is not independently confirmed. Do not enter passwords or payment details." + ((" " + reasons) if reasons else "")
        if level == "suspicious":
            return "SUSPICIOUS MESSAGE: Link/message patterns deserve caution, but are not proof of a scam." + ((" " + reasons) if reasons else "")
        if level == "clear":
            return "No match was found in the currently cached public/community lists. This is not a guarantee that the email is safe."
        return "Scam-intelligence results are currently unavailable."

    def move_selected_to_scam(self):
        if not self.selected_uidl:
            return
        uidl = self.selected_uidl
        if self.current_folder == "scam":
            if self.storage.restore_from_scam(uidl):
                self._notify_lan_change()
                self.selected_uidl = None
                self.checked_uids.discard(uidl)
                self.refresh_list()
                self.status.config(text="Email restored from Scam Review to its previous folder.")
            return
        if not messagebox.askyesno(
            "Move to Scam Review",
            "Move this email to Scam Review? It will stay there until you restore or delete it. "
            "This action does not submit a report or share email contents.",
            parent=self.root,
        ):
            return
        try:
            analysis = SCAM_INTEL.analyze_message(self.current_email_msg) if SCAM_INTEL is not None else {"level": "unknown", "reasons": []}
        except Exception:
            analysis = {"level": "unknown", "reasons": []}
        if self.storage.move_to_scam(uidl, analysis=analysis):
            self._notify_lan_change()
            self.selected_uidl = None
            self.checked_uids.discard(uidl)
            self.refresh_list()
            self.status.config(text="Email moved to Scam Review.")

    def report_selected_scam(self):
        if not self.selected_uidl or SCAM_INTEL is None or build_report_issue_url is None:
            return
        folder_map = {"inbox": INBOX, "outbox": OUTBOX, "sent": SENT, "trash": TRASH, "saved": SAVED, "scam": SCAM}
        path = message_path(self.selected_uidl, folder_map.get(self.current_folder, INBOX))
        if not path.is_file():
            return
        try:
            message = load_compressed_message(path)
            analysis = SCAM_INTEL.analyze_message(message)
            domains = sorted({
                item.get("domain", "")
                for item in analysis.get("links", [])
                if item.get("domain")
            })
            issue_url = build_report_issue_url(domains)
        except Exception as exc:
            messagebox.showerror("Report Scam", str(exc), parent=self.root)
            return
        if not messagebox.askyesno(
            "Review Community Scam Report",
            "NetZero Mail will open GitHub with website domains only. No email body, subject, sender or recipient address, or attachment will be submitted. "
            "Review the report in GitHub before pressing Submit. Community reports are unverified warnings, not confirmed threats.\n\n"
            + "\n".join(domains),
            parent=self.root,
        ):
            return
        try:
            webbrowser.open(issue_url)
            self.status.config(text="GitHub report opened for review. Submit it there to share the domain-only warning with all clients.")
        except Exception as exc:
            messagebox.showerror("Report Scam", str(exc), parent=self.root)

    def _refresh_scam_intel_background(self):
        """Refresh shared intelligence and move public-feed matches to Scam Review."""
        if self.shutting_down or SCAM_INTEL is None:
            return

        def completed(result):
            def finish():
                if self.shutting_down:
                    return
                self.storage.reload()
                moved = 0
                for uidl, _info in self.storage.list_messages("inbox"):
                    path = message_path(uidl, INBOX)
                    if not path.is_file():
                        continue
                    try:
                        message = load_compressed_message(path)
                        analysis = SCAM_INTEL.analyze_message(message)
                        if analysis.get("level") == "confirmed" and self.storage.move_to_scam(uidl, analysis):
                            moved += 1
                    except Exception:
                        continue
                if moved:
                    self._notify_lan_change()
                if self.current_folder in ("inbox", "scam"):
                    self.refresh_list()
                status = str(result.get("status", "Threat intelligence checked.")) if isinstance(result, dict) else "Threat intelligence checked."
                if moved:
                    status += f" Moved {moved} confirmed phishing email(s) to Scam Review."
                try:
                    self.status.config(text=status[:300])
                    delay = 12 * 60 * 60 * 1000 if result.get("updated") or "up to date" in status.casefold() else 15 * 60 * 1000
                    self.root.after(delay, self._refresh_scam_intel_background)
                except tk.TclError:
                    pass
            try:
                self.root.after(0, finish)
            except tk.TclError:
                pass

        SCAM_INTEL.start_refresh(callback=completed, force=False)

    def _attachment_scan_summary(self, attachments, info, message=None):
        if not attachments:
            return ""
        record = (info or {}).get("attachment_scan", {})
        if not isinstance(record, dict):
            record = {"status": str(record or "pending")}
        state = str(record.get("status", "pending")).lower()
        fingerprint = record.get("attachment_set_sha256", "")
        if message is not None and fingerprint != attachment_set_fingerprint(message):
            return "Attachment data changed; a fresh local antivirus scan is queued."
        if state == "clean":
            return "Local Microsoft Defender scan completed with no reported detection; the verdict syncs to paired LAN computers."
        if state == "flagged":
            return "BLOCKED: local antivirus reported a possible threat. Do not open or save this attachment."
        if state == "inconclusive":
            details = [str(item.get("detail", "")).strip() for item in record.get("items", []) if isinstance(item, dict) and item.get("detail")]
            reason = str(record.get("detail", "")).strip() or (details[0] if details else "")
            suffix = f" Reason: {reason[:220]}" if reason else ""
            return "NOT CLEARED: local antivirus could not complete the scan. Do not open this attachment." + suffix
        if state == "unavailable":
            reason = str(record.get("detail", "")).strip()
            suffix = f" Reason: {reason[:220]}" if reason else ""
            return "UNVERIFIED: Microsoft Defender's on-demand scanner was unavailable; no cloud upload was attempted." + suffix
        if state == "scanning":
            return "Local antivirus scan is running quietly in the background."
        return "Automatic local antivirus scan is queued."

    def _attachment_scan_heartbeat(self):
        if self.shutting_down:
            return
        self._start_pending_attachment_scans()
        try:
            self.root.after(60_000, self._attachment_scan_heartbeat)
        except tk.TclError:
            pass

    def _start_pending_attachment_scans(self):
        """Scan received attachments locally, then sync only their verdict metadata over LAN."""
        if (self.shutting_down or self.sync_running or self.compression_running
                or self.attachment_scan_running):
            return False

        candidates = []
        try:
            self.storage.reload()
            scanner_available = find_defender_cli() is not None
            folder_map = {"inbox": INBOX, "trash": TRASH, "saved": SAVED, "scam": SCAM}
            now = datetime.now(timezone.utc)
            for folder_name, folder_path in folder_map.items():
                for uidl, info in self.storage.list_messages(folder_name):
                    path = message_path(uidl, folder_path)
                    if not path.is_file():
                        continue
                    try:
                        msg = load_compressed_message(path)
                        attachments = get_attachments(msg)
                        if not attachments:
                            continue
                        fingerprint = attachment_set_fingerprint(msg)
                    except Exception:
                        continue

                    record = info.get("attachment_scan", {})
                    if not isinstance(record, dict):
                        record = {"status": str(record or "pending")}
                    state = str(record.get("status", "pending")).lower()
                    same_content = bool(fingerprint and record.get("attachment_set_sha256") == fingerprint)

                    if same_content and state in {"clean", "flagged"}:
                        continue
                    if same_content and state in {"inconclusive", "unavailable"}:
                        # Recheck old failed verdicts after scanner fixes, but
                        # avoid retrying the same failure every heartbeat.
                        checked = record.get("checked_at")
                        try:
                            age = (now - datetime.fromisoformat(checked)).total_seconds()
                        except (TypeError, ValueError):
                            age = 999999
                        if age < 15 * 60:
                            continue
                        if state == "unavailable" and not scanner_available:
                            continue
                    if same_content and state == "scanning":
                        started = record.get("started_at")
                        try:
                            age = (now - datetime.fromisoformat(started)).total_seconds()
                        except (TypeError, ValueError):
                            age = 999999
                        if age < 15 * 60:
                            continue

                    candidates.append((uidl, path, fingerprint))
                    if len(candidates) >= 6:
                        break
                if len(candidates) >= 6:
                    break

            if not candidates:
                return False

            self.attachment_scan_running = True
            started_at = now.isoformat()
            for uidl, _path, fingerprint in candidates:
                self.storage.set_attachment_scan(uidl, {
                    "status": "scanning",
                    "scanner": "Microsoft Defender Antivirus",
                    "started_at": started_at,
                    "attachment_set_sha256": fingerprint,
                    "items": [],
                })
            self._notify_lan_change()
            self.status.config(
                text=f"Quietly checking attachments locally with antivirus ({len(candidates)} email(s))..."
            )
        except Exception as exc:
            self.attachment_scan_running = False
            try:
                self.status.config(text=f"Could not start attachment security checks: {str(exc)[:150]}")
            except tk.TclError:
                pass
            return False

        def worker():
            completed = []
            for index, (uidl, path, candidate_fingerprint) in enumerate(candidates, start=1):
                try:
                    msg = load_compressed_message(path)
                    result = scan_message_attachments_with_defender(msg)
                except Exception as exc:
                    result = {
                        "status": "inconclusive",
                        "scanner": "Microsoft Defender Antivirus",
                        "checked_at": datetime.now(timezone.utc).isoformat(),
                        "attachment_set_sha256": candidate_fingerprint,
                        "items": [],
                        "detail": f"Could not read the stored email for scanning: {exc}"[:500],
                    }
                try:
                    self.storage.set_attachment_scan(uidl, result)
                except Exception:
                    logging.exception("Could not save attachment scan verdict for %s", uidl[:24])
                completed.append(result)
                try:
                    self.root.after(
                        0,
                        lambda i=index, total=len(candidates):
                            self.status.config(text=f"Local antivirus checking attachments: email {i} of {total}...")
                    )
                except tk.TclError:
                    pass

            def finish():
                self.attachment_scan_running = False
                self.storage.reload()
                # The existing encrypted LAN manifest carries each email's scan verdict.
                self._notify_lan_change()

                if self.selected_uidl and self.current_email_msg is not None:
                    current_info = self.storage.data.get("messages", {}).get(self.selected_uidl, {})
                    current_attachments = get_attachments(self.current_email_msg)
                    self.preview_notice.config(
                        text=" ".join(value for value in (
                            self.current_email_privacy_note,
                            self.current_attachment_base_summary,
                            self._attachment_scan_summary(
                                current_attachments, current_info, self.current_email_msg
                            ),
                        ) if value)
                    )

                counts = {}
                for result in completed:
                    status = result.get("status", "inconclusive")
                    counts[status] = counts.get(status, 0) + 1
                if counts.get("flagged"):
                    self.status.config(
                        text=f"Antivirus scan finished: {counts['flagged']} email(s) have a possible threat; affected files were kept isolated."
                    )
                elif counts.get("inconclusive"):
                    self.status.config(
                        text=f"Antivirus scan finished: {counts['inconclusive']} email(s) could not be cleared. Do not open their attachments."
                    )
                elif counts.get("unavailable"):
                    self.status.config(
                        text=f"Attachment check finished, but Microsoft Defender was unavailable for {counts['unavailable']} email(s); those attachments remain unverified."
                    )
                else:
                    self.status.config(
                        text=f"Local antivirus scan finished for {len(completed)} email(s); results are syncing to paired LAN computers."
                    )

                if self.pending_external_shutdown:
                    self._complete_pending_shutdown()
                else:
                    try:
                        self.root.after(3000, self._start_pending_attachment_scans)
                    except tk.TclError:
                        pass

            try:
                self.root.after(0, finish)
            except tk.TclError:
                self.attachment_scan_running = False

        threading.Thread(target=worker, daemon=True, name="NetZeroAttachmentAutoScan").start()
        return True

    def sync_mail(self, background=False):
        if self.shutting_down or not self.account or self.sync_running:
            return
        # Do not claim a distributed POP lease until this app is actually ready
        # to start. Otherwise a compression/attachment task can leave every
        # peer waiting on a lease which no network operation is using.
        if self.attachment_scan_running:
            self.status.config(text="Finishing attachment security checks before syncing...")
            self._schedule_background(10_000)
            return
        if self.compression_running:
            self.status.config(text="Finishing storage optimization before syncing...")
            self.root.after(1500, lambda: self.sync_mail(background=background))
            return
        lan_manager = self.lan_manager
        lan_enabled = bool(read_json(CONFIG_FILE, {}).get("lan_sync_enabled", True))
        if not lan_standalone_pop_allowed(lan_enabled, bool(lan_manager is not None and lan_manager.coordination_ready())):
            self.status.config(text="LAN sync is enabled but its encrypted listener is unavailable; POP downloading is paused to avoid duplicate downloads. Check LAN status or disable LAN sync for standalone use.")
            self._schedule_background(30_000)
            return
        if lan_manager is not None:
            settled, is_leader, election_text = lan_manager.election_status()
            if not settled:
                self.status.config(text=election_text)
                self._schedule_background(4000)
                return
            if not is_leader:
                # Normal timers only receive peer changes. Only a manual button
                # press is forwarded to the elected POP3 downloader.
                requested = lan_manager.request_pop_for_follower(background=background)
                if background:
                    self.status.config(text="Another computer handles POP3; receiving mailbox updates over encrypted LAN sync.")
                else:
                    self.status.config(text=("Another computer is the only POP3 downloader; manual check requested over LAN." if requested else election_text))
                self._schedule_background(CHECK_INTERVAL_MS)
                return
            if not lan_manager.claim_pop_lease():
                self.status.config(text="Waiting for the current LAN POP3 lease to finish...")
                self._schedule_background(10_000)
                return

        self.sync_running = True
        self._set_controls_enabled(False)
        self.status.config(text="Connecting to NetZero POP3...")
        account = self.account

        def progress(message):
            if self.shutting_down:
                return
            try:
                self.root.after(0, lambda text=message: self.status.config(text=text))
            except tk.TclError:
                pass

        def worker():
            try:
                synchronizer = MailSynchronizer(account, progress_callback=progress, lan_manager=lan_manager)
                ok, downloaded, removed, detail = synchronizer.synchronize()
            except Exception as exc:
                ok, downloaded, removed, detail = False, 0, 0, str(exc)
            finally:
                # Always release after POP3 success, failure, or server refusal.
                # A failed connection must never hold the LAN election hostage.
                if lan_manager is not None:
                    try:
                        lan_manager.release_pop_lease()
                    except Exception:
                        pass

            def finish():
                if self.shutting_down:
                    return
                self.sync_running = False
                self._set_controls_enabled(True)
                self.storage.reload()
                self.refresh_list()
                self._start_pending_attachment_scans()
                if ok:
                    self.retry_delay_ms = CHECK_INTERVAL_MS
                    self.status.config(text=detail)
                    if background and downloaded:
                        self.notify_new_mail(downloaded)
                else:
                    # Back off when NetZero or the network is unavailable.
                    # The retry delay starts at five minutes after failure and
                    # grows to at most 30 minutes, rather than hammering POP3.
                    self.retry_delay_ms = min(
                        max(CHECK_INTERVAL_MS, self.retry_delay_ms * 2),
                        30 * 60 * 1000,
                    )
                    if downloaded:
                        self.status.config(
                            text=f"Partial sync: saved {downloaded} new email(s); another attempt is scheduled."
                        )
                        if background:
                            self.notify_new_mail(downloaded)
                    elif "service unavailable" in detail.lower():
                        self.status.config(text="NetZero POP3 says Service unavailable; retry is scheduled.")
                    else:
                        first_line = detail.splitlines()[0] if detail else "POP3 synchronization failed."
                        self.status.config(text=first_line[:180])
                    self.last_sync_error = detail
                    if not background and not self.pending_external_shutdown:
                        messagebox.showerror("Synchronization Error", detail, parent=self.root)
                if self.pending_external_shutdown:
                    self._complete_pending_shutdown()
                else:
                    self._schedule_background(self.retry_delay_ms)

            try:
                self.root.after(0, finish)
            except tk.TclError:
                pass

        threading.Thread(target=worker, daemon=True, name="NetZeroPOP3Sync").start()

    def _storage_locations(self):
        frozen = bool(getattr(sys, "frozen", False))
        install_path = Path(sys.executable).resolve() if frozen else Path(__file__).resolve()
        return (BASE, install_path)

    @staticmethod
    def _storage_report_text(report):
        lines = []
        for volume in report.get("volumes", []):
            free = format_bytes(volume.get("free", 0))
            total = format_bytes(volume.get("total", 0))
            lines.append(
                f"{volume.get('path', 'Drive')}: {free} free of {total} "
                f"({volume.get('free_percent', 0.0):.1f}% free)"
            )
        if not lines:
            lines.append("Windows did not return storage information for the application folders.")
        if report.get("critical"):
            lines.append("Storage is critically low.")
        elif report.get("low"):
            lines.append("Storage is running low.")
        else:
            lines.append("Storage space looks healthy.")
        return "\n".join(lines)

    def _update_storage_button(self, report):
        self.storage_last_report = dict(report)
        if self.storage_button is None:
            return
        if report.get("critical"):
            label = "Storage: Critical"
        elif report.get("low"):
            label = "Storage: Low"
        else:
            label = "Storage"
        try:
            self.storage_button.config(text=label)
        except tk.TclError:
            pass

    def open_storage_status(self):
        report = get_storage_report(self._storage_locations())
        self._update_storage_button(report)
        details = self._storage_report_text(report)
        details += (
            "\n\nNetZero Mail can clean old rendered-email caches, abandoned update downloads, "
            "obsolete update staging files, older rollback copies, and oversized application logs. "
            "It will not delete email, drafts, contacts, account settings, saved credentials, or LAN pairing data."
        )
        if messagebox.askyesno(
            "NetZero Mail Storage",
            details + "\n\nRun safe storage cleanup now?",
            parent=self.root,
        ):
            self._begin_storage_check(force_cleanup=True, show_result=True)

    def _storage_monitor_tick(self):
        if self.shutting_down:
            return
        self._begin_storage_check(force_cleanup=False, show_result=False)
        try:
            self.root.after(STORAGE_CHECK_INTERVAL_MS, self._storage_monitor_tick)
        except tk.TclError:
            pass

    def _begin_storage_check(self, force_cleanup=False, show_result=False):
        if self.shutting_down or self.storage_monitor_running:
            return
        self.storage_monitor_running = True

        protected = [self.current_render_dir, self.email_full_render_dir]
        if self.selected_uidl:
            protected.append(RENDER_CACHE / uidl_key(self.selected_uidl))
        if self.email_window_uidl:
            protected.append(RENDER_CACHE / uidl_key(self.email_window_uidl))
        protected_paths = tuple(path for path in protected if path is not None)
        updater_busy = bool(self.updater and self.updater.is_checking)
        install_dir = self._storage_locations()[1].parent
        if force_cleanup:
            self.storage_last_auto_cleanup = time.monotonic()

        def worker():
            before = {"volumes": [], "low": False, "auto_cleanup": False, "critical": False}
            after = before
            cleanup = {"freed_bytes": 0, "removed_count": 0, "removed_items": [], "trimmed_logs": []}
            error = None
            try:
                before = get_storage_report(self._storage_locations())
                should_auto_clean = (
                    before.get("auto_cleanup")
                    and (time.monotonic() - self.storage_last_auto_cleanup) >= STORAGE_AUTO_CLEAN_COOLDOWN_SECONDS
                )
                if force_cleanup or should_auto_clean:
                    if should_auto_clean and not force_cleanup:
                        self.storage_last_auto_cleanup = time.monotonic()
                    cleanup = cleanup_safe_storage(
                        data_dir=BASE,
                        render_cache=RENDER_CACHE,
                        install_dir=install_dir,
                        protected_paths=protected_paths,
                        updater_busy=updater_busy,
                    )
                after = get_storage_report(self._storage_locations())
            except Exception as exc:
                error = str(exc)
                after = before

            def finish():
                self.storage_monitor_running = False
                if self.shutting_down:
                    return
                self._update_storage_button(after)
                freed = int(cleanup.get("freed_bytes", 0))
                if error:
                    self.status.config(text="Storage check failed: " + error[:140])
                elif freed:
                    message = f"Storage cleanup freed {format_bytes(freed)}."
                    if after.get("low"):
                        message += " Disk space is still low; remove or move other files in Windows."
                    self.status.config(text=message)
                elif after.get("critical"):
                    self.status.config(text="Critical disk space: safe cleanup could not free enough space.")
                elif after.get("low"):
                    self.status.config(text="Low disk space detected. Safe cleanup is limited to temporary app files.")
                if show_result:
                    summary = self._storage_report_text(after)
                    if error:
                        summary += "\n\nCleanup could not complete: " + error[:500]
                    elif freed:
                        summary += f"\n\nSafe cleanup freed {format_bytes(freed)} across {cleanup.get('removed_count', 0)} items."
                    else:
                        summary += "\n\nNo eligible temporary files or old backups needed cleanup."
                    if after.get("low"):
                        summary += "\n\nSpace is still low. NetZero Mail did not remove personal mail or settings; free additional space using Windows Storage settings or by moving other files."
                    messagebox.showinfo("Storage Cleanup", summary, parent=self.root)
                if self.pending_external_shutdown:
                    self._complete_pending_shutdown()

            try:
                self.root.after(0, finish)
            except tk.TclError:
                pass

        threading.Thread(target=worker, daemon=True, name="NetZeroStorageMonitor").start()

    def _mark_activity(self, _event=None):
        self.last_activity = time.monotonic()

    def background_compression_check(self):
        """Optimize one stored message only when the user has been idle."""
        try:
            idle_seconds = time.monotonic() - self.last_activity
            if (
                not self.shutting_down
                and idle_seconds >= IDLE_COMPRESSION_DELAY_SECONDS
                and not self.sync_running
                and not self.compression_running
                and not self.attachment_scan_running
            ):
                self._start_one_compression()
        finally:
            if not self.shutting_down:
                try:
                    self.root.after(COMPRESSION_CHECK_INTERVAL_MS, self.background_compression_check)
                except tk.TclError:
                    pass

    def _start_one_compression(self):
        self.storage.reload()
        folder_map = {"inbox": INBOX, "outbox": OUTBOX, "sent": SENT, "trash": TRASH, "saved": SAVED, "scam": SCAM}
        selected = self.selected_uidl
        candidate = None
        for uidl, info in self.storage.data["messages"].items():
            if info.get("compression_optimized") is True or uidl == selected:
                continue
            folder = folder_map.get(info.get("folder"))
            if folder is None:
                continue
            path = message_path(uidl, folder)
            if path.is_file():
                candidate = (uidl, path)
                break
        if candidate is None:
            return

        uidl, path = candidate
        self.compression_running = True
        self._set_controls_enabled(False)
        self.status.config(text="Optimizing stored email to save disk space...")

        def worker():
            error = None
            saved_bytes = 0
            try:
                _ok, old_size, new_size = optimize_compressed_message(path)
                saved_bytes = max(0, old_size - new_size)
            except Exception as exc:
                error = str(exc)

            def finish():
                if self.shutting_down:
                    return
                self.compression_running = False
                self._set_controls_enabled(not self.sync_running)
                self.storage.reload()
                info = self.storage.data["messages"].get(uidl)
                if info and path.exists():
                    info["compression_optimized"] = error is None
                    self.storage.save()
                if error:
                    self.status.config(text="Email compression skipped: " + error)
                elif saved_bytes:
                    self.status.config(text=f"Storage optimized: saved {saved_bytes:,} bytes")
                else:
                    self.status.config(text="Stored email compression checked")
                if self.pending_external_shutdown:
                    self._complete_pending_shutdown()

            try:
                self.root.after(0, finish)
            except tk.TclError:
                pass

        threading.Thread(target=worker, daemon=True, name="NetZeroIdleCompression").start()

    def background_check(self):
        self.background_job_id = None
        if self.shutting_down:
            return
        if not self.account or not self.background_enabled:
            return
        if self.sync_running or self.compression_running or self.attachment_scan_running:
            self._schedule_background(30_000)
            return
        self.sync_mail(background=True)

    def _create_shutdown_event(self):
        if os.name != "nt":
            return
        try:
            kernel32 = ctypes.windll.kernel32
            kernel32.CreateEventW.argtypes = [ctypes.c_void_p, ctypes.wintypes.BOOL, ctypes.wintypes.BOOL, ctypes.wintypes.LPCWSTR]
            kernel32.CreateEventW.restype = ctypes.wintypes.HANDLE
            self.shutdown_event_handle = kernel32.CreateEventW(None, False, False, SHUTDOWN_EVENT_NAME)
        except Exception:
            self.shutdown_event_handle = None

    def _poll_external_shutdown(self):
        if self.shutting_down:
            return
        if self.shutdown_event_handle:
            try:
                result = ctypes.windll.kernel32.WaitForSingleObject(self.shutdown_event_handle, 0)
                if result == 0:
                    self.pending_external_shutdown = True
                    self._complete_pending_shutdown()
            except Exception:
                pass
        if not self.shutting_down:
            try:
                self.root.after(750, self._poll_external_shutdown)
            except tk.TclError:
                pass

    def _complete_pending_shutdown(self):
        if not self.pending_external_shutdown or self.shutting_down:
            return
        if self.sync_running or self.outbox_running or self.compression_running or self.attachment_scan_running or self.storage_monitor_running:
            self.status.config(text="Uninstall requested; safely finishing the current background task...")
            return
        self.exit_application(force=True)

    def _start_tray_icon(self):
        if pystray is None or Image is None or ImageDraw is None:
            self.tray_icon = None
            return False
        try:
            icon_image = Image.new("RGB", (64, 64), (35, 88, 145))
            draw = ImageDraw.Draw(icon_image)
            draw.rounded_rectangle((8, 15, 56, 50), radius=6, fill=(245, 249, 255))
            draw.line((10, 18, 32, 36, 54, 18), fill=(35, 88, 145), width=4)
            menu = pystray.Menu(
                pystray.MenuItem("Open NetZero Mail", lambda icon, item: self.root.after(0, self._show_window), default=True),
                pystray.MenuItem("Check Mail Now", lambda icon, item: self.root.after(0, lambda: self.sync_mail(background=False))),
                pystray.MenuItem("Send Outbox Now", lambda icon, item: self.root.after(0, lambda: self.process_outbox(force=True))),
                pystray.MenuItem("Pause / Resume Auto-Check", lambda icon, item: self.root.after(0, self.toggle_background)),
                pystray.MenuItem("Storage Status", lambda icon, item: self.root.after(0, self.open_storage_status)),
                pystray.MenuItem("Exit", lambda icon, item: self.root.after(0, self.exit_application)),
            )
            self.tray_icon = pystray.Icon("NetZeroMail", icon_image, APP_NAME, menu)
            self.tray_icon.run_detached()
            return True
        except Exception:
            self.tray_icon = None
            return False

    def _show_window(self):
        if self.shutting_down:
            return
        try:
            self.root.deiconify()
            self.root.state("normal")
            self.root.lift()
            self.root.focus_force()
        except tk.TclError:
            pass

    def hide_to_tray(self):
        if self.tray_icon is None and not self._start_tray_icon():
            self.root.iconify()
            self.status.config(text="Minimized. Install pystray and Pillow for a system-tray icon.")
            return
        self.root.withdraw()

    def exit_application(self, force=False):
        if self.shutting_down:
            return
        if self.sync_running or self.outbox_running or self.compression_running or self.attachment_scan_running or self.storage_monitor_running:
            if force:
                self.pending_external_shutdown = True
                self.status.config(text="Finishing current task before closing...")
                return
            messagebox.showinfo(
                "NetZero Mail is busy",
                "A mail check, attachment scan, or storage task is still running. "
                "Wait for it to finish, then choose Exit again. This prevents interrupted POP3 updates and incomplete files.",
                parent=self.root,
            )
            return

        self.shutting_down = True
        if self.lan_manager is not None:
            try:
                self.lan_manager.stop()
            except Exception:
                pass
            self.lan_manager = None
        if self.lan_poll_job_id is not None:
            try:
                self.root.after_cancel(self.lan_poll_job_id)
            except tk.TclError:
                pass
            self.lan_poll_job_id = None
        for job_id in (self.background_job_id, self.outbox_job_id, self.search_job_id):
            if job_id is not None:
                try:
                    self.root.after_cancel(job_id)
                except tk.TclError:
                    pass
        self.background_job_id = None
        self.outbox_job_id = None
        self.search_job_id = None
        if self.tray_icon is not None:
            try:
                self.tray_icon.stop()
            except Exception:
                pass
        if self.current_render_dir is not None:
            try:
                shutil.rmtree(self.current_render_dir, ignore_errors=True)
            except OSError:
                pass
        if self.shutdown_event_handle:
            try:
                ctypes.windll.kernel32.CloseHandle(self.shutdown_event_handle)
            except Exception:
                pass
            self.shutdown_event_handle = None
        if self.updater is not None and self.updater.has_staged_update and not self._update_install_scheduled:
            self.updater._log("App closed with a staged update that was not explicitly scheduled.")
        try:
            self.root.destroy()
        except tk.TclError:
            pass

    def notify_new_mail(self, count):
        try:
            import winsound
            winsound.MessageBeep(winsound.MB_ICONASTERISK)
        except Exception:
            pass
        try:
            popup = tk.Toplevel(self.root)
            popup.title("NetZero Mail")
            popup.geometry("330x135")
            popup.resizable(False, False)
            popup.attributes("-topmost", True)
            frame = ttk.Frame(popup, padding=14)
            frame.pack(fill="both", expand=True)
            ttk.Label(frame, text="New email received", font=("Segoe UI", 13, "bold")).pack(anchor="w")
            ttk.Label(frame, text=f"{count} new email(s) arrived in your inbox.").pack(anchor="w", pady=9)

            def open_inbox():
                self.change_folder("inbox")
                self.root.deiconify()
                self.root.lift()
                popup.destroy()

            ttk.Button(frame, text="Open Inbox", command=open_inbox).pack(anchor="e")
            popup.after(10000, popup.destroy)
        except tk.TclError:
            pass

    def close_app(self):
        # Closing the main window hides the application in the notification
        # area. Use the tray menu's Exit item to stop its background worker.
        self.hide_to_tray()


_INSTANCE_MUTEX = None


def acquire_single_instance():
    """Prevent two UI instances from racing over the local JSON store."""
    global _INSTANCE_MUTEX
    if os.name != "nt":
        return True
    try:
        kernel32 = ctypes.windll.kernel32
        kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.wintypes.BOOL, ctypes.wintypes.LPCWSTR]
        kernel32.CreateMutexW.restype = ctypes.wintypes.HANDLE
        handle = kernel32.CreateMutexW(None, False, r"Local\NetZeroMail_1_6_Instance")
        already_running = kernel32.GetLastError() == 183
        if already_running:
            kernel32.CloseHandle(handle)
            return False
        _INSTANCE_MUTEX = handle
        return True
    except Exception:
        # If mutex creation is unavailable, continue rather than blocking mail access.
        return True


def main():
    if "--shutdown" in sys.argv and os.name == "nt":
        try:
            kernel32 = ctypes.windll.kernel32
            kernel32.OpenEventW.argtypes = [ctypes.wintypes.DWORD, ctypes.wintypes.BOOL, ctypes.wintypes.LPCWSTR]
            kernel32.OpenEventW.restype = ctypes.wintypes.HANDLE
            kernel32.SetEvent.argtypes = [ctypes.wintypes.HANDLE]
            kernel32.SetEvent.restype = ctypes.wintypes.BOOL
            kernel32.CloseHandle.argtypes = [ctypes.wintypes.HANDLE]
            handle = kernel32.OpenEventW(0x0002, False, SHUTDOWN_EVENT_NAME)
            if handle:
                kernel32.SetEvent(handle)
                kernel32.CloseHandle(handle)
        except Exception:
            pass
        return

    # Microsoft Defender's on-demand scanner requires an elevated token.
    # The elevated app process also owns update downloads and launches its
    # PowerShell installer helper with the same administrator token.
    if not ensure_admin_or_relaunch():
        return

    # Old Start Menu/Desktop shortcuts and startup entries can survive an
    # installation moved to a new folder. Always hand them to the canonical
    # EXE recorded by the installer before acquiring the single-instance lock.
    if redirect_legacy_install_launch():
        return

    if not acquire_single_instance():
        root = tk.Tk()
        root.withdraw()
        messagebox.showinfo(APP_NAME, "NetZero Mail is already running. Open it from the Windows notification area or taskbar.")
        root.destroy()
        return

    BASE.mkdir(parents=True, exist_ok=True)
    root = tk.Tk()
    app = NetZeroMailApp(root)
    if "--background" in sys.argv:
        # Do not hide the account-setup dialog on a first launch.
        root.after(1200, lambda: app.hide_to_tray() if app.account else None)
    try:
        root.mainloop()
    finally:
        if _INSTANCE_MUTEX:
            try:
                ctypes.windll.kernel32.CloseHandle(_INSTANCE_MUTEX)
            except Exception:
                pass


if __name__ == "__main__":
    main()



























