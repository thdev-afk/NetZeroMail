"""Encrypted local-network synchronization for NetZero Mail.

LAN membership is controlled by a separate random sync-group ID and a
256-bit pairing key. Neither is derived from the email address or NetZero
password. Payloads use AES-256-GCM; the key is supplied by the application
from Windows-DPAPI-protected local storage. This module only accepts local
LAN peers and a strict set of API operations.
"""
from __future__ import annotations

import base64
import concurrent.futures
import gzip
import hashlib
import hmac
import http.client
import http.server
import ipaddress
import json
import os
import re
import shutil
import socket
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional
from urllib.parse import urlsplit

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except Exception:  # UI can still run; LAN sync reports dependency issue.
    AESGCM = None

TCP_PORT = 49751
UDP_PORT = 49752
LAN_PROTOCOL = 6
DISCOVERY_INTERVAL = 2.5
PEER_TTL = 20.0
VERIFIED_PEER_TTL = 17.0
HEARTBEAT_INTERVAL = 4.0
SERVICE_HEALTH_INTERVAL = 5.0
BROADCAST_REFRESH_INTERVAL = 25.0
ELECTION_SETTLE_SECONDS = 10.0
ELECTION_VIEW_STABLE_SECONDS = 6.0
ELECTION_CANDIDATE_STABLE_SECONDS = 4.0
MAX_PEERS = 32
HEARTBEAT_TIMEOUT_SECONDS = 3.0
HEARTBEAT_MAX_WORKERS = 16
SYNC_INTERVAL = 18.0
MAX_HTTP_BODY = 64 * 1024 * 1024
MAX_BLOB_COMPRESSED = 40 * 1024 * 1024
MAX_BLOB_EXPANDED = 96 * 1024 * 1024
MAX_MESSAGES = 20000
MAX_CONTACTS = 10000
FOLDER_NAMES = {"inbox", "sent", "outbox", "trash", "saved", "scam"}
FOLDER_DIRS = {
    "inbox": "inbox", "sent": "sent", "outbox": "outbox",
    "trash": "trash", "saved": "saved", "scam": "scam",
}
UIDL_RE = re.compile(r"^[\x21-\x7e]{1,512}$")
EMAIL_RE = re.compile(r"^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$")


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_time(value) -> float:
    if not value:
        return 0.0
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")).timestamp()
    except Exception:
        try:
            return float(value)
        except Exception:
            return 0.0


def _read_json(path: Path, default):
    try:
        with path.open("r", encoding="utf-8") as f:
            value = json.load(f)
        return value
    except Exception:
        return default


def _atomic_json(path: Path, data, lock=None):
    guard = lock or threading.RLock()
    with guard:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + f".{uuid.uuid4().hex}.tmp")
        try:
            with tmp.open("w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, ensure_ascii=False)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)


def _hash_file(path: Path) -> str:
    """Hash uncompressed RFC822 bytes so GZIP timestamps/levels do not matter."""
    digest = hashlib.sha256()
    with gzip.open(path, "rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()




def lan_standalone_pop_allowed(lan_sync_enabled: bool, manager_ready: bool) -> bool:
    """Fail closed when LAN coordination is enabled but did not start.

    Downloading independently after a LAN listener failure could cause every
    computer to poll POP3, defeating single-downloader mode. Users can disable
    LAN sync explicitly to run this installation as a standalone client.
    """
    return (not bool(lan_sync_enabled)) or bool(manager_ready)

def _validate_gzip_blob(data: bytes):
    if not isinstance(data, bytes) or len(data) > MAX_BLOB_COMPRESSED:
        raise ValueError("Email attachment exceeds the LAN sync size limit.")
    expanded = 0
    import io
    with gzip.GzipFile(fileobj=io.BytesIO(data), mode="rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            expanded += len(chunk)
            if expanded > MAX_BLOB_EXPANDED:
                raise ValueError("Compressed email expands beyond the safety limit.")


class LanSyncError(RuntimeError):
    pass


class LanSyncManager:
    """LAN sync engine; one elected peer is allowed to download from POP3."""

    def __init__(
        self,
        base_dir: Path,
        sync_group_id: str,
        sync_key: str,
        storage_lock=None,
        on_change: Optional[Callable] = None,
        on_status: Optional[Callable[[str], None]] = None,
    ):
        if AESGCM is None:
            raise LanSyncError("Install the cryptography package to enable encrypted LAN sync.")

        self.base = Path(base_dir)
        self.messages_path = self.base / "message_ids.json"
        self.contacts_path = self.base / "contacts.json"
        self.state_path = self.base / "lan_state.json"
        self.sync_group_id = str(sync_group_id).strip().lower()
        if not re.fullmatch(r"[0-9a-f]{32}", self.sync_group_id):
            raise LanSyncError("The LAN sync group ID is invalid. Import a valid setup code.")
        try:
            self._key = bytes.fromhex(str(sync_key).strip())
        except ValueError as exc:
            raise LanSyncError("The LAN sync key is invalid.") from exc
        if len(self._key) != 32:
            raise LanSyncError("The LAN sync key must be 256 bits (64 hexadecimal characters).")
        self._aes = AESGCM(self._key)

        self.lock = storage_lock or threading.RLock()
        self.state_lock = threading.RLock()
        self.on_change = on_change
        self.on_status = on_status
        self.enabled = True
        self.node_id = ""
        self.state = {}
        self.started_at = time.monotonic()
        self.stop_event = threading.Event()
        self.sync_wakeup = threading.Event()
        self.pop_requested = threading.Event()
        self.peers_lock = threading.RLock()
        self.peers = {}
        self.threads = []
        self.httpd = None
        self.server_thread = None
        self.discovery_socket = None
        self.discovery_thread = None
        self.advertise_thread = None
        self.heartbeat_thread = None
        self.sync_thread = None
        self.supervisor_thread = None
        self.service_lock = threading.RLock()
        self.started = False
        self.service_status = "not started"
        self.service_error = ""
        self.last_error = ""
        self.last_sync_at = None
        self.last_heartbeat_at = 0.0
        self.last_discovery_refresh = 0.0
        self.last_discovery_sent_at = 0.0
        self.first_discovery_sent = threading.Event()
        self.last_discovery_received_at = 0.0
        self.last_heartbeat_cycle_at = 0.0
        self.last_sync_cycle_at = 0.0
        self._agreed_view_signature = None
        self._agreed_view_since = 0.0
        self._candidate_signature = None
        self._candidate_stable_since = 0.0
        self._peer_heartbeat_errors = {}
        self._hash_cache = {}
        self._hash_cache_lock = threading.RLock()
        self.last_peer_count = 0
        self.last_discovery_targets = []
        # Discovery diagnostics distinguish a bound UDP socket from actual
        # successful sendto calls and authenticated beacons received.
        self.last_discovery_send_count = 0
        self.last_discovery_target_count = 0
        self.discovery_send_failures = 0
        self.discovery_packets_received = 0
        self.discovery_beacons_accepted = 0
        self.discovery_auth_failures = 0
        self.discovery_invalid_packets = 0
        self.discovery_self_packets_ignored = 0
        self.discovery_rejections_by_ip = {}
        self.last_discovery_rejected_ip = ""
        self.last_discovery_rejected_type = ""
        self.last_discovery_rejected_size = 0
        self.last_discovery_send_error = ""
        self.last_discovery_receive_error = ""
        self._last_logged_discovery_error = None
        self._load_state()

    def _load_state(self):
        self.state = _read_json(self.state_path, {})
        if not isinstance(self.state, dict):
            self.state = {}
        if self.state.get("sync_group_id") not in (None, self.sync_group_id):
            self.state = {}
        self.state.pop("account_id", None)  # Remove the v5 account-derived marker.
        # Node IDs are per running client, not account-wide. This avoids two
        # computers that were cloned from the same AppData backup impersonating
        # one peer and ignoring one another during UDP discovery.
        self.node_id = uuid.uuid4().hex
        self.state["sync_group_id"] = self.sync_group_id
        self.state.setdefault("last_pop_success", None)
        self.state.setdefault("server_uidl_count", 0)
        self.state.setdefault("server_uidl_digest", "")
        # Upgrade path: estimate which pre-LAN installation has the fullest
        # downloaded POP mailbox before any v1.6 peer has recorded a sync.
        if not self.state.get("last_pop_success") and not self.state.get("legacy_mail_estimate"):
            legacy = _read_json(self.messages_path, {"messages": {}})
            legacy_messages = legacy.get("messages", {}) if isinstance(legacy, dict) else {}
            server_uids = []
            newest_received = 0.0
            for uidl, info in legacy_messages.items() if isinstance(legacy_messages, dict) else []:
                if not isinstance(info, dict) or str(uidl).startswith(("sent-", "outbox-")):
                    continue
                folder = info.get("folder")
                if folder == "saved" and info.get("saved_from") in ("sent", "outbox"):
                    continue
                if folder in ("inbox", "trash", "saved"):
                    server_uids.append(str(uidl))
                    newest_received = max(newest_received, _parse_time(info.get("received")))
            self.state["server_uidl_count"] = len(server_uids)
            if newest_received:
                self.state["last_pop_success"] = datetime.fromtimestamp(newest_received, timezone.utc).isoformat()
            self.state["server_uidl_digest"] = hashlib.sha256("\n".join(sorted(server_uids)).encode()).hexdigest()
            self.state["legacy_mail_estimate"] = True
        self.state.setdefault("last_pop_leader", None)
        self.state.setdefault("pop_lease_owner", None)
        self.state.setdefault("pop_lease_until", 0.0)
        self.state.setdefault("pop_busy", False)
        self.state.setdefault("pop_lease_updated_at", 0.0)
        self.state.setdefault("smtp_lease_owner", None)
        self.state.setdefault("smtp_lease_until", 0.0)
        self.state.setdefault("smtp_busy", False)
        self.state.setdefault("smtp_lease_updated_at", 0.0)
        self.state.setdefault("created_at", _utc_now())
        self.state["node_id"] = self.node_id
        # A lease owned by a previous process instance cannot still be active
        # after this application restarted. Clear it locally; peers will learn
        # the release from the next authenticated heartbeat.
        now_epoch = time.time()
        for prefix in ("pop", "smtp"):
            owner = self.state.get(f"{prefix}_lease_owner")
            until = float(self.state.get(f"{prefix}_lease_until", 0) or 0)
            if owner and (owner != self.node_id or until <= now_epoch):
                self.state[f"{prefix}_lease_owner"] = None
                self.state[f"{prefix}_lease_until"] = 0.0
                self.state[f"{prefix}_busy"] = False
                self.state[f"{prefix}_lease_updated_at"] = now_epoch
        _atomic_json(self.state_path, self.state, self.lock)

    def _encrypt(self, route: str, obj: dict) -> bytes:
        nonce = os.urandom(12)
        aad = f"NetZeroMail|v6|{self.sync_group_id}|{route}".encode("utf-8")
        raw = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        return nonce + self._aes.encrypt(nonce, raw, aad)

    def _encrypt_discovery(self, obj: dict) -> bytes:
        """Encrypt beacons so group identity and freshness metadata stay private."""
        nonce = os.urandom(12)
        aad = f"NetZeroMail|v6|{self.sync_group_id}|discovery".encode("utf-8")
        raw = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        return nonce + self._aes.encrypt(nonce, raw, aad)

    def _decrypt_discovery(self, packet: bytes) -> dict:
        if len(packet) < 29 or len(packet) > 8192:
            raise ValueError("Invalid LAN discovery packet.")
        nonce, ciphertext = packet[:12], packet[12:]
        aad = f"NetZeroMail|v6|{self.sync_group_id}|discovery".encode("utf-8")
        raw = self._aes.decrypt(nonce, ciphertext, aad)
        value = json.loads(raw.decode("utf-8"))
        if not isinstance(value, dict) or value.get("sync_group_id") != self.sync_group_id:
            raise ValueError("LAN sync group identity mismatch.")
        return value

    def _decrypt(self, route: str, packet: bytes) -> dict:
        if len(packet) < 29:
            raise ValueError("Encrypted packet is incomplete.")
        nonce, ciphertext = packet[:12], packet[12:]
        aad = f"NetZeroMail|v6|{self.sync_group_id}|{route}".encode("utf-8")
        raw = self._aes.decrypt(nonce, ciphertext, aad)
        value = json.loads(raw.decode("utf-8"))
        if not isinstance(value, dict):
            raise ValueError("Invalid encrypted request.")
        return value

    def _log_service_event(self, message: str):
        try:
            log_path = self.base / "logs" / "lan_service.log"
            log_path.parent.mkdir(parents=True, exist_ok=True)
            line = f"{datetime.now(timezone.utc).isoformat()} | {str(message)[:300]}\n"
            if log_path.exists() and log_path.stat().st_size > 1024 * 1024:
                rotated = log_path.with_suffix(".log.1")
                rotated.unlink(missing_ok=True)
                os.replace(log_path, rotated)
            with log_path.open("a", encoding="utf-8") as stream:
                stream.write(line)
        except Exception:
            pass

    def _send_status(self, message: str):
        self.last_error = message if "error" in message.casefold() else self.last_error
        if self.on_status:
            try:
                self.on_status(message)
            except Exception:
                pass

    def _paths(self):
        return {name: self.base / "emails" / sub for name, sub in FOLDER_DIRS.items()}

    def _message_file(self, uidl: str, folder: str) -> Path:
        if not UIDL_RE.fullmatch(str(uidl)) or folder not in FOLDER_NAMES:
            raise ValueError("Invalid email identifier or folder.")
        key = hashlib.sha256(uidl.encode("utf-8", errors="replace")).hexdigest()
        return self._paths()[folder] / (key + ".eml.gz")

    def _message_map(self):
        with self.lock:
            data = _read_json(self.messages_path, {"messages": {}, "tombstones": {}})
            if not isinstance(data, dict):
                data = {"messages": {}, "tombstones": {}}
            messages = data.get("messages", {})
            return data, messages if isinstance(messages, dict) else {}

    def _contacts_data(self):
        data = _read_json(self.contacts_path, {"contacts": {}, "tombstones": {}})
        if not isinstance(data, dict):
            data = {"contacts": {}, "tombstones": {}}
        if not isinstance(data.get("contacts"), dict):
            data["contacts"] = {}
        if not isinstance(data.get("tombstones"), dict):
            data["tombstones"] = {}
        return data

    def _cached_blob_hash(self, path: Path) -> str:
        stat = path.stat()
        cache_key = str(path.resolve())
        fingerprint = (stat.st_size, stat.st_mtime_ns)
        with self._hash_cache_lock:
            cached = self._hash_cache.get(cache_key)
            if cached and cached[0] == fingerprint:
                return cached[1]
        digest = _hash_file(path)
        with self._hash_cache_lock:
            self._hash_cache[cache_key] = (fingerprint, digest)
        return digest

    def _manifest(self):
        data, messages = self._message_map()
        items = {}
        for uidl, info in list(messages.items())[:MAX_MESSAGES]:
            if not isinstance(info, dict):
                continue
            folder = info.get("folder")
            if folder not in FOLDER_NAMES or not UIDL_RE.fullmatch(str(uidl)):
                continue
            path = self._message_file(uidl, folder)
            digest = ""
            size = 0
            if path.is_file():
                try:
                    digest = self._cached_blob_hash(path)
                    size = path.stat().st_size
                except Exception:
                    continue
            items[uidl] = {
                "info": info,
                "folder": folder,
                "raw_sha256": digest,
                "size": size,
            }
        contacts = self._contacts_data()
        return {
            "protocol": LAN_PROTOCOL,
            "sync_group_id": self.sync_group_id,
            "node_id": self.node_id,
            "peer_view": self._authenticated_peer_ids(),
            "created_at": self.state.get("created_at"),
            "state": {
                "last_pop_success": self.state.get("last_pop_success"),
                "server_uidl_count": int(self.state.get("server_uidl_count", 0) or 0),
                "server_uidl_digest": self.state.get("server_uidl_digest", ""),
                "last_pop_leader": self.state.get("last_pop_leader"),
                "pop_lease_owner": self.state.get("pop_lease_owner"),
                "pop_lease_until": self.state.get("pop_lease_until", 0.0),
                "pop_busy": bool(self.state.get("pop_busy", False)),
                "pop_lease_updated_at": float(self.state.get("pop_lease_updated_at", 0) or 0),
                "smtp_lease_owner": self.state.get("smtp_lease_owner"),
                "smtp_lease_until": self.state.get("smtp_lease_until", 0.0),
                "smtp_busy": bool(self.state.get("smtp_busy", False)),
                "smtp_lease_updated_at": float(self.state.get("smtp_lease_updated_at", 0) or 0),
            },
            "messages": items,
            "message_tombstones": data.get("tombstones", {}) if isinstance(data, dict) else {},
            "contacts": contacts.get("contacts", {}),
            "contact_tombstones": contacts.get("tombstones", {}),
        }

    def _touch_message_info(self, info: dict):
        if not info.get("updated_at"):
            info["updated_at"] = info.get("received") or _utc_now()
        return info

    def _merge_metadata(self, incoming: dict):
        if incoming.get("sync_group_id") != self.sync_group_id:
            raise ValueError("LAN sync group identity mismatch.")
        remote_messages = incoming.get("messages", {})
        if not isinstance(remote_messages, dict) or len(remote_messages) > MAX_MESSAGES:
            raise ValueError("Remote mailbox manifest is invalid or too large.")

        changed = False
        with self.lock:
            local = _read_json(self.messages_path, {"messages": {}, "tombstones": {}})
            if not isinstance(local, dict):
                local = {"messages": {}, "tombstones": {}}
            if not isinstance(local.get("messages"), dict):
                local["messages"] = {}
            if not isinstance(local.get("tombstones"), dict):
                local["tombstones"] = {}
            messages = local["messages"]
            tombstones = local["tombstones"]

            remote_tombs = incoming.get("message_tombstones", {})
            if not isinstance(remote_tombs, dict):
                remote_tombs = {}
            if len(remote_tombs) > MAX_MESSAGES:
                raise ValueError("Remote mailbox deletion index is too large.")
            if isinstance(remote_tombs, dict):
                for uidl, ts in remote_tombs.items():
                    if not UIDL_RE.fullmatch(str(uidl)):
                        continue
                    if _parse_time(ts) > _parse_time(tombstones.get(uidl)):
                        tombstones[uidl] = ts
                        changed = True

            for uidl, item in remote_messages.items():
                if not UIDL_RE.fullmatch(str(uidl)) or not isinstance(item, dict):
                    continue
                remote_info = item.get("info")
                if not isinstance(remote_info, dict):
                    continue
                folder = item.get("folder") or remote_info.get("folder")
                if folder not in FOLDER_NAMES:
                    continue
                remote_info = dict(remote_info)
                remote_info["folder"] = folder
                self._touch_message_info(remote_info)
                if _parse_time(tombstones.get(uidl)) >= _parse_time(remote_info.get("updated_at")):
                    continue

                current = messages.get(uidl)
                if not isinstance(current, dict):
                    messages[uidl] = remote_info
                    changed = True
                    continue
                self._touch_message_info(current)
                remote_time = _parse_time(remote_info.get("updated_at"))
                local_time = _parse_time(current.get("updated_at"))
                remote_serialized = json.dumps(remote_info, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
                local_serialized = json.dumps(current, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
                if remote_time > local_time or (remote_time == local_time and remote_serialized > local_serialized):
                    # Deterministic tie-break makes simultaneous local edits
                    # converge even if their timestamps have equal precision.
                    messages[uidl] = remote_info
                    changed = True

            # Remove messages for which a newer tombstone was received.
            for uidl, ts in list(tombstones.items()):
                info = messages.get(uidl)
                if isinstance(info, dict) and _parse_time(ts) >= _parse_time(info.get("updated_at") or info.get("received")):
                    messages.pop(uidl, None)
                    changed = True

            _atomic_json(self.messages_path, local, self.lock)
            # Tombstoned messages are removed from every local mailbox folder.
            for uidl, stamp in tombstones.items():
                if uidl not in messages:
                    for folder_name in FOLDER_NAMES:
                        try:
                            self._message_file(uidl, folder_name).unlink(missing_ok=True)
                        except (OSError, ValueError):
                            pass

        # Reconcile folder moves after metadata merge. The UIDL-derived filename
        # is identical in every folder, so moving is safe and idempotent.
        with self.lock:
            data = _read_json(self.messages_path, {"messages": {}})
            messages = data.get("messages", {}) if isinstance(data, dict) else {}
            for uidl, info in messages.items():
                if not isinstance(info, dict) or info.get("folder") not in FOLDER_NAMES:
                    continue
                destination = self._message_file(uidl, info["folder"])
                if destination.exists():
                    continue
                for folder in FOLDER_NAMES:
                    candidate = self._message_file(uidl, folder)
                    if candidate.exists():
                        destination.parent.mkdir(parents=True, exist_ok=True)
                        try:
                            shutil.move(str(candidate), str(destination))
                            changed = True
                        except OSError:
                            pass
                        break

        contacts_changed = self._merge_contacts(incoming.get("contacts", {}), incoming.get("contact_tombstones", {}))
        self._merge_account_state(incoming.get("state", {}))
        if (changed or contacts_changed) and self.on_change:
            try:
                self.on_change()
            except Exception:
                pass
        return changed

    def _merge_contacts(self, remote_contacts, remote_tombstones):
        if not isinstance(remote_contacts, dict) or len(remote_contacts) > MAX_CONTACTS:
            remote_contacts = {}
        if not isinstance(remote_tombstones, dict) or len(remote_tombstones) > MAX_CONTACTS:
            remote_tombstones = {}
        with self.lock:
            local = self._contacts_data()
            changed = False
            for key, stamp in remote_tombstones.items():
                normalized = str(key).strip().casefold()
                if not EMAIL_RE.match(normalized):
                    continue
                if _parse_time(stamp) > _parse_time(local["tombstones"].get(normalized)):
                    local["tombstones"][normalized] = stamp
                    local["contacts"].pop(normalized, None)
                    changed = True
            for key, contact in remote_contacts.items():
                normalized = str(key).strip().casefold()
                if not EMAIL_RE.match(normalized) or not isinstance(contact, dict):
                    continue
                if _parse_time(local["tombstones"].get(normalized)) >= _parse_time(contact.get("updated_at")):
                    continue
                old = local["contacts"].get(normalized)
                remote_time = _parse_time(contact.get("updated_at"))
                old_time = _parse_time(old.get("updated_at")) if isinstance(old, dict) else 0.0
                remote_value = json.dumps(contact, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
                old_value = json.dumps(old or {}, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
                if not isinstance(old, dict) or remote_time > old_time or (remote_time == old_time and remote_value > old_value):
                    local["contacts"][normalized] = {
                        "email": normalized,
                        "name": str(contact.get("name", ""))[:200],
                        "updated_at": contact.get("updated_at") or _utc_now(),
                    }
                    changed = True
            if changed:
                _atomic_json(self.contacts_path, local, self.lock)
        return changed

    def _merge_account_state(self, remote_state):
        """Do not copy another computer's leases into this computer's state.

        Leases and POP freshness are node-local. The remote values are already
        stored on the corresponding ``self.peers`` entry by the authenticated
        heartbeat handler. Merging them into this node's state made one peer's
        lease look locally owned and caused competing elections.
        """
        return None

    def _authenticated_peer_ids(self):
        now = time.monotonic()
        cutoff = now - VERIFIED_PEER_TTL
        beacon_cutoff = now - PEER_TTL
        with self.peers_lock:
            ids = [
                node for node, peer in self.peers.items()
                if float(peer.get("verified_at", 0.0) or 0.0) >= cutoff
                and float(peer.get("last_seen", 0.0) or 0.0) >= beacon_cutoff
            ]
        return sorted(set(ids + [self.node_id]))

    def _manifest_request(self):
        request = self._encrypt("/v6/manifest", {
            "protocol": LAN_PROTOCOL, "sync_group_id": self.sync_group_id,
            "node_id": self.node_id, "port": TCP_PORT,
            "state": self._local_election_state(),
            "peer_view": self._authenticated_peer_ids(),
        })
        return self._http_post("/v6/manifest", request)

    def _local_election_state(self):
        """Return a consistent snapshot of this computer's own POP/SMTP state."""
        with self.state_lock:
            state = dict(self.state)
        return {
            "last_pop_success": state.get("last_pop_success"),
            "server_uidl_count": int(state.get("server_uidl_count", 0) or 0),
            "server_uidl_digest": state.get("server_uidl_digest", ""),
            "last_pop_leader": state.get("last_pop_leader"),
            "pop_lease_owner": state.get("pop_lease_owner"),
            "pop_lease_until": state.get("pop_lease_until", 0.0),
            "pop_busy": bool(state.get("pop_busy", False)),
            "pop_lease_updated_at": float(state.get("pop_lease_updated_at", 0) or 0),
            "smtp_lease_owner": state.get("smtp_lease_owner"),
            "smtp_lease_until": state.get("smtp_lease_until", 0.0),
            "smtp_busy": bool(state.get("smtp_busy", False)),
            "smtp_lease_updated_at": float(state.get("smtp_lease_updated_at", 0) or 0),
        }

    def _http_post(
        self, path: str, body: bytes, host: str = "127.0.0.1",
        port: int = TCP_PORT, timeout: float = 90,
    ):
        connection = http.client.HTTPConnection(host, port, timeout=timeout)
        try:
            connection.request(
                "POST", path, body=body,
                headers={
                    "Content-Type": "application/octet-stream",
                    "X-NZM-Version": "3",
                },
            )
            response = connection.getresponse()
            data = response.read(MAX_HTTP_BODY + 1)
            if len(data) > MAX_HTTP_BODY:
                raise ValueError("LAN response exceeded the size limit.")
            if response.status != 200:
                raise LanSyncError(f"Peer returned HTTP {response.status} for {path}.")
            return self._decrypt(path, data)
        finally:
            connection.close()

    def _handle_request(self, path: str, peer_ip: str, body: bytes):
        try:
            address = ipaddress.ip_address(peer_ip)
            if not (address.is_private or address.is_loopback or address.is_link_local):
                raise PermissionError("LAN sync only accepts local/private network peers.")
        except ValueError:
            raise PermissionError("Invalid peer address.")

        request = self._decrypt(path, body)
        # A successful authenticated request is also a discovery path. This
        # repairs the common one-way UDP broadcast case: if A can reach B over
        # TCP, B learns A's address and can initiate its own sync back to A.
        if path in ("/v6/heartbeat", "/v6/manifest", "/v6/merge"):
            if request.get("protocol", 0) != LAN_PROTOCOL:
                raise ValueError("Peer protocol mismatch.")
            request_group = request.get("sync_group_id")
            if request_group != self.sync_group_id:
                raise PermissionError("Peer sync group does not match.")
            if path == "/v6/heartbeat":
                sent_at = float(request.get("sent_at", 0) or 0)
                if abs(time.time() - sent_at) > 30:
                    raise ValueError("Expired LAN heartbeat.")
            self._register_authenticated_peer(
                str(request.get("node_id", "")), peer_ip,
                int(request.get("port", TCP_PORT) or TCP_PORT),
                inbound=True, remote_state=request.get("state"),
                remote_peer_view=request.get("peer_view"),
            )
        if path == "/v6/heartbeat":
            return {
                "protocol": LAN_PROTOCOL,
                "sync_group_id": self.sync_group_id,
                "node_id": self.node_id,
                "port": TCP_PORT,
                "sent_at": time.time(),
                "state": self._local_election_state(),
                "peer_view": self._authenticated_peer_ids(),
            }
        if path == "/v6/manifest":
            return self._manifest()
        if path == "/v6/merge":
            changed = self._merge_metadata(request)
            return {"ok": True, "changed": bool(changed)}
        if path == "/v6/blob/get":
            uidl = str(request.get("uidl", ""))
            if not UIDL_RE.fullmatch(uidl):
                raise ValueError("Invalid email identifier.")
            _data, messages = self._message_map()
            info = messages.get(uidl)
            if not isinstance(info, dict) or info.get("folder") not in FOLDER_NAMES:
                raise FileNotFoundError("Email is not present on this peer.")
            file_path = self._message_file(uidl, info["folder"])
            if not file_path.is_file():
                raise FileNotFoundError("Email data file is missing on this peer.")
            raw = file_path.read_bytes()
            if len(raw) > MAX_BLOB_COMPRESSED:
                raise ValueError("Email is too large for LAN transfer.")
            _validate_gzip_blob(raw)
            return {"uidl": uidl, "folder": info["folder"], "data": base64.b64encode(raw).decode("ascii"), "sha256": _hash_file(file_path)}
        if path == "/v6/blob/put":
            uidl = str(request.get("uidl", ""))
            folder = str(request.get("folder", ""))
            if not UIDL_RE.fullmatch(uidl) or folder not in FOLDER_NAMES:
                raise ValueError("Invalid email identifier or folder.")
            encoded = request.get("data", "")
            if not isinstance(encoded, str) or len(encoded) > ((MAX_BLOB_COMPRESSED + 2) // 3) * 4 + 8:
                raise ValueError("Email data exceeds the transfer limit.")
            blob = base64.b64decode(encoded, validate=True)
            _validate_gzip_blob(blob)
            digest = hashlib.sha256(gzip.decompress(blob)).hexdigest()
            if not hmac.compare_digest(digest, str(request.get("sha256", ""))):
                raise ValueError("Email data failed its integrity check.")
            content_updated_at = request.get("content_updated_at")
            self._accept_blob(uidl, folder, blob, str(content_updated_at or ""))
            return {"ok": True}
        if path == "/v6/pop-request":
            sent_at = float(request.get("sent_at", 0) or 0)
            if abs(time.time() - sent_at) > 60:
                raise ValueError("Expired POP request.")
            self.pop_requested.set()
            self.sync_wakeup.set()
            return {"ok": True, "accepted": True}
        raise FileNotFoundError("Unknown LAN sync endpoint.")

    def _accept_blob(self, uidl: str, folder: str, blob: bytes, content_updated_at: str = ""):
        with self.lock:
            data = _read_json(self.messages_path, {"messages": {}})
            messages = data.get("messages", {}) if isinstance(data, dict) else {}
            info = messages.get(uidl)
            if not isinstance(info, dict):
                raise ValueError("Email metadata must be synchronized before its body.")
            # Only write to the folder selected by the winning metadata state.
            active_folder = info.get("folder")
            if active_folder not in FOLDER_NAMES:
                raise ValueError("Invalid target mailbox folder.")
            expected_content_time = str(info.get("content_updated_at") or info.get("received") or "")
            if not content_updated_at or _parse_time(content_updated_at) != _parse_time(expected_content_time):
                raise ValueError("This email body update is stale; sync metadata again first.")
            if folder != active_folder:
                raise ValueError("The email folder changed; sync metadata again first.")
            target = self._message_file(uidl, active_folder)
            target.parent.mkdir(parents=True, exist_ok=True)
            temp = target.with_name(target.name + f".{uuid.uuid4().hex}.tmp")
            try:
                temp.write_bytes(blob)
                os.replace(temp, target)
            finally:
                temp.unlink(missing_ok=True)
        if self.on_change:
            try:
                self.on_change()
            except Exception:
                pass

    def _server_manifest_merge(self, manifest):
        return self._merge_metadata(manifest)

    def _peer_sync(self, peer):
        host, port = peer["ip"], int(peer["port"])
        remote = self._http_post(
            "/v6/manifest",
            self._encrypt("/v6/manifest", {
                "protocol": LAN_PROTOCOL, "sync_group_id": self.sync_group_id,
                "node_id": self.node_id, "port": TCP_PORT,
                "state": self._local_election_state(),
                "peer_view": self._authenticated_peer_ids(),
            }),
            host, port, timeout=7,
        )
        if remote.get("sync_group_id") != self.sync_group_id or remote.get("protocol") != LAN_PROTOCOL:
            raise ValueError("Peer account or protocol does not match.")
        remote_state = remote.get("state", {}) if isinstance(remote.get("state"), dict) else {}
        self._register_authenticated_peer(
            str(remote.get("node_id", peer.get("node_id", ""))),
            host, port, inbound=False, remote_state=remote_state,
            remote_peer_view=remote.get("peer_view"),
        )
        self._merge_metadata(remote)

        # Pull missing or newer message bodies from the peer.
        _local_data, local_messages = self._message_map()
        for uidl, item in remote.get("messages", {}).items():
            if not isinstance(item, dict) or not UIDL_RE.fullmatch(str(uidl)):
                continue
            remote_info = item.get("info", {})
            folder = remote_info.get("folder", item.get("folder"))
            if folder not in FOLDER_NAMES:
                continue
            path = self._message_file(uidl, folder)
            remote_hash = str(item.get("raw_sha256", ""))
            should_pull = not path.is_file()
            if path.is_file() and remote_hash:
                try:
                    local_hash = self._cached_blob_hash(path)
                    local_info = local_messages.get(uidl, {})
                    should_pull = local_hash != remote_hash and _parse_time(remote_info.get("content_updated_at") or remote_info.get("received")) >= _parse_time(local_info.get("content_updated_at") or local_info.get("received"))
                except Exception:
                    should_pull = True
            if should_pull and remote_hash:
                response = self._http_post(
                    "/v6/blob/get",
                    self._encrypt("/v6/blob/get", {"uidl": uidl}),
                    host, port,
                )
                blob = base64.b64decode(response.get("data", ""), validate=True)
                _validate_gzip_blob(blob)
                actual_hash = hashlib.sha256(gzip.decompress(blob)).hexdigest()
                if not hmac.compare_digest(actual_hash, remote_hash):
                    raise ValueError(f"Email integrity check failed for {uidl[:18]}.")
                # Re-check metadata under the storage lock before replacing a
                # body. The message may have been moved, deleted, or updated
                # while the network request was in flight.
                latest = self._message_map()[1].get(uidl, {})
                remote_content_time = (remote_info.get("content_updated_at")
                                       or remote_info.get("received") or "")
                latest_content_time = (latest.get("content_updated_at")
                                       or latest.get("received") or "")
                target_folder = latest.get("folder")
                if (target_folder != folder
                        or _parse_time(latest_content_time) != _parse_time(remote_content_time)):
                    continue
                self._accept_blob(uidl, target_folder, blob, str(remote_content_time))

        # Push local metadata/tombstones/contacts, then missing or newer bodies.
        local_manifest = self._manifest()
        self._http_post(
            "/v6/merge",
            self._encrypt("/v6/merge", local_manifest),
            host, port,
        )
        remote_messages = remote.get("messages", {})
        for uidl, item in local_manifest.get("messages", {}).items():
            info = item.get("info", {})
            folder = info.get("folder", item.get("folder"))
            if folder not in FOLDER_NAMES or not item.get("raw_sha256"):
                continue
            remote_item = remote_messages.get(uidl, {}) if isinstance(remote_messages, dict) else {}
            remote_hash = remote_item.get("raw_sha256", "") if isinstance(remote_item, dict) else ""
            if remote_hash == item["raw_sha256"]:
                continue
            remote_info = remote_item.get("info", {}) if isinstance(remote_item, dict) else {}
            local_time = _parse_time(info.get("content_updated_at") or info.get("received"))
            remote_time = _parse_time(remote_info.get("content_updated_at") or remote_info.get("received"))
            if remote_item and local_time < remote_time:
                continue
            path = self._message_file(uidl, folder)
            if not path.is_file():
                continue
            blob = path.read_bytes()
            if len(blob) > MAX_BLOB_COMPRESSED:
                continue
            self._http_post(
                "/v6/blob/put",
                self._encrypt("/v6/blob/put", {
                    "uidl": uidl, "folder": folder,
                    "sha256": item["raw_sha256"],
                    "content_updated_at": info.get("content_updated_at") or info.get("received") or "",
                    "data": base64.b64encode(blob).decode("ascii"),
                }),
                host, port,
            )

        self.last_sync_at = _utc_now()
        self.last_peer_count = len(self.active_peers())
        if self.on_change:
            try:
                self.on_change()
            except Exception:
                pass
        return True

    def _register_authenticated_peer(
        self, node_id: str, peer_ip: str, port: int = TCP_PORT,
        *, inbound: bool, remote_state: Optional[dict] = None,
        remote_peer_view=None,
    ):
        """Record a peer only after an AES-GCM-authenticated TCP exchange."""
        if not re.fullmatch(r"[a-f0-9]{32}", str(node_id)) or node_id == self.node_id:
            return
        address = ipaddress.ip_address(peer_ip)
        if not (address.is_private or address.is_link_local or address.is_loopback):
            return
        if int(port) < 1024 or int(port) > 65535:
            return
        now = time.monotonic()
        with self.peers_lock:
            for old_node, old_peer in list(self.peers.items()):
                if now - float(old_peer.get("last_seen", 0.0) or 0.0) > PEER_TTL:
                    self.peers.pop(old_node, None)
                    self._peer_heartbeat_errors.pop(old_node, None)
            if str(node_id) not in self.peers and len(self.peers) >= MAX_PEERS:
                # Refuse excess live peers rather than allowing unbounded
                # discovery state or spawning more heartbeat work than tested.
                return
            item = self.peers.setdefault(str(node_id), {
                "node_id": str(node_id), "ip": str(address), "port": int(port),
                "last_seen": now, "verified_at": 0.0,
                "last_inbound": 0.0, "last_outbound": 0.0,
                "last_heartbeat_at": 0.0,
            })
            item.update({
                "node_id": str(node_id), "ip": str(address), "port": int(port),
                "last_seen": now, "verified_at": now,
                "verification_error": "",
            })
            if inbound:
                item["last_inbound"] = now
            else:
                item["last_outbound"] = now
            item["last_heartbeat_at"] = now
            if isinstance(remote_peer_view, list):
                clean_view = sorted({
                    str(value) for value in remote_peer_view[:MAX_PEERS + 1]
                    if re.fullmatch(r"[a-f0-9]{32}", str(value))
                })
                item["peer_view"] = clean_view
            if isinstance(remote_state, dict):
                item["last_pop_success"] = remote_state.get("last_pop_success")
                item["server_uidl_count"] = max(
                    0, min(MAX_MESSAGES, int(remote_state.get("server_uidl_count", 0) or 0))
                )
                item["server_uidl_digest"] = str(remote_state.get("server_uidl_digest", ""))[:128]
                item["last_pop_leader"] = remote_state.get("last_pop_leader")
                item["pop_lease_owner"] = remote_state.get("pop_lease_owner")
                item["pop_lease_until"] = float(remote_state.get("pop_lease_until", 0) or 0)
                item["pop_busy"] = bool(remote_state.get("pop_busy", False))
                item["pop_lease_updated_at"] = float(remote_state.get("pop_lease_updated_at", 0) or 0)
                item["smtp_lease_owner"] = remote_state.get("smtp_lease_owner")
                item["smtp_lease_until"] = float(remote_state.get("smtp_lease_until", 0) or 0)
                item["smtp_busy"] = bool(remote_state.get("smtp_busy", False))
                item["smtp_lease_updated_at"] = float(remote_state.get("smtp_lease_updated_at", 0) or 0)

    def _broadcast_targets(self):
        """Return global plus per-interface subnet broadcasts.

        Sending only to 255.255.255.255 is unreliable on Windows PCs with
        multiple adapters, Wi-Fi/Ethernet, VPNs, or some router configurations.
        psutil provides the correct subnet mask when available; a /24 hostname
        fallback still improves discovery when it is not.
        """
        targets = {"255.255.255.255"}
        try:
            import psutil
            for addresses in psutil.net_if_addrs().values():
                for entry in addresses:
                    if entry.family != socket.AF_INET or not entry.address or not entry.netmask:
                        continue
                    try:
                        interface = ipaddress.IPv4Interface(f"{entry.address}/{entry.netmask}")
                    except ValueError:
                        continue
                    address = interface.ip
                    if address.is_loopback or address.is_unspecified or not address.is_private:
                        continue
                    broadcast = interface.network.broadcast_address
                    if broadcast != address and not broadcast.is_multicast:
                        targets.add(str(broadcast))
        except Exception:
            try:
                for result in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
                    address = ipaddress.IPv4Address(result[4][0])
                    if address.is_private and not address.is_loopback:
                        targets.add(str(ipaddress.IPv4Network(f"{address}/24", strict=False).broadcast_address))
            except Exception:
                pass
        return sorted(targets)

    def _handle_http(self, handler):
        path = urlsplit(handler.path).path
        if path not in ("/v6/heartbeat", "/v6/manifest", "/v6/merge", "/v6/blob/get", "/v6/blob/put", "/v6/pop-request"):
            handler.send_error(404)
            return
        try:
            length = int(handler.headers.get("Content-Length", "0"))
            if length <= 0 or length > MAX_HTTP_BODY:
                raise ValueError("Invalid request size.")
            # The sync group identity is authenticated inside the AES-GCM
            # ciphertext/AAD rather than exposed in a plaintext HTTP header.
            handler.connection.settimeout(20)
            body = handler.rfile.read(length)
            if len(body) != length:
                raise ValueError("Incomplete request body.")
            result = self._handle_request(path, handler.client_address[0], body)
            packet = self._encrypt(path, result)
            handler.send_response(200)
            handler.send_header("Content-Type", "application/octet-stream")
            handler.send_header("Content-Length", str(len(packet)))
            handler.send_header("Cache-Control", "no-store")
            handler.end_headers()
            handler.wfile.write(packet)
        except PermissionError:
            handler.send_error(403)
        except FileNotFoundError:
            handler.send_error(404)
        except Exception:
            # Do not leak mailbox, authentication, or filesystem details over LAN.
            handler.send_error(400)

    def _start_http(self):
        """Bind and start the permanent encrypted TCP mailbox listener."""
        manager = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            def do_POST(self):
                manager._handle_http(self)
            def log_message(self, *_args):
                return

        class Server(http.server.ThreadingHTTPServer):
            daemon_threads = True
            allow_reuse_address = True
            request_queue_size = 32

            def __init__(self, *args, **kwargs):
                self.request_slots = threading.BoundedSemaphore(16)
                super().__init__(*args, **kwargs)

            def process_request(self, request, client_address):
                if not self.request_slots.acquire(blocking=False):
                    self.shutdown_request(request)
                    return
                try:
                    super().process_request(request, client_address)
                except Exception:
                    self.request_slots.release()
                    raise

            def process_request_thread(self, request, client_address):
                try:
                    super().process_request_thread(request, client_address)
                finally:
                    self.request_slots.release()

        server = Server(("0.0.0.0", TCP_PORT), Handler)
        server.timeout = 1.0
        thread = threading.Thread(
            target=server.serve_forever,
            kwargs={"poll_interval": 0.5},
            daemon=True,
            name="NetZeroLANHTTP",
        )
        thread.start()
        self.httpd = server
        self.server_thread = thread
        self.threads = [t for t in self.threads if t.is_alive()]
        self.threads.append(thread)
        self.service_error = ""
        self.service_status = "TCP listener active"

    def _http_listener_healthy(self) -> bool:
        server = self.httpd
        thread = self.server_thread
        try:
            return bool(
                server is not None and thread is not None and thread.is_alive()
                and server.socket is not None and server.socket.fileno() >= 0
            )
        except Exception:
            return False

    def _discovery_socket_healthy(self) -> bool:
        sock = self.discovery_socket
        thread = self.discovery_thread
        try:
            return bool(
                sock is not None and sock.fileno() >= 0
                and thread is not None and thread.is_alive()
            )
        except Exception:
            return False

    def coordination_ready(self) -> bool:
        """True only while all always-on LAN control services are alive."""
        if not self.enabled or not self.started:
            return False
        now = time.monotonic()
        heartbeat_fresh = (
            self.last_heartbeat_cycle_at > 0
            and now - self.last_heartbeat_cycle_at <= max(HEARTBEAT_INTERVAL * 5, 25.0)
        )
        advertiser_fresh = (
            self.last_discovery_sent_at > 0
            and now - self.last_discovery_sent_at <= max(DISCOVERY_INTERVAL * 4, 12.0)
        )
        return bool(
            self._http_listener_healthy()
            and self._discovery_socket_healthy()
            and self.advertise_thread is not None and self.advertise_thread.is_alive()
            and self.heartbeat_thread is not None and self.heartbeat_thread.is_alive()
            and self.sync_thread is not None and self.sync_thread.is_alive()
            and self.supervisor_thread is not None and self.supervisor_thread.is_alive()
            and heartbeat_fresh and advertiser_fresh
        )

    def service_diagnostics(self) -> dict:
        """Return safe LAN service/peer diagnostics for the UI or support log."""
        now = time.monotonic()
        peers = self.active_peers(verified_only=False)
        try:
            election_settled, election_leader, election_detail = self.election_status()
        except Exception as exc:
            election_settled, election_leader, election_detail = False, False, str(exc)[:180]
        return {
            "ready": self.coordination_ready(),
            "status": self.service_status,
            "error": self.service_error,
            "tcp_listener": self._http_listener_healthy(),
            "udp_listener": self._discovery_socket_healthy(),
            "advertiser": bool(self.advertise_thread and self.advertise_thread.is_alive()),
            "heartbeat_worker": bool(self.heartbeat_thread and self.heartbeat_thread.is_alive()),
            "sync_worker": bool(self.sync_thread and self.sync_thread.is_alive()),
            "supervisor": bool(self.supervisor_thread and self.supervisor_thread.is_alive()),
            "peer_count": len(peers),
            "verified_peer_count": len(self.active_peers(verified_only=True)),
            "node_id": self.node_id,
            "peer_view": self._authenticated_peer_ids(),
            "election_settled": bool(election_settled),
            "election_is_downloader": bool(election_leader) if election_settled else False,
            "solo_downloader_mode": bool(election_settled and election_leader and not peers),
            "election_detail": election_detail,
            "last_heartbeat_seconds_ago": (now - self.last_heartbeat_at) if self.last_heartbeat_at else None,
            "last_heartbeat_cycle_seconds_ago": (now - self.last_heartbeat_cycle_at) if self.last_heartbeat_cycle_at else None,
            "last_discovery_sent_seconds_ago": (now - self.last_discovery_sent_at) if self.last_discovery_sent_at else None,
            "last_discovery_received_seconds_ago": (now - self.last_discovery_received_at) if self.last_discovery_received_at else None,
            "discovery_send_count": self.last_discovery_send_count,
            "discovery_target_count": self.last_discovery_target_count,
            "discovery_send_failures": self.discovery_send_failures,
            "discovery_packets_received": self.discovery_packets_received,
            "discovery_beacons_accepted": self.discovery_beacons_accepted,
            "discovery_auth_failures": self.discovery_auth_failures,
            "discovery_invalid_packets": self.discovery_invalid_packets,
            "discovery_self_packets_ignored": self.discovery_self_packets_ignored,
            "discovery_rejections_by_ip": dict(self.discovery_rejections_by_ip),
            "last_discovery_rejected_ip": self.last_discovery_rejected_ip,
            "last_discovery_rejected_type": self.last_discovery_rejected_type,
            "last_discovery_rejected_size": self.last_discovery_rejected_size,
            "discovery_send_error": self.last_discovery_send_error,
            "discovery_receive_error": self.last_discovery_receive_error,
            "discovery_targets": list(self.last_discovery_targets),
            "last_sync_cycle_seconds_ago": (now - self.last_sync_cycle_at) if self.last_sync_cycle_at else None,
            "peer_view_stable_seconds": max(0.0, now - self._agreed_view_since) if self._agreed_view_since else 0.0,
            "candidate_stable_seconds": max(0.0, now - self._candidate_stable_since) if self._candidate_stable_since else 0.0,
            "peer_view_converged": bool(self._agreed_view_signature),
            "candidate_view_stable": bool(self._candidate_signature),
            "heartbeat_interval_seconds": HEARTBEAT_INTERVAL,
            "discovery_interval_seconds": DISCOVERY_INTERVAL,
            "sync_interval_seconds": SYNC_INTERVAL,
            "tcp_port": TCP_PORT,
            "udp_port": UDP_PORT,
        }

    def _bind_discovery_socket(self):
        """Bind the fixed UDP discovery port; keep it open for this app lifetime."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            # On Windows, exclusive use prevents another process from silently
            # sharing this UDP port and stealing discovery datagrams.
            exclusive = getattr(socket, "SO_EXCLUSIVEADDRUSE", None)
            if exclusive is not None:
                sock.setsockopt(socket.SOL_SOCKET, exclusive, 1)
            else:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if hasattr(socket, "SO_REUSEPORT") and os.name != "nt":
                try:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
                except OSError:
                    pass
            sock.bind(("0.0.0.0", UDP_PORT))
            sock.settimeout(1.0)
        except Exception:
            sock.close()
            raise
        self.discovery_socket = sock
        self.last_discovery_targets = self._broadcast_targets()
        self.last_discovery_refresh = time.monotonic()
        self._start_discovery_listener(sock)

    def _start_discovery_listener(self, sock):
        def listen():
            while not self.stop_event.is_set() and self.discovery_socket is sock:
                try:
                    packet, address = sock.recvfrom(8192)
                except socket.timeout:
                    continue
                except OSError as exc:
                    if not self.stop_event.is_set():
                        self.last_discovery_receive_error = f"UDP receive: {str(exc)[:120]}"
                    break

                self.discovery_packets_received += 1
                try:
                    msg = self._decrypt_discovery(packet)
                except Exception as exc:
                    # Keep the sender address and failure class, but never log
                    # credentials, derived keys, or password-verifier material.
                    source_ip = str(address[0])
                    error_type = type(exc).__name__
                    self.last_discovery_rejected_ip = source_ip
                    self.last_discovery_rejected_type = error_type
                    self.last_discovery_rejected_size = len(packet)
                    self.discovery_rejections_by_ip[source_ip] = (
                        self.discovery_rejections_by_ip.get(source_ip, 0) + 1
                    )
                    if len(self.discovery_rejections_by_ip) > 16:
                        oldest_ip = next(iter(self.discovery_rejections_by_ip))
                        if oldest_ip != source_ip:
                            self.discovery_rejections_by_ip.pop(oldest_ip, None)
                    if error_type == "InvalidTag":
                        self.discovery_auth_failures += 1
                        reason = "AES-GCM authentication failed; sender is using a different key/account or incompatible beacon data"
                    else:
                        self.discovery_invalid_packets += 1
                        reason = f"malformed/unreadable beacon ({error_type})"
                    self.last_discovery_receive_error = (
                        f"{reason} from {source_ip}; packet={len(packet)} bytes"
                    )
                    continue

                try:
                    if msg.get("protocol") != LAN_PROTOCOL:
                        self.discovery_invalid_packets += 1
                        self.last_discovery_receive_error = "Beacon protocol mismatch."
                        continue
                    beacon_time = float(msg.get("beacon_time", 0) or 0)
                    if abs(time.time() - beacon_time) > PEER_TTL:
                        self.discovery_invalid_packets += 1
                        self.last_discovery_receive_error = "Beacon timestamp outside allowed window."
                        continue
                    node = str(msg.get("node_id", ""))
                    if node == self.node_id:
                        # Our own broadcast can be looped back by Windows or
                        # an adapter. It is expected, not a malformed packet.
                        self.discovery_self_packets_ignored += 1
                        continue
                    if not node or not re.fullmatch(r"[a-f0-9]{32}", node):
                        self.discovery_invalid_packets += 1
                        self.last_discovery_receive_error = f"Invalid node ID in beacon from {address[0]}."
                        continue
                    ip = address[0]
                    addr_obj = ipaddress.ip_address(ip)
                    if not (addr_obj.is_private or addr_obj.is_link_local):
                        self.discovery_invalid_packets += 1
                        continue
                    port = int(msg.get("port", TCP_PORT))
                    if port < 1024 or port > 65535:
                        self.discovery_invalid_packets += 1
                        continue

                    self.last_discovery_received_at = time.monotonic()
                    self.discovery_beacons_accepted += 1
                    self.last_discovery_receive_error = ""
                    with self.peers_lock:
                        previous = self.peers.get(node, {})
                        self.peers[node] = {
                            "node_id": node, "ip": ip, "port": port,
                            "last_seen": time.monotonic(),
                            "verified_at": previous.get("verified_at", 0.0),
                            "last_inbound": previous.get("last_inbound", 0.0),
                            "last_outbound": previous.get("last_outbound", 0.0),
                            "last_heartbeat_at": previous.get("last_heartbeat_at", 0.0),
                            "verification_error": previous.get("verification_error", ""),
                            "last_heartbeat_error": previous.get("last_heartbeat_error", ""),
                            "peer_view": previous.get("peer_view", []),
                            "advertised_peer_view": [
                                str(value) for value in msg.get("peer_view", [])[:MAX_PEERS + 1]
                                if re.fullmatch(r"[a-f0-9]{32}", str(value))
                            ] if isinstance(msg.get("peer_view", []), list) else [],
                            "last_pop_success": msg.get("last_pop_success"),
                            "server_uidl_count": max(0, min(MAX_MESSAGES, int(msg.get("server_uidl_count", 0) or 0))),
                            "server_uidl_digest": str(msg.get("server_uidl_digest", ""))[:128],
                            "last_pop_leader": msg.get("last_pop_leader"),
                            "pop_lease_owner": msg.get("pop_lease_owner"),
                            "pop_lease_until": float(msg.get("pop_lease_until", 0) or 0),
                            "pop_busy": bool(msg.get("pop_busy", False)),
                            "pop_lease_updated_at": float(msg.get("pop_lease_updated_at", 0) or 0),
                            "smtp_lease_owner": msg.get("smtp_lease_owner"),
                            "smtp_lease_until": float(msg.get("smtp_lease_until", 0) or 0),
                            "smtp_busy": bool(msg.get("smtp_busy", False)),
                            "smtp_lease_updated_at": float(msg.get("smtp_lease_updated_at", 0) or 0),
                        }
                except Exception as exc:
                    self.discovery_invalid_packets += 1
                    self.last_discovery_receive_error = f"Invalid beacon: {str(exc)[:100]}"

        thread = threading.Thread(target=listen, daemon=True, name="NetZeroLANDiscoveryListen")
        thread.start()
        self.discovery_thread = thread
        self.threads = [t for t in self.threads if t.is_alive()]
        self.threads.append(thread)

    def _discovery_payload(self):
        """Build a minimal encrypted beacon independent of election state.

        Discovery must run before an election can settle. Calling
        election_status() here was both unnecessary and unsafe: it referenced
        names that were not defined in this scope and crashed every beacon.
        Election details are exchanged over the authenticated TCP heartbeat.
        """
        state = self._local_election_state()
        return {
            "protocol": LAN_PROTOCOL,
            "sync_group_id": self.sync_group_id,
            "node_id": self.node_id,
            "peer_view": self._authenticated_peer_ids(),
            "beacon_time": time.time(),
            "port": TCP_PORT,
            "last_pop_success": state.get("last_pop_success"),
            "server_uidl_count": int(state.get("server_uidl_count", 0) or 0),
            "server_uidl_digest": state.get("server_uidl_digest", ""),
            "last_pop_leader": state.get("last_pop_leader"),
            "pop_lease_owner": state.get("pop_lease_owner"),
            "pop_lease_until": float(state.get("pop_lease_until", 0) or 0),
            "pop_busy": bool(state.get("pop_busy", False)),
            "pop_lease_updated_at": float(state.get("pop_lease_updated_at", 0) or 0),
            "smtp_lease_owner": state.get("smtp_lease_owner"),
            "smtp_lease_until": float(state.get("smtp_lease_until", 0) or 0),
            "smtp_busy": bool(state.get("smtp_busy", False)),
            "smtp_lease_updated_at": float(state.get("smtp_lease_updated_at", 0) or 0),
        }

    def _advertise_loop(self):
        """Continuously send encrypted broadcasts and unicast to known peers."""
        while not self.stop_event.is_set():
            now = time.monotonic()
            if now - self.last_discovery_refresh >= BROADCAST_REFRESH_INTERVAL:
                try:
                    self.last_discovery_targets = self._broadcast_targets()
                    self.last_discovery_refresh = now
                except Exception as exc:
                    self.service_error = f"Broadcast refresh: {str(exc)[:120]}"

            sock = self.discovery_socket
            if sock is None or sock.fileno() < 0:
                detail = "UDP discovery socket is not available."
                self.last_discovery_send_error = detail
                self.discovery_send_failures += 1
                self.stop_event.wait(DISCOVERY_INTERVAL)
                continue

            try:
                packet = self._encrypt_discovery(self._discovery_payload())
                targets = set(self.last_discovery_targets or ["255.255.255.255"])
                # Broadcast is needed for initial discovery. Direct unicast to
                # already-known peers also works on APs that suppress broadcasts.
                for peer in self.active_peers(verified_only=False)[:MAX_PEERS]:
                    try:
                        addr = ipaddress.ip_address(str(peer.get("ip", "")))
                        if addr.is_private or addr.is_link_local:
                            targets.add(str(addr))
                    except ValueError:
                        continue

                sent = 0
                failures = []
                self.last_discovery_target_count = len(targets)
                for target in sorted(targets):
                    try:
                        sock.sendto(packet, (target, UDP_PORT))
                        sent += 1
                    except OSError as exc:
                        failures.append(f"{target}: {exc}")

                self.last_discovery_send_count = sent
                if sent:
                    self.last_discovery_sent_at = time.monotonic()
                    self.first_discovery_sent.set()
                    self.last_discovery_send_error = (
                        f"Partial UDP send: {failures[0][:100]}" if failures else ""
                    )
                    if self.service_error.startswith("UDP advertise:"):
                        self.service_error = ""
                else:
                    self.discovery_send_failures += 1
                    detail = failures[0][:130] if failures else "no broadcast targets"
                    self.last_discovery_send_error = detail
                    self.service_error = f"UDP advertise: {detail}"
            except Exception as exc:
                self.discovery_send_failures += 1
                detail = f"{type(exc).__name__}: {str(exc)[:120]}"
                self.last_discovery_send_error = detail
                self.service_error = f"UDP advertise: {detail}"
                if self._last_logged_discovery_error != detail:
                    self._log_service_event(f"UDP advertiser failed: {detail}")
                    self._last_logged_discovery_error = detail

            self.stop_event.wait(DISCOVERY_INTERVAL)

    def _start_advertiser(self):
        thread = threading.Thread(
            target=self._advertise_loop, daemon=True, name="NetZeroLANDiscoverySend"
        )
        thread.start()
        self.advertise_thread = thread
        self.threads = [t for t in self.threads if t.is_alive()]
        self.threads.append(thread)

    def _start_discovery(self):
        self._bind_discovery_socket()
        self._start_advertiser()

    def _heartbeat_peer(self, peer):
        """Verify a peer using a tiny authenticated TCP request, not a full manifest."""
        host = str(peer.get("ip", ""))
        port = int(peer.get("port", TCP_PORT))
        request = {
            "protocol": LAN_PROTOCOL,
            "sync_group_id": self.sync_group_id,
            "node_id": self.node_id,
            "port": TCP_PORT,
            "sent_at": time.time(),
            "state": self._local_election_state(),
            "peer_view": self._authenticated_peer_ids(),
        }
        response = self._http_post(
            "/v6/heartbeat", self._encrypt("/v6/heartbeat", request),
            host, port, timeout=HEARTBEAT_TIMEOUT_SECONDS,
        )
        remote_node = str(response.get("node_id", ""))
        if (response.get("protocol") != LAN_PROTOCOL
                or response.get("sync_group_id") != self.sync_group_id
                or not re.fullmatch(r"[a-f0-9]{32}", remote_node)
                or remote_node == self.node_id):
            raise LanSyncError("Peer heartbeat identity or protocol mismatch.")
        self._register_authenticated_peer(
            remote_node, host, port, inbound=False,
            remote_state=response.get("state"),
            remote_peer_view=response.get("peer_view"),
        )
        with self.peers_lock:
            item = self.peers.get(remote_node)
            if item is not None:
                item["last_heartbeat_at"] = time.monotonic()
                item["last_heartbeat_error"] = ""
        self.last_heartbeat_at = time.monotonic()
        self._peer_heartbeat_errors.pop(remote_node, None)
        return True

    def _heartbeat_loop(self):
        """Keep all discovered peers verified without serial timeout delays."""
        while not self.stop_event.is_set():
            peers = self.active_peers(verified_only=False)[:MAX_PEERS]
            if peers:
                workers = max(1, min(HEARTBEAT_MAX_WORKERS, len(peers)))
                with concurrent.futures.ThreadPoolExecutor(
                    max_workers=workers, thread_name_prefix="NZHeartbeatPeer"
                ) as pool:
                    futures = {
                        pool.submit(self._heartbeat_peer, peer): peer
                        for peer in peers
                    }
                    for future in concurrent.futures.as_completed(futures):
                        peer = futures[future]
                        node = str(peer.get("node_id", ""))
                        try:
                            future.result()
                        except Exception as exc:
                            self._peer_heartbeat_errors[node] = time.monotonic()
                            with self.peers_lock:
                                current = self.peers.get(node)
                                if current is not None:
                                    current["verification_error"] = str(exc)[:180]
            self.last_heartbeat_cycle_at = time.monotonic()
            self.stop_event.wait(HEARTBEAT_INTERVAL)

    def _ensure_network_services(self):
        """Self-heal listener/advertiser threads without silently leaving LAN mode."""
        with self.service_lock:
            if self.stop_event.is_set():
                return False
            if not self._http_listener_healthy():
                old = self.httpd
                if old is not None:
                    try:
                        old.server_close()
                    except Exception:
                        pass
                self.httpd = None
                self.server_thread = None
                self._start_http()
            if not self._discovery_socket_healthy():
                old_sock = self.discovery_socket
                self.discovery_socket = None
                if old_sock is not None:
                    try:
                        old_sock.close()
                    except OSError:
                        pass
                self._bind_discovery_socket()
            if self.advertise_thread is None or not self.advertise_thread.is_alive():
                self._start_advertiser()
            return True

    def _sync_loop(self):
        """Bulk-sync metadata, email bodies and contacts after light heartbeats."""
        self.stop_event.wait(ELECTION_SETTLE_SECONDS + 1)
        jitter = (int(self.node_id[:2], 16) % 4) * 0.7
        while not self.stop_event.is_set():
            # Clear before work so a local edit during the work phase remains
            # signaled and causes an immediate next pass instead of being lost.
            self.sync_wakeup.clear()
            discovered = self.active_peers(verified_only=False)
            for peer in discovered[:32]:
                if self.stop_event.is_set():
                    break
                try:
                    self._peer_sync(peer)
                except Exception as exc:
                    with self.peers_lock:
                        current = self.peers.get(peer.get("node_id"))
                        if current is not None:
                            current["verification_error"] = str(exc)[:180]
                    self._send_status(
                        f"LAN peer {str(peer.get('node_id', ''))[:8]} sync warning: {str(exc)[:120]}"
                    )
            verified = self.active_peers(verified_only=True)
            self.last_peer_count = len(verified)
            self.last_sync_cycle_at = time.monotonic()
            _settled, _is_leader, info = self.election_status()
            self._send_status(f"LAN sync: {info}")
            self.sync_wakeup.wait(SYNC_INTERVAL + jitter)

    def _start_worker(self, attribute: str, target, name: str):
        # The UI watchdog and internal supervisor may request recovery together.
        # Serialize the check-and-create pair so only one replacement is started.
        with self.service_lock:
            current = getattr(self, attribute, None)
            if current is not None and current.is_alive():
                return current
            self.threads = [t for t in self.threads if t.is_alive()]
            thread = threading.Thread(target=target, daemon=True, name=name)
            setattr(self, attribute, thread)
            thread.start()
            self.threads.append(thread)
            return thread

    def _ensure_worker_threads(self):
        if self.stop_event.is_set():
            return False
        self._start_worker("heartbeat_thread", self._heartbeat_loop, "NetZeroLANHeartbeat")
        self._start_worker("sync_thread", self._sync_loop, "NetZeroLANSynchronizer")
        return True

    def ensure_running(self):
        """On-demand watchdog hook used by the UI as a second line of recovery."""
        if self.stop_event.is_set() or not self.started:
            return False
        try:
            self._ensure_network_services()
            self._ensure_worker_threads()
            supervisor = self.supervisor_thread
            if supervisor is None or not supervisor.is_alive():
                thread = threading.Thread(
                    target=self._supervisor_loop, daemon=True,
                    name="NetZeroLANServiceWatchdog",
                )
                self.supervisor_thread = thread
                thread.start()
                self.threads.append(thread)
            return self.coordination_ready()
        except Exception as exc:
            self.service_status = "LAN service recovery failed; POP3 remains paused"
            self.service_error = str(exc)[:240]
            return False

    def _supervisor_loop(self):
        while not self.stop_event.wait(SERVICE_HEALTH_INTERVAL):
            try:
                self._ensure_network_services()
                self._ensure_worker_threads()
                if self.coordination_ready():
                    self.service_status = "TCP/UDP ports active; encrypted peer heartbeats running"
                    self.service_error = ""
                else:
                    self.service_status = "LAN service recovering; POP3 remains paused"
            except Exception as exc:
                self.service_status = "LAN listener recovery failed; POP3 remains paused"
                self.service_error = str(exc)[:240]
                self._log_service_event(f"Watchdog recovery failed: {exc}")
                self._send_status(f"LAN sync: listener recovery failed: {str(exc)[:140]}")

    def lan_diagnostics(self) -> dict:
        info = self.service_diagnostics()
        info["protocol"] = LAN_PROTOCOL
        info["sync_group_id_prefix"] = self.sync_group_id[:8]
        now = time.monotonic()
        with self.peers_lock:
            peers = [dict(p) for p in self.peers.values()]
        info["peers"] = [
            {
                "node_id": p.get("node_id", "")[:8],
                "ip": p.get("ip", ""),
                "verified": bool(float(p.get("verified_at", 0) or 0) >= now - VERIFIED_PEER_TTL),
                "last_seen_seconds": round(max(0.0, now - float(p.get("last_seen", 0) or 0)), 1),
                "last_heartbeat_seconds": round(max(0.0, now - float(p.get("last_heartbeat_at", 0) or 0)), 1) if p.get("last_heartbeat_at") else None,
                "error": str(p.get("verification_error", ""))[:120],
                "peer_view_count": len(p.get("peer_view", [])) if isinstance(p.get("peer_view"), list) else 0,
            }
            for p in peers
        ]
        return info

    def active_peers(self, verified_only: bool = False):
        cutoff = time.monotonic() - PEER_TTL
        verified_cutoff = time.monotonic() - VERIFIED_PEER_TTL
        with self.peers_lock:
            for node in list(self.peers):
                if self.peers[node]["last_seen"] < cutoff:
                    self.peers.pop(node, None)
                    self._peer_heartbeat_errors.pop(node, None)
            peers = [dict(value) for value in self.peers.values()]
        if verified_only:
            peers = [
                peer for peer in peers
                if float(peer.get("verified_at", 0.0) or 0.0) >= verified_cutoff
            ]
        return peers

    def _current_peer_view(self):
        peers = self.active_peers(verified_only=True)
        ids = sorted({self.node_id} | {str(p.get("node_id", "")) for p in peers})
        return ids, peers

    def _candidate_state_signature(self, peers):
        local_state = self._local_election_state()
        candidates = [{
            "node_id": self.node_id,
            "last_pop_success": local_state.get("last_pop_success"),
            "server_uidl_count": int(local_state.get("server_uidl_count", 0) or 0),
            "server_uidl_digest": local_state.get("server_uidl_digest", ""),
        }] + peers
        return tuple(sorted((
            str(item.get("node_id", "")),
            _parse_time(item.get("last_pop_success")),
            int(item.get("server_uidl_count", 0) or 0),
            str(item.get("server_uidl_digest", "")),
        ) for item in candidates))

    def _view_is_converged(self, local_view, peers):
        """Require every authenticated peer to report the exact same group view.

        This is an intentionally fail-closed membership barrier. It prevents
        two partially connected LAN segments from independently electing a
        downloader just because each segment has discovered only some peers.
        """
        expected = sorted(local_view)
        if not peers:
            self._agreed_view_signature = None
            self._agreed_view_since = 0.0
            return False, "No authenticated LAN peers are available."
        missing = []
        for peer in peers:
            remote_view = peer.get("peer_view")
            if not isinstance(remote_view, list) or sorted(set(remote_view)) != expected:
                missing.append(str(peer.get("node_id", ""))[:8])
        if missing:
            self._agreed_view_signature = None
            self._agreed_view_since = 0.0
            return False, (
                "LAN peer lists have not converged yet (" + ", ".join(missing[:8]) +
                "). Waiting for authenticated peer exchange; POP3 remains paused."
            )

        signature = tuple(expected)
        now = time.monotonic()
        if signature != self._agreed_view_signature:
            self._agreed_view_signature = signature
            self._agreed_view_since = now
            return False, "LAN peer list is now consistent; allowing it to stabilize before election."
        if now - self._agreed_view_since < ELECTION_VIEW_STABLE_SECONDS:
            remaining = ELECTION_VIEW_STABLE_SECONDS - (now - self._agreed_view_since)
            return False, f"LAN peer list is consistent; waiting {remaining:.1f}s before election."
        return True, "LAN peer membership is consistent."

    def election_status(self):
        if not self.enabled:
            return True, True, "LAN sync disabled"
        if self.started and not self.coordination_ready():
            return False, False, "LAN TCP/UDP listener or heartbeat service is recovering; POP3 is paused."
        if time.monotonic() < self.started_at + ELECTION_SETTLE_SECONDS:
            return False, False, "Discovering other NetZero Mail computers on the LAN..."
        # A machine must NEVER elect itself just because it has an empty peer
        # list. LAN-enabled mode requires at least one currently reachable,
        # password-authenticated TCP peer. This is the key split-brain guard.
        discovered = self.active_peers(verified_only=False)
        local_view, peers = self._current_peer_view()
        verified_ids = {str(peer.get("node_id", "")) for peer in peers}
        unverified = [
            peer for peer in discovered
            if str(peer.get("node_id", "")) not in verified_ids
        ]
        if unverified:
            ids = ", ".join(str(peer.get("node_id", ""))[:8] for peer in unverified[:8])
            self._agreed_view_signature = None
            self._agreed_view_since = 0.0
            self._candidate_signature = None
            self._candidate_stable_since = 0.0
            return False, False, (
                f"Discovered LAN peer(s) {ids} have not completed authenticated TCP "
                "handshake. Waiting before POP3 election. Check TCP 49751."
            )
        if not peers:
            self._agreed_view_signature = None
            self._agreed_view_since = 0.0
            if discovered:
                # A valid encrypted beacon means another paired client is
                # present. Never fall back to solo mode while that client is
                # still completing its authenticated TCP handshake.
                return False, False, (
                    f"Found {len(discovered)} paired LAN peer(s), but none completed an "
                    "authenticated TCP sync. POP3 is paused while the peer is verified; "
                    "check Private-network firewall access for TCP 49751 and UDP 49752."
                )

            # No paired clients have been discovered after the initial startup
            # discovery window. This computer may temporarily download POP3
            # alone. The advertiser continues running; as soon as a paired
            # beacon appears, the branch above pauses POP3 until normal peer
            # authentication, membership convergence, and election complete.
            # This preserves the normal single-downloader lease as soon as a
            # second computer is found.
            return True, True, (
                "No other paired LAN clients found. This computer is the temporary "
                "solo POP3 downloader and is continuing to search for peers."
            )

        view_ok, view_detail = self._view_is_converged(local_view, peers)
        if not view_ok:
            self._candidate_signature = None
            self._candidate_stable_since = 0.0
            return False, False, view_detail

        candidate_signature = self._candidate_state_signature(peers)
        now_mono = time.monotonic()
        if candidate_signature != self._candidate_signature:
            self._candidate_signature = candidate_signature
            self._candidate_stable_since = now_mono
            return False, False, "Peer membership agrees; POP freshness is changing, waiting for a stable election view."
        if now_mono - self._candidate_stable_since < ELECTION_CANDIDATE_STABLE_SECONDS:
            remaining = ELECTION_CANDIDATE_STABLE_SECONDS - (now_mono - self._candidate_stable_since)
            return False, False, f"Election data is consistent; waiting {remaining:.1f}s for a stable result."

        now_epoch = time.time()
        # A current, advertised lease prevents a newly connected machine from
        # immediately taking over while the elected computer is mid-POP session.
        active_leases = []
        own_owner = self.state.get("pop_lease_owner")
        own_until = float(self.state.get("pop_lease_until", 0) or 0)
        if own_owner == self.node_id and own_until > now_epoch and self.state.get("pop_busy", False):
            active_leases.append(self.node_id)
        active_ids = {peer.get("node_id") for peer in peers}
        for peer in peers:
            owner = peer.get("pop_lease_owner")
            until = float(peer.get("pop_lease_until", 0) or 0)
            if owner and peer.get("pop_busy", False) and owner in active_ids | {self.node_id} and until > now_epoch:
                active_leases.append(owner)
        if active_leases:
            # Identical leases should converge on one owner. In a rare split
            # brain, stable ordering keeps every peer's decision deterministic.
            lease_owner = sorted(set(active_leases))[0]
            if lease_owner == self.node_id:
                return True, True, f"This computer holds the POP3 lease ({len(peers)} peer(s))."
            return True, False, f"Computer {lease_owner[:8]} holds the active POP3 lease; using LAN sync."

        candidates = [{
            "node_id": self.node_id,
            "ip": "127.0.0.1",
            "last_pop_success": self.state.get("last_pop_success"),
            "server_uidl_count": int(self.state.get("server_uidl_count", 0) or 0),
            "server_uidl_digest": self.state.get("server_uidl_digest", ""),
        }] + peers
        candidates.sort(key=lambda item: (
            -_parse_time(item.get("last_pop_success")),
            -int(item.get("server_uidl_count", 0) or 0),
            str(item.get("server_uidl_digest", "")),
            str(item.get("node_id", "")),
        ))
        leader = candidates[0]
        is_leader = leader.get("node_id") == self.node_id
        if is_leader:
            return True, True, f"This computer is the freshest candidate among {len(peers)} authenticated LAN peer(s)."
        return True, False, f"{leader.get('node_id','')[:8]} is the freshest candidate; this computer uses LAN sync."

    def claim_pop_lease(self, lease_seconds: int = 90) -> bool:
        settled, is_leader, _detail = self.election_status()
        if not settled or not is_leader:
            return False
        now = time.time()
        active_peer_ids = {peer.get("node_id") for peer in self.active_peers(verified_only=True)}
        with self.state_lock:
            owner = self.state.get("pop_lease_owner")
            until = float(self.state.get("pop_lease_until", 0) or 0)
            if owner and owner != self.node_id and until > now and owner in active_peer_ids:
                return False
            self.state["pop_lease_owner"] = self.node_id
            self.state["pop_lease_until"] = now + max(45, int(lease_seconds))
            self.state["pop_busy"] = True
            self.state["pop_lease_updated_at"] = now
            _atomic_json(self.state_path, self.state, self.lock)
        self.sync_wakeup.set()
        return True

    def maintain_pop_lease(self, lease_seconds: int = 90):
        with self.state_lock:
            if self.state.get("pop_lease_owner") == self.node_id and self.state.get("pop_busy", False):
                now = time.time()
                self.state["pop_lease_until"] = now + max(45, int(lease_seconds))
                self.state["pop_lease_updated_at"] = now
                _atomic_json(self.state_path, self.state, self.lock)

    def release_pop_lease(self):
        released = False
        with self.state_lock:
            if self.state.get("pop_lease_owner") == self.node_id:
                now = time.time()
                self.state["pop_busy"] = False
                self.state["pop_lease_until"] = now
                self.state["pop_lease_updated_at"] = now
                _atomic_json(self.state_path, self.state, self.lock)
                released = True
        if released:
            self.sync_wakeup.set()

    def claim_smtp_lease(self, lease_seconds: int = 180) -> bool:
        """Claim the separate shared Outbox sender lease on the elected PC."""
        settled, is_leader, _detail = self.election_status()
        if not settled or not is_leader:
            return False
        now = time.time()
        peers = self.active_peers(verified_only=True)
        active_ids = {peer.get("node_id") for peer in peers}
        for peer in peers:
            owner = peer.get("smtp_lease_owner")
            until = float(peer.get("smtp_lease_until", 0) or 0)
            if (peer.get("smtp_busy", False) and owner and owner != self.node_id
                    and owner in active_ids | {self.node_id} and until > now):
                return False
        with self.state_lock:
            owner = self.state.get("smtp_lease_owner")
            until = float(self.state.get("smtp_lease_until", 0) or 0)
            if (self.state.get("smtp_busy", False) and owner and owner != self.node_id
                    and owner in active_ids and until > now):
                return False
            if self.state.get("smtp_busy", False) and owner == self.node_id and until > now:
                self.maintain_smtp_lease(lease_seconds)
                return True
            self.state["smtp_lease_owner"] = self.node_id
            self.state["smtp_lease_until"] = now + max(60, int(lease_seconds))
            self.state["smtp_busy"] = True
            self.state["smtp_lease_updated_at"] = now
            _atomic_json(self.state_path, self.state, self.lock)
        self.sync_wakeup.set()
        return True

    def maintain_smtp_lease(self, lease_seconds: int = 180):
        with self.state_lock:
            if self.state.get("smtp_lease_owner") == self.node_id and self.state.get("smtp_busy", False):
                now = time.time()
                self.state["smtp_lease_until"] = now + max(60, int(lease_seconds))
                self.state["smtp_lease_updated_at"] = now
                _atomic_json(self.state_path, self.state, self.lock)

    def release_smtp_lease(self):
        released = False
        with self.state_lock:
            if self.state.get("smtp_lease_owner") == self.node_id:
                now = time.time()
                self.state["smtp_busy"] = False
                self.state["smtp_lease_until"] = now
                self.state["smtp_lease_updated_at"] = now
                _atomic_json(self.state_path, self.state, self.lock)
                released = True
        if released:
            self.sync_wakeup.set()

    def request_pop_for_follower(self, background: bool = False) -> bool:
        """Forward an explicit manual POP request, never a routine timer tick.

        Followers receive ordinary mailbox changes through peer sync. If every
        background timer asked the leader to poll, a multi-PC LAN would still
        generate repeated POP requests and waste bandwidth/server usage.
        """
        if background:
            return False
        return self.request_pop_now()

    def request_pop_now(self):
        settled, leader, _status = self.election_status()
        if not settled or leader:
            return False
        candidates = self.active_peers(verified_only=True)
        if not candidates:
            return False
        now_epoch = time.time()
        lease_owner = next((peer for peer in candidates if peer.get("pop_busy", False) and peer.get("pop_lease_owner") == peer.get("node_id") and float(peer.get("pop_lease_until", 0) or 0) > now_epoch), None)
        if lease_owner is not None:
            candidates = [lease_owner]
        last_leader = self.state.get("last_pop_leader")
        candidates.sort(key=lambda item: (
            -_parse_time(item.get("last_pop_success")),
            -int(item.get("server_uidl_count", 0) or 0),
            0 if item.get("node_id") == last_leader else 1,
            str(item.get("node_id", "")),
        ))
        best = candidates[0]
        try:
            self._http_post("/v6/pop-request", self._encrypt("/v6/pop-request", {"requester": self.node_id, "sent_at": time.time()}), best["ip"], best["port"])
            return True
        except Exception:
            return False

    def consume_pop_request(self) -> bool:
        was_set = self.pop_requested.is_set()
        if was_set:
            self.pop_requested.clear()
        return was_set

    def record_pop_success(self, uidls):
        uidls = sorted(str(value) for value in uidls)
        with self.state_lock:
            self.state["last_pop_success"] = _utc_now()
            self.state["server_uidl_count"] = len(uidls)
            self.state["server_uidl_digest"] = hashlib.sha256("\n".join(uidls).encode()).hexdigest()
            self.state["last_pop_leader"] = self.node_id
            self.state["pop_lease_owner"] = self.node_id
            now = time.time()
            self.state["pop_lease_until"] = now
            self.state["pop_busy"] = False
            self.state["pop_lease_updated_at"] = now
            _atomic_json(self.state_path, self.state, self.lock)
        self.sync_wakeup.set()

    def start(self):
        """Start persistent TCP/UDP listeners plus heartbeat, sync and watchdog workers."""
        if self.stop_event.is_set():
            raise LanSyncError("LAN sync manager has already been stopped.")
        if self.started:
            return self.ensure_running()
        try:
            now_mono = time.monotonic()
            self.last_discovery_sent_at = 0.0
            self.first_discovery_sent.clear()
            self.last_heartbeat_cycle_at = now_mono
            self.last_sync_cycle_at = now_mono
            self._start_http()
            self._start_discovery()
        except Exception as exc:
            self.stop()
            raise LanSyncError(f"Could not start LAN sync listener: {exc}") from exc

        self.started = True
        self.last_heartbeat_cycle_at = time.monotonic()
        self.last_sync_cycle_at = time.monotonic()
        self.service_status = "TCP/UDP listeners active; encrypted discovery running"
        self._start_worker("heartbeat_thread", self._heartbeat_loop, "NetZeroLANHeartbeat")
        self._start_worker("sync_thread", self._sync_loop, "NetZeroLANSynchronizer")
        self._start_worker("supervisor_thread", self._supervisor_loop, "NetZeroLANServiceWatchdog")
        # The advertiser runs asynchronously. Wait briefly for its first real
        # send so start() does not report failure just because the new thread
        # has not been scheduled yet. A failed send remains fail-closed.
        self.first_discovery_sent.wait(timeout=1.5)
        ready = self.coordination_ready()
        if not ready:
            self.service_status = "LAN started but one or more workers are initializing"
        return ready

    def notify_local_change(self):
        """Wake the encrypted peer synchronizer after a local edit."""
        self.sync_wakeup.set()

    def stop(self):
        self.stop_event.set()
        self.sync_wakeup.set()
        with self.service_lock:
            if self.discovery_socket:
                try:
                    self.discovery_socket.close()
                except OSError:
                    pass
                self.discovery_socket = None
            if self.httpd:
                try:
                    self.httpd.shutdown()
                except Exception:
                    pass
                try:
                    self.httpd.server_close()
                except Exception:
                    pass
                self.httpd = None
        current = threading.current_thread()
        all_threads = list(self.threads)
        if self.server_thread is not None:
            all_threads.append(self.server_thread)
        for thread in all_threads:
            if thread is not current and thread.is_alive():
                thread.join(timeout=3)
        self.threads.clear()
        self.started = False
        self.service_status = "stopped"

