#!/usr/bin/env python3
"""
Antigravity Account Switcher v2.0
=================================
A zero-dependency desktop launcher & Windows system tray utility for switching
between multiple Google accounts in Antigravity IDE without re-logging in.

Supports two switching modes:
  1. Token Swap (Recommended for Antigravity IDE 2.6.0+):
     Snapshots and atomically swaps the OS Keychain credential
     (Windows Credential Manager `gemini:antigravity`, macOS Keychain, or
     Linux Secret Service / token file) with DPAPI encryption at rest on
     Windows, then relaunches Antigravity IDE into the same workspace.
  2. Isolated Profiles (--user-data-dir):
     Launches separate Antigravity IDE windows side-by-side with isolated
     user data directories and optional shared extensions.

Run:
    python antigravity_switcher.py

Run minimized to Windows System Tray:
    pythonw antigravity_switcher.py --tray-only

Build standalone Windows .exe (requires PyInstaller):
    python antigravity_switcher.py --build-exe
"""

from __future__ import annotations

import argparse
import base64
import ctypes
import html
import http.server
import json
import os
import platform
import re
import secrets
import shutil
import socketserver
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
import uuid
import webbrowser
from pathlib import Path
from typing import Any

APP_NAME = "Antigravity Switcher"
APP_VERSION = "2.0.0"
DATA_DIR = Path.home() / ".antigravity-switcher"
CONFIG_PATH = DATA_DIR / "config.json"
PROFILES_DIR = DATA_DIR / "profiles"
VAULT_DIR = DATA_DIR / "vault"
ICON_PATH = DATA_DIR / "tray_icon.ico"

KEYCHAIN_SERVICE = "gemini"
KEYCHAIN_ACCOUNT = "antigravity"
WIN_CRED_TARGET = f"{KEYCHAIN_SERVICE}:{KEYCHAIN_ACCOUNT}"
FALLBACK_TOKEN_FILE = Path.home() / ".gemini" / "antigravity-cli" / "antigravity-oauth-token"

SESSION_TOKEN = secrets.token_hex(24)
STATE_LOCK = threading.RLock()
SHUTDOWN_EVENT = threading.Event()
SERVER_URL = ""

AVATAR_COLORS = [
    "#0A84FF",
    "#30D158",
    "#FF9F0A",
    "#BF5AF2",
    "#FF375F",
    "#64D2FF",
    "#5E5CE6",
    "#AC8E68",
]


# =============================================================================
# Windows DPAPI & OS Keychain Backend (Zero External Dependencies)
# =============================================================================

if platform.system() == "Windows":
    from ctypes import wintypes

    class _DATA_BLOB(ctypes.Structure):
        _fields_ = [
            ("cbData", wintypes.DWORD),
            ("pbData", ctypes.POINTER(ctypes.c_byte)),
        ]

    class _CREDENTIAL_ATTRIBUTEW(ctypes.Structure):
        _fields_ = [
            ("Keyword", wintypes.LPWSTR),
            ("Flags", wintypes.DWORD),
            ("ValueSize", wintypes.DWORD),
            ("Value", ctypes.POINTER(ctypes.c_byte)),
        ]

    class _CREDENTIALW(ctypes.Structure):
        _fields_ = [
            ("Flags", wintypes.DWORD),
            ("Type", wintypes.DWORD),
            ("TargetName", wintypes.LPWSTR),
            ("Comment", wintypes.LPWSTR),
            ("LastWritten", wintypes.FILETIME),
            ("CredentialBlobSize", wintypes.DWORD),
            ("CredentialBlob", ctypes.POINTER(ctypes.c_byte)),
            ("Persist", wintypes.DWORD),
            ("AttributeCount", wintypes.DWORD),
            ("Attributes", ctypes.POINTER(_CREDENTIAL_ATTRIBUTEW)),
            ("TargetAlias", wintypes.LPWSTR),
            ("UserName", wintypes.LPWSTR),
        ]

    _CRED_TYPE_GENERIC = 1
    _CRED_PERSIST_LOCAL_MACHINE = 2

    _advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    _crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    _advapi32.CredReadW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(ctypes.POINTER(_CREDENTIALW))]
    _advapi32.CredReadW.restype = wintypes.BOOL

    _advapi32.CredWriteW.argtypes = [ctypes.POINTER(_CREDENTIALW), wintypes.DWORD]
    _advapi32.CredWriteW.restype = wintypes.BOOL

    _advapi32.CredDeleteW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD]
    _advapi32.CredDeleteW.restype = wintypes.BOOL

    _advapi32.CredFree.argtypes = [ctypes.c_void_p]
    _advapi32.CredFree.restype = None

    _crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB), wintypes.LPCWSTR, ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_DATA_BLOB),
    ]
    _crypt32.CryptProtectData.restype = wintypes.BOOL

    _crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB), ctypes.POINTER(wintypes.LPWSTR), ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_DATA_BLOB),
    ]
    _crypt32.CryptUnprotectData.restype = wintypes.BOOL

    _kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    _kernel32.LocalFree.restype = ctypes.c_void_p


def _dpapi_protect(raw: bytes) -> bytes:
    """Encrypt bytes with Windows DPAPI (current user scope). No-op on non-Windows."""
    if platform.system() != "Windows":
        return raw
    if not raw:
        return b""
    buf = (ctypes.c_byte * len(raw)).from_buffer_copy(raw)
    in_blob = _DATA_BLOB(len(raw), buf)
    out_blob = _DATA_BLOB()
    if not _crypt32.CryptProtectData(ctypes.byref(in_blob), "AntigravitySwitcherVault", None, None, None, 0x01, ctypes.byref(out_blob)):
        raise OSError(f"DPAPI CryptProtectData failed (err={ctypes.get_last_error()})")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        _kernel32.LocalFree(out_blob.pbData)


def _dpapi_unprotect(enc: bytes) -> bytes:
    """Decrypt bytes encrypted by Windows DPAPI. No-op on non-Windows."""
    if platform.system() != "Windows":
        return enc
    if not enc:
        return b""
    buf = (ctypes.c_byte * len(enc)).from_buffer_copy(enc)
    in_blob = _DATA_BLOB(len(enc), buf)
    out_blob = _DATA_BLOB()
    if not _crypt32.CryptUnprotectData(ctypes.byref(in_blob), None, None, None, None, 0x01, ctypes.byref(out_blob)):
        raise OSError(f"DPAPI CryptUnprotectData failed (err={ctypes.get_last_error()})")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        _kernel32.LocalFree(out_blob.pbData)


def keychain_read_active() -> tuple[bytes | None, str]:
    """Read the active Antigravity OAuth credential from OS Keychain or fallback file."""
    system = platform.system()
    if system == "Windows":
        pcred = ctypes.POINTER(_CREDENTIALW)()
        if _advapi32.CredReadW(WIN_CRED_TARGET, _CRED_TYPE_GENERIC, 0, ctypes.byref(pcred)):
            try:
                cred = pcred.contents
                if cred.CredentialBlobSize > 0 and cred.CredentialBlob:
                    blob = ctypes.string_at(cred.CredentialBlob, cred.CredentialBlobSize)
                    return blob, "windows_credential_manager"
            finally:
                _advapi32.CredFree(pcred)
        # Fallback to token file if Credential Manager has no entry
        if FALLBACK_TOKEN_FILE.is_file():
            return FALLBACK_TOKEN_FILE.read_bytes(), "token_file"
        return None, "none"

    if system == "Darwin":
        proc = subprocess.run(
            ["security", "find-generic-password", "-s", KEYCHAIN_SERVICE, "-a", KEYCHAIN_ACCOUNT, "-w"],
            capture_output=True,
            timeout=5,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip(), "macos_keychain"
        if FALLBACK_TOKEN_FILE.is_file():
            return FALLBACK_TOKEN_FILE.read_bytes(), "token_file"
        return None, "none"

    # Linux: Secret Service via secret-tool or fallback token file
    if shutil.which("secret-tool"):
        proc = subprocess.run(
            ["secret-tool", "lookup", "service", KEYCHAIN_SERVICE, "username", KEYCHAIN_ACCOUNT],
            capture_output=True,
            timeout=5,
        )
        if proc.returncode == 0 and proc.stdout:
            return proc.stdout, "linux_secret_service"
    if FALLBACK_TOKEN_FILE.is_file():
        return FALLBACK_TOKEN_FILE.read_bytes(), "token_file"
    return None, "none"


def keychain_write_active(blob: bytes, source_hint: str = "") -> tuple[bool, str]:
    """Write an OAuth credential blob back to the OS Keychain (and fallback file if used)."""
    system = platform.system()
    if system == "Windows":
        if source_hint == "token_file":
            FALLBACK_TOKEN_FILE.parent.mkdir(parents=True, exist_ok=True)
            FALLBACK_TOKEN_FILE.write_bytes(blob)
            return True, "Restored token file."
        buf = (ctypes.c_byte * len(blob)).from_buffer_copy(blob)
        cred = _CREDENTIALW()
        cred.Flags = 0
        cred.Type = _CRED_TYPE_GENERIC
        cred.TargetName = WIN_CRED_TARGET
        cred.UserName = KEYCHAIN_ACCOUNT
        cred.CredentialBlobSize = len(blob)
        cred.CredentialBlob = buf
        cred.Persist = _CRED_PERSIST_LOCAL_MACHINE
        if not _advapi32.CredWriteW(ctypes.byref(cred), 0):
            err = ctypes.get_last_error()
            return False, f"Windows Credential Manager write failed (error {err})."
        return True, "Swapped Windows Credential Manager token."

    if system == "Darwin":
        if source_hint == "token_file":
            FALLBACK_TOKEN_FILE.parent.mkdir(parents=True, exist_ok=True)
            FALLBACK_TOKEN_FILE.write_bytes(blob)
            os.chmod(FALLBACK_TOKEN_FILE, 0o600)
            return True, "Restored token file."
        proc = subprocess.run(
            ["security", "add-generic-password", "-U", "-s", KEYCHAIN_SERVICE, "-a", KEYCHAIN_ACCOUNT, "-w", blob.decode("utf-8", errors="replace")],
            capture_output=True,
            timeout=5,
        )
        if proc.returncode != 0:
            return False, f"macOS Keychain write failed: {proc.stderr.decode(errors='ignore').strip()}"
        return True, "Swapped macOS Keychain token."

    if source_hint != "token_file" and shutil.which("secret-tool"):
        proc = subprocess.run(
            ["secret-tool", "store", "--label=Antigravity", "service", KEYCHAIN_SERVICE, "username", KEYCHAIN_ACCOUNT],
            input=blob,
            capture_output=True,
            timeout=5,
        )
        if proc.returncode == 0:
            return True, "Swapped Linux Secret Service token."

    FALLBACK_TOKEN_FILE.parent.mkdir(parents=True, exist_ok=True)
    FALLBACK_TOKEN_FILE.write_bytes(blob)
    try:
        os.chmod(FALLBACK_TOKEN_FILE, 0o600)
    except OSError:
        pass
    return True, "Restored fallback token file."


def keychain_clear_active() -> None:
    """Clear the active Antigravity OAuth credential so Antigravity opens on Google Sign-In."""
    system = platform.system()
    if system == "Windows":
        _advapi32.CredDeleteW(WIN_CRED_TARGET, _CRED_TYPE_GENERIC, 0)
    elif system == "Darwin":
        subprocess.run(
            ["security", "delete-generic-password", "-s", KEYCHAIN_SERVICE, "-a", KEYCHAIN_ACCOUNT],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
        )
    elif shutil.which("secret-tool"):
        subprocess.run(
            ["secret-tool", "clear", "service", KEYCHAIN_SERVICE, "username", KEYCHAIN_ACCOUNT],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
        )
    if FALLBACK_TOKEN_FILE.is_file():
        try:
            FALLBACK_TOKEN_FILE.unlink()
        except OSError:
            pass


def extract_email_from_blob(blob: bytes) -> str:
    """Best-effort extraction of the Google email from a JSON or UTF-16LE OAuth token blob."""
    for encoding in ("utf-8", "utf-16-le"):
        try:
            text = blob.decode(encoding)
        except UnicodeDecodeError:
            continue
        # Try JSON fields first
        try:
            obj = json.loads(text)
            if isinstance(obj, dict):
                for k in ("id_token_email", "email", "account_email", "user_email"):
                    val = obj.get(k)
                    if isinstance(val, str) and "@" in val:
                        return val.strip()
        except json.JSONDecodeError:
            pass
        match = re.search(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", text)
        if match:
            return match.group(0)
    return ""


# =============================================================================
# Storage, Vault & Profile Management
# =============================================================================

def detect_antigravity_exe() -> str:
    """Auto-detect the Antigravity IDE executable on Windows, macOS, or Linux."""
    system = platform.system()
    candidates: list[Path] = []

    if system == "Windows":
        local_app = Path(os.environ.get("LOCALAPPDATA", ""))
        prog_files = Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
        prog_files_x86 = Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))

        for base in [local_app / "Programs", prog_files, prog_files_x86]:
            for folder in ["Antigravity", "antigravity", "Antigravity IDE"]:
                for exe in ["Antigravity IDE.exe", "Antigravity.exe"]:
                    candidates.append(base / folder / exe)
    elif system == "Darwin":
        candidates.extend([
            Path("/Applications/Antigravity IDE.app/Contents/MacOS/Electron"),
            Path("/Applications/Antigravity.app/Contents/MacOS/Electron"),
            Path.home() / "Applications/Antigravity IDE.app/Contents/MacOS/Electron",
            Path.home() / "Applications/Antigravity.app/Contents/MacOS/Electron",
        ])
    else:
        candidates.extend([
            Path("/usr/bin/antigravity"),
            Path("/usr/local/bin/antigravity"),
            Path("/opt/Antigravity/antigravity"),
            Path.home() / ".local/bin/antigravity",
        ])

    for path in candidates:
        if path.is_file():
            return str(path)

    for cmd in ("antigravity", "antigravity-ide"):
        found = shutil.which(cmd)
        if found:
            return found

    return ""


def detect_default_user_data_dir() -> Path | None:
    system = platform.system()
    candidates: list[Path] = []
    if system == "Windows":
        appdata = Path(os.environ.get("APPDATA", ""))
        candidates.extend([appdata / "Antigravity", appdata / "Antigravity IDE"])
    elif system == "Darwin":
        base = Path.home() / "Library" / "Application Support"
        candidates.extend([base / "Antigravity", base / "Antigravity IDE"])
    else:
        base = Path.home() / ".config"
        candidates.extend([base / "Antigravity", base / "Antigravity IDE"])

    for path in candidates:
        if path.is_dir():
            return path
    return None


def detect_default_extensions_dir() -> str:
    candidates = [
        Path.home() / ".antigravity" / "extensions",
        Path.home() / ".antigravity-ide" / "extensions",
    ]
    for path in candidates:
        if path.is_dir():
            return str(path)
    return str(candidates[0])


def default_config() -> dict[str, Any]:
    return {
        "antigravity_exe": detect_antigravity_exe(),
        "switch_mode": "token_swap",  # "token_swap" or "isolated_profile"
        "default_workspace": "",
        "recent_workspaces": [],
        "share_extensions": True,
        "extensions_dir": detect_default_extensions_dir(),
        "close_before_switch": True,
        "sync_settings_on_create": True,
        "default_cooldown_hours": 5.0,
        "theme": "dark",
        "active_account_id": None,
        "accounts": [],
    }


def ensure_storage() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    PROFILES_DIR.mkdir(parents=True, exist_ok=True)
    VAULT_DIR.mkdir(parents=True, exist_ok=True)


def load_config() -> dict[str, Any]:
    with STATE_LOCK:
        ensure_storage()
        base = default_config()
        if CONFIG_PATH.is_file():
            try:
                raw = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    base.update(raw)
            except (json.JSONDecodeError, OSError):
                pass
        if not base.get("antigravity_exe"):
            base["antigravity_exe"] = detect_antigravity_exe()
        refresh_quota_timers(base)
        return base


def save_config(cfg: dict[str, Any]) -> None:
    with STATE_LOCK:
        ensure_storage()
        tmp = CONFIG_PATH.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(cfg, indent=2, ensure_ascii=False), encoding="utf-8")
        tmp.replace(CONFIG_PATH)


def refresh_quota_timers(cfg: dict[str, Any]) -> bool:
    now = time.time()
    changed = False
    for acc in cfg.get("accounts", []):
        reset_at = acc.get("reset_at")
        if reset_at and now >= float(reset_at):
            acc["quota_status"] = "ready"
            acc["reset_at"] = None
            changed = True
    return changed


def sanitize_profile_id(profile_id: str) -> str:
    if not re.fullmatch(r"[a-zA-Z0-9_-]{6,64}", profile_id):
        raise ValueError("Invalid profile identifier.")
    return profile_id


def profile_dir_for(profile_id: str) -> Path:
    return PROFILES_DIR / sanitize_profile_id(profile_id)


def vault_file_for(profile_id: str) -> Path:
    return VAULT_DIR / f"{sanitize_profile_id(profile_id)}.vault"


def save_token_to_vault(profile_id: str, blob: bytes, source: str) -> None:
    ensure_storage()
    payload = json.dumps({
        "source": source,
        "blob_b64": base64.b64encode(blob).decode("ascii"),
        "captured_at": time.time(),
    }).encode("utf-8")
    protected = _dpapi_protect(payload)
    vf = vault_file_for(profile_id)
    vf.write_bytes(protected)
    if platform.system() != "Windows":
        try:
            os.chmod(vf, 0o600)
        except OSError:
            pass


def load_token_from_vault(profile_id: str) -> tuple[bytes, str]:
    vf = vault_file_for(profile_id)
    if not vf.is_file():
        raise FileNotFoundError("No keychain token saved for this account yet.")
    raw = _dpapi_unprotect(vf.read_bytes())
    data = json.loads(raw.decode("utf-8"))
    return base64.b64decode(data["blob_b64"]), str(data.get("source", ""))


def has_vault_token(profile_id: str) -> bool:
    try:
        return vault_file_for(profile_id).is_file()
    except ValueError:
        return False


def is_profile_initialized(profile_id: str) -> bool:
    pdir = profile_dir_for(profile_id)
    if not pdir.is_dir():
        return False
    markers = [
        pdir / "Local State",
        pdir / "User" / "globalStorage" / "state.vscdb",
        pdir / "Preferences",
    ]
    return any(m.exists() for m in markers)


def sync_user_settings_to_profile(profile_id: str) -> tuple[bool, str]:
    src_root = detect_default_user_data_dir()
    if not src_root:
        return False, "Default Antigravity User folder not found."

    src_user = src_root / "User"
    if not src_user.is_dir():
        return False, f"No User settings folder found at {src_user}."

    dst_user = profile_dir_for(profile_id) / "User"
    dst_user.mkdir(parents=True, exist_ok=True)

    copied: list[str] = []
    for filename in ("settings.json", "keybindings.json"):
        src_file = src_user / filename
        if src_file.is_file():
            shutil.copy2(src_file, dst_user / filename)
            copied.append(filename)

    if not copied:
        return False, "No settings.json or keybindings.json found in default profile."
    return True, f"Synced {', '.join(copied)}."


def terminate_running_antigravity(exe_path: str, include_hub: bool = False) -> None:
    """Gracefully stop running Antigravity IDE (and optional agy hub daemon)."""
    system = platform.system()
    exe_name = Path(exe_path).name if exe_path else "Antigravity IDE.exe"
    try:
        if system == "Windows":
            targets = {exe_name, "Antigravity IDE.exe", "Antigravity.exe"}
            if include_hub:
                targets.add("agy.exe")
            for target in targets:
                subprocess.run(
                    ["taskkill", "/IM", target, "/T"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=5,
                )
            time.sleep(1.0)
        elif system == "Darwin":
            subprocess.run(["pkill", "-x", "Antigravity"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
            if include_hub:
                subprocess.run(["pkill", "-f", "agy --hub"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
            time.sleep(0.8)
        else:
            subprocess.run(["pkill", "-f", "antigravity"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
            if include_hub:
                subprocess.run(["pkill", "-f", "agy --hub"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
            time.sleep(0.8)
    except Exception:
        pass


def _spawn_detached(cmd: list[str]) -> None:
    kwargs: dict[str, Any] = {
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
        "stdin": subprocess.DEVNULL,
    }
    if platform.system() == "Windows":
        kwargs["creationflags"] = (
            getattr(subprocess, "DETACHED_PROCESS", 0)
            | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        )
    else:
        kwargs["start_new_session"] = True
    subprocess.Popen(cmd, **kwargs)


def capture_active_keychain_login(
    cfg: dict[str, Any],
    account_id: str | None = None,
    label: str | None = None,
    tier: str = "",
) -> tuple[bool, str]:
    """Snapshot the currently active OS Keychain token into a vault account."""
    blob, source = keychain_read_active()
    if not blob:
        return False, "No active Antigravity login found in OS Keychain. Sign in to Antigravity IDE first."

    detected_email = extract_email_from_blob(blob)
    target: dict[str, Any] | None = None

    if account_id:
        target = next((a for a in cfg["accounts"] if a["id"] == account_id), None)
    elif detected_email:
        target = next((a for a in cfg["accounts"] if (a.get("email") or "").lower() == detected_email.lower()), None)

    if target is None:
        acc_id = f"acc_{uuid.uuid4().hex[:10]}"
        display_label = (label or "").strip() or (detected_email.split("@")[0] if detected_email else f"Account {len(cfg['accounts']) + 1}")
        target = {
            "id": acc_id,
            "label": display_label,
            "email": detected_email,
            "tier": tier.strip(),
            "color": AVATAR_COLORS[len(cfg["accounts"]) % len(AVATAR_COLORS)],
            "quota_status": "ready",
            "reset_at": None,
            "created_at": time.time(),
            "last_used_at": time.time(),
        }
        cfg["accounts"].append(target)
    else:
        if detected_email and not target.get("email"):
            target["email"] = detected_email
        target["last_used_at"] = time.time()

    try:
        save_token_to_vault(target["id"], blob, source)
    except Exception as exc:
        return False, f"Failed to encrypt/save keychain token: {exc}"

    cfg["active_account_id"] = target["id"]
    save_config(cfg)
    who = target["email"] or target["label"]
    return True, f"Captured OS Keychain session for {who} ({source})."


def start_new_keychain_signin(cfg: dict[str, Any]) -> tuple[bool, str]:
    """Clear active OS Keychain token and launch Antigravity IDE on Google Sign-In."""
    exe = (cfg.get("antigravity_exe") or "").strip()
    if not exe or not Path(exe).is_file():
        return False, "Antigravity IDE executable not found. Set its path in Settings first."

    # Safety: auto-backup current active token if it isn't already saved under active_account_id
    cur_blob, cur_source = keychain_read_active()
    if cur_blob:
        active_id = cfg.get("active_account_id")
        if active_id and any(a["id"] == active_id for a in cfg["accounts"]):
            try:
                save_token_to_vault(active_id, cur_blob, cur_source)
            except Exception:
                pass

    terminate_running_antigravity(exe, include_hub=True)
    keychain_clear_active()

    try:
        _spawn_detached([exe])
    except OSError as exc:
        return False, f"Failed to launch Antigravity IDE: {exc}"

    return True, "Cleared active keychain session & launched Antigravity IDE. Sign in with your new Google account, then click 'Capture Active Login'."


def launch_antigravity_account(
    cfg: dict[str, Any],
    account_id: str,
    workspace_override: str | None = None,
    mode_override: str | None = None,
) -> tuple[bool, str]:
    exe = (cfg.get("antigravity_exe") or "").strip()
    if not exe or not Path(exe).is_file():
        return False, "Antigravity IDE executable not found. Set its path in Settings first."

    account = next((a for a in cfg.get("accounts", []) if a["id"] == account_id), None)
    if not account:
        return False, "Account not found."

    mode = mode_override or cfg.get("switch_mode", "token_swap")
    workspace = (workspace_override if workspace_override is not None else cfg.get("default_workspace", "")).strip()

    if mode == "token_swap":
        if not has_vault_token(account_id):
            return False, f"No keychain token saved for '{account['label']}'. Sign in to that account and click 'Capture Active Login' first."
        try:
            blob, source = load_token_from_vault(account_id)
        except Exception as exc:
            return False, f"Could not decrypt saved token: {exc}"

        terminate_running_antigravity(exe, include_hub=True)
        ok, swap_msg = keychain_write_active(blob, source)
        if not ok:
            return False, swap_msg

        cmd = [exe]
        if workspace and Path(workspace).exists():
            cmd.append(workspace)
    else:
        pdir = profile_dir_for(account_id)
        pdir.mkdir(parents=True, exist_ok=True)
        if cfg.get("close_before_switch", False):
            terminate_running_antigravity(exe, include_hub=False)
        cmd = [exe, f"--user-data-dir={str(pdir)}"]
        if cfg.get("share_extensions") and cfg.get("extensions_dir"):
            ext_dir = Path(cfg["extensions_dir"])
            try:
                ext_dir.mkdir(parents=True, exist_ok=True)
                cmd.append(f"--extensions-dir={str(ext_dir)}")
            except OSError:
                pass
        if workspace and Path(workspace).exists():
            cmd.append(workspace)

    if workspace and Path(workspace).exists():
        recents = [w for w in cfg.get("recent_workspaces", []) if w != workspace]
        recents.insert(0, workspace)
        cfg["recent_workspaces"] = recents[:6]

    try:
        _spawn_detached(cmd)
    except OSError as exc:
        return False, f"Failed to launch Antigravity IDE: {exc}"

    account["last_used_at"] = time.time()
    cfg["active_account_id"] = account_id
    save_config(cfg)
    mode_label = "Token Swap" if mode == "token_swap" else "Isolated Profile"
    return True, f"Switched to {account['label']} ({mode_label})."


def switch_to_next_ready(cfg: dict[str, Any], workspace_override: str | None = None) -> tuple[bool, str]:
    """Mark active account exhausted and launch the least-recently-used ready account."""
    active_id = cfg.get("active_account_id")
    hours = float(cfg.get("default_cooldown_hours", 5.0))
    if active_id:
        for acc in cfg["accounts"]:
            if acc["id"] == active_id:
                acc["quota_status"] = "exhausted"
                acc["reset_at"] = time.time() + hours * 3600
                break

    mode = cfg.get("switch_mode", "token_swap")
    ready_candidates = [
        a for a in cfg["accounts"]
        if a["id"] != active_id
        and (a.get("quota_status") or "ready") == "ready"
        and (mode != "token_swap" or has_vault_token(a["id"]))
    ]
    if not ready_candidates:
        save_config(cfg)
        return False, "No other ready accounts available. Capture another login or reset a cooldown."

    ready_candidates.sort(key=lambda a: a.get("last_used_at") or 0)
    target = ready_candidates[0]
    return launch_antigravity_account(cfg, target["id"], workspace_override=workspace_override)


def open_native_picker(mode: str) -> str:
    try:
        import tkinter as tk
        from tkinter import filedialog

        root = tk.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        if mode == "exe":
            filetypes = [("Executable", "*.exe"), ("All Files", "*.*")] if platform.system() == "Windows" else [("All Files", "*")]
            path = filedialog.askopenfilename(title="Select Antigravity IDE Executable", filetypes=filetypes)
        else:
            path = filedialog.askdirectory(title="Select Project Workspace Folder")
        root.destroy()
        return path or ""
    except Exception:
        return ""


def enrich_state(cfg: dict[str, Any]) -> dict[str, Any]:
    accounts_out = []
    for acc in cfg.get("accounts", []):
        item = dict(acc)
        item["initialized"] = is_profile_initialized(acc["id"])
        item["has_token"] = has_vault_token(acc["id"])
        item["profile_path"] = str(profile_dir_for(acc["id"]))
        accounts_out.append(item)

    active_blob, active_source = keychain_read_active()
    return {
        "app_name": APP_NAME,
        "app_version": APP_VERSION,
        "platform": platform.system(),
        "antigravity_exe": cfg.get("antigravity_exe", ""),
        "exe_exists": bool(cfg.get("antigravity_exe") and Path(cfg["antigravity_exe"]).is_file()),
        "switch_mode": cfg.get("switch_mode", "token_swap"),
        "default_workspace": cfg.get("default_workspace", ""),
        "recent_workspaces": cfg.get("recent_workspaces", []),
        "share_extensions": bool(cfg.get("share_extensions", True)),
        "extensions_dir": cfg.get("extensions_dir", ""),
        "close_before_switch": bool(cfg.get("close_before_switch", True)),
        "sync_settings_on_create": bool(cfg.get("sync_settings_on_create", True)),
        "default_cooldown_hours": float(cfg.get("default_cooldown_hours", 5.0)),
        "theme": cfg.get("theme", "dark"),
        "active_account_id": cfg.get("active_account_id"),
        "keychain_active_email": extract_email_from_blob(active_blob) if active_blob else "",
        "keychain_source": active_source,
        "accounts": accounts_out,
        "server_time": time.time(),
    }


# =============================================================================
# Pure-Python Lightning Bolt .ICO Generator & Windows System Tray (Zero Deps)
# =============================================================================

def ensure_tray_icon_file() -> Path:
    """Generate a crisp 32x32 rounded-blue lightning-bolt .ico file in pure Python."""
    ensure_storage()
    if ICON_PATH.is_file():
        return ICON_PATH

    w, h = 32, 32
    pixels = bytearray(w * h * 4)  # BGRA bottom-up for ICO BMP

    # Simple lightning bolt polygon check in normalized 0..32 coordinates
    bolt_segments = [
        (18, 5, 10, 17),
        (10, 17, 16, 17),
        (16, 17, 13, 27),
        (13, 27, 22, 14),
        (22, 14, 16, 14),
        (16, 14, 18, 5),
    ]

    def in_bolt(x: float, y: float) -> bool:
        inside = False
        for x1, y1, x2, y2 in bolt_segments:
            if (y1 > y) != (y2 > y):
                x_int = x1 + (y - y1) * (x2 - x1) / (y2 - y1)
                if x < x_int:
                    inside = not inside
        return inside

    for y in range(h):
        for x in range(w):
            # Rounded square background (radius 7)
            dx = max(7 - x, 0, x - 24)
            dy = max(7 - y, 0, y - 24)
            dist = (dx * dx + dy * dy) ** 0.5
            idx = ((h - 1 - y) * w + x) * 4
            if dist > 7.4:
                pixels[idx:idx + 4] = b"\x00\x00\x00\x00"
                continue

            if in_bolt(x + 0.5, y + 0.5):
                # Crisp white bolt
                pixels[idx:idx + 4] = bytes([255, 255, 255, 255])
            else:
                # Blue -> Indigo diagonal gradient (BGRA)
                t = (x + y) / 62.0
                r = int(10 + (94 - 10) * t)
                g = int(132 + (92 - 132) * t)
                b = int(255 + (230 - 255) * t)
                pixels[idx:idx + 4] = bytes([b, g, r, 255])

    and_mask = b"\x00" * (w * h // 8)
    bmp_header = struct.pack(
        "<IIIHHIIIIII",
        40, w, h * 2, 1, 32, 0, len(pixels) + len(and_mask), 0, 0, 0, 0
    )
    dib = bmp_header + bytes(pixels) + and_mask
    ico_header = struct.pack("<HHH", 0, 1, 1)
    ico_entry = struct.pack("<BBBBHHII", w, h, 0, 0, 1, 32, len(dib), 6 + 16)
    ICON_PATH.write_bytes(ico_header + ico_entry + dib)
    return ICON_PATH


class WindowsSystemTray:
    """Native Windows System Tray icon & dynamic context menu via ctypes."""

    WM_DESTROY = 0x0002
    WM_COMMAND = 0x0111
    WM_USER = 0x0400
    WM_TRAYICON = WM_USER + 20
    WM_LBUTTONUP = 0x0202
    WM_LBUTTONDBLCLK = 0x0203
    WM_RBUTTONUP = 0x0205

    NIM_ADD = 0x00000000
    NIM_DELETE = 0x00000002
    NIF_MESSAGE = 0x00000001
    NIF_ICON = 0x00000002
    NIF_TIP = 0x00000004

    MF_STRING = 0x0000
    MF_SEPARATOR = 0x0800
    MF_CHECKED = 0x0008
    TPM_LEFTALIGN = 0x0000
    TPM_BOTTOMALIGN = 0x0020
    TPM_RIGHTBUTTON = 0x0002

    ID_OPEN_UI = 1001
    ID_NEXT_READY = 1002
    ID_CAPTURE_LOGIN = 1003
    ID_QUIT = 1009
    ID_ACCOUNT_BASE = 2000

    def __init__(self, url: str) -> None:
        self.url = url
        self.hwnd = None
        self.thread: threading.Thread | None = None
        self._account_id_map: dict[int, str] = {}

    def start(self) -> None:
        if platform.system() != "Windows":
            return
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def stop(self) -> None:
        if platform.system() != "Windows" or not self.hwnd:
            return
        try:
            user32 = ctypes.WinDLL("user32", use_last_error=True)
            user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
            user32.PostMessageW(self.hwnd, self.WM_DESTROY, 0, 0)
        except Exception:
            pass

    def _run(self) -> None:
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        shell32 = ctypes.WinDLL("shell32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

        WNDPROC = ctypes.WINFUNCTYPE(ctypes.c_ssize_t, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)

        class WNDCLASSW(ctypes.Structure):
            _fields_ = [
                ("style", wintypes.UINT),
                ("lpfnWndProc", WNDPROC),
                ("cbClsExtra", ctypes.c_int),
                ("cbWndExtra", ctypes.c_int),
                ("hInstance", wintypes.HINSTANCE),
                ("hIcon", wintypes.HICON),
                ("hCursor", wintypes.HICON),
                ("hbrBackground", wintypes.HBRUSH),
                ("lpszMenuName", wintypes.LPCWSTR),
                ("lpszClassName", wintypes.LPCWSTR),
            ]

        class NOTIFYICONDATAW(ctypes.Structure):
            _fields_ = [
                ("cbSize", wintypes.DWORD),
                ("hWnd", wintypes.HWND),
                ("uID", wintypes.UINT),
                ("uFlags", wintypes.UINT),
                ("uCallbackMessage", wintypes.UINT),
                ("hIcon", wintypes.HICON),
                ("szTip", wintypes.WCHAR * 128),
            ]

        user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
        user32.DefWindowProcW.restype = ctypes.c_ssize_t
        user32.CreateWindowExW.restype = wintypes.HWND
        user32.CreatePopupMenu.restype = wintypes.HMENU
        user32.AppendMenuW.argtypes = [wintypes.HMENU, wintypes.UINT, ctypes.c_size_t, wintypes.LPCWSTR]
        user32.SetForegroundWindow.argtypes = [wintypes.HWND]
        user32.TrackPopupMenu.argtypes = [wintypes.HMENU, wintypes.UINT, ctypes.c_int, ctypes.c_int, ctypes.c_int, wintypes.HWND, ctypes.c_void_p]
        user32.DestroyMenu.argtypes = [wintypes.HMENU]
        user32.LoadImageW.argtypes = [wintypes.HINSTANCE, wintypes.LPCWSTR, wintypes.UINT, ctypes.c_int, ctypes.c_int, wintypes.UINT]
        user32.LoadImageW.restype = wintypes.HICON
        kernel32.GetModuleHandleW.restype = wintypes.HMODULE
        shell32.Shell_NotifyIconW.argtypes = [wintypes.DWORD, ctypes.POINTER(NOTIFYICONDATAW)]

        def show_menu(hwnd: Any) -> None:
            menu = user32.CreatePopupMenu()
            self._account_id_map.clear()
            cfg = load_config()

            user32.AppendMenuW(menu, self.MF_STRING, self.ID_OPEN_UI, "Open Antigravity Switcher")
            user32.AppendMenuW(menu, self.MF_STRING, self.ID_NEXT_READY, "Switch to Next Ready Account")
            user32.AppendMenuW(menu, self.MF_STRING, self.ID_CAPTURE_LOGIN, "Capture Active Keychain Login")
            user32.AppendMenuW(menu, self.MF_SEPARATOR, 0, None)

            accounts = cfg.get("accounts", [])
            if accounts:
                for idx, acc in enumerate(accounts[:15]):
                    cmd_id = self.ID_ACCOUNT_BASE + idx
                    self._account_id_map[cmd_id] = acc["id"]
                    status = acc.get("quota_status", "ready").upper()
                    flags = self.MF_STRING | (self.MF_CHECKED if acc["id"] == cfg.get("active_account_id") else 0)
                    label = f"{acc['label']}  [{status}]"
                    user32.AppendMenuW(menu, flags, cmd_id, label)
                user32.AppendMenuW(menu, self.MF_SEPARATOR, 0, None)

            user32.AppendMenuW(menu, self.MF_STRING, self.ID_QUIT, "Quit Antigravity Switcher")

            pt = wintypes.POINT()
            user32.GetCursorPos(ctypes.byref(pt))
            user32.SetForegroundWindow(hwnd)
            user32.TrackPopupMenu(menu, self.TPM_LEFTALIGN | self.TPM_BOTTOMALIGN | self.TPM_RIGHTBUTTON, pt.x, pt.y, 0, hwnd, None)
            user32.DestroyMenu(menu)

        def wnd_proc(hwnd: Any, msg: int, wparam: int, lparam: int) -> int:
            if msg == self.WM_TRAYICON:
                if lparam in (self.WM_LBUTTONUP, self.WM_LBUTTONDBLCLK):
                    threading.Thread(target=open_app_window, args=(self.url,), daemon=True).start()
                    return 0
                if lparam == self.WM_RBUTTONUP:
                    show_menu(hwnd)
                    return 0
            elif msg == self.WM_COMMAND:
                cmd_id = wparam & 0xFFFF
                if cmd_id == self.ID_OPEN_UI:
                    threading.Thread(target=open_app_window, args=(self.url,), daemon=True).start()
                elif cmd_id == self.ID_NEXT_READY:
                    threading.Thread(target=lambda: switch_to_next_ready(load_config()), daemon=True).start()
                elif cmd_id == self.ID_CAPTURE_LOGIN:
                    threading.Thread(target=lambda: capture_active_keychain_login(load_config()), daemon=True).start()
                elif cmd_id == self.ID_QUIT:
                    SHUTDOWN_EVENT.set()
                    user32.PostQuitMessage(0)
                elif cmd_id in self._account_id_map:
                    acc_id = self._account_id_map[cmd_id]
                    threading.Thread(target=lambda: launch_antigravity_account(load_config(), acc_id), daemon=True).start()
                return 0
            elif msg == self.WM_DESTROY:
                user32.PostQuitMessage(0)
                return 0
            return user32.DefWindowProcW(hwnd, msg, wparam, lparam)

        self._wnd_proc_ref = WNDPROC(wnd_proc)
        hinst = kernel32.GetModuleHandleW(None)
        class_name = f"AntigravitySwitcherTray_{os.getpid()}"

        wc = WNDCLASSW()
        wc.lpfnWndProc = self._wnd_proc_ref
        wc.hInstance = hinst
        wc.lpszClassName = class_name
        user32.RegisterClassW(ctypes.byref(wc))

        hwnd = user32.CreateWindowExW(0, class_name, APP_NAME, 0, 0, 0, 0, 0, None, None, hinst, None)
        self.hwnd = hwnd

        icon_file = str(ensure_tray_icon_file())
        # IMAGE_ICON = 1, LR_LOADFROMFILE = 0x10
        hicon = user32.LoadImageW(None, icon_file, 1, 32, 32, 0x10)
        if not hicon:
            hicon = user32.LoadIconW(None, 32512)  # IDI_APPLICATION fallback

        nid = NOTIFYICONDATAW()
        nid.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
        nid.hWnd = hwnd
        nid.uID = 1
        nid.uFlags = self.NIF_MESSAGE | self.NIF_ICON | self.NIF_TIP
        nid.uCallbackMessage = self.WM_TRAYICON
        nid.hIcon = hicon
        nid.szTip = f"{APP_NAME} (Right-click to switch)"
        shell32.Shell_NotifyIconW(self.NIM_ADD, ctypes.byref(nid))

        msg = wintypes.MSG()
        while not SHUTDOWN_EVENT.is_set() and user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            user32.TranslateMessage(ctypes.byref(msg))
            user32.DispatchMessageW(ctypes.byref(msg))

        shell32.Shell_NotifyIconW(self.NIM_DELETE, ctypes.byref(nid))


# =============================================================================
# Apple-Inspired Desktop UI
# =============================================================================

HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>Antigravity Switcher</title>
<style>
  :root {
    --bg: #0b0c10;
    --bg-elev: rgba(24, 26, 32, 0.78);
    --bg-card: rgba(30, 33, 41, 0.72);
    --bg-card-hover: rgba(40, 44, 55, 0.88);
    --border: rgba(255, 255, 255, 0.09);
    --border-strong: rgba(255, 255, 255, 0.16);
    --text: #f5f7fa;
    --text-muted: #98a1b2;
    --accent: #0a84ff;
    --accent-hover: #3399ff;
    --green: #30d158;
    --amber: #ff9f0a;
    --red: #ff453a;
    --purple: #bf5af2;
    --shadow: 0 18px 48px rgba(0, 0, 0, 0.42);
    --radius: 18px;
    --radius-sm: 12px;
  }

  [data-theme="light"] {
    --bg: #f3f5f9;
    --bg-elev: rgba(255, 255, 255, 0.84);
    --bg-card: rgba(255, 255, 255, 0.92);
    --bg-card-hover: rgba(255, 255, 255, 1);
    --border: rgba(15, 23, 42, 0.08);
    --border-strong: rgba(15, 23, 42, 0.16);
    --text: #0f172a;
    --text-muted: #5b6577;
    --accent: #0071e3;
    --accent-hover: #0077ed;
    --green: #248a3d;
    --amber: #c96a00;
    --red: #d70015;
    --purple: #8944ab;
    --shadow: 0 14px 36px rgba(15, 23, 42, 0.08);
  }

  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    font-family: -apple-system, BlinkMacSystemFont, "SF Pro Display", "Segoe UI", Roboto, sans-serif;
    background:
      radial-gradient(900px 500px at 12% -10%, rgba(10, 132, 255, 0.18), transparent 60%),
      radial-gradient(700px 420px at 92% 0%, rgba(191, 90, 242, 0.14), transparent 55%),
      var(--bg);
    color: var(--text);
    min-height: 100vh;
    padding: 22px 26px 36px;
    -webkit-font-smoothing: antialiased;
    transition: background 0.25s ease, color 0.25s ease;
  }

  .shell {
    max-width: 1040px;
    margin: 0 auto;
    display: flex;
    flex-direction: column;
    gap: 16px;
  }

  .topbar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 14px;
    padding: 14px 18px;
    border-radius: var(--radius);
    background: var(--bg-elev);
    border: 1px solid var(--border);
    backdrop-filter: blur(20px);
    box-shadow: var(--shadow);
    flex-wrap: wrap;
  }

  .brand { display: flex; align-items: center; gap: 12px; }
  .logo {
    width: 38px;
    height: 38px;
    border-radius: 12px;
    background: linear-gradient(135deg, #0a84ff, #5e5ce6);
    display: grid;
    place-items: center;
    color: #fff;
    font-weight: 700;
    font-size: 18px;
    box-shadow: 0 6px 18px rgba(10, 132, 255, 0.35);
  }
  .brand h1 { font-size: 17px; font-weight: 650; letter-spacing: -0.02em; }
  .brand p { font-size: 12px; color: var(--text-muted); margin-top: 2px; }

  .top-actions { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }

  .segmented {
    display: inline-flex;
    padding: 3px;
    border-radius: 11px;
    background: var(--bg-card);
    border: 1px solid var(--border);
  }
  .segmented button {
    border: none;
    background: transparent;
    padding: 6px 11px;
    font-size: 12px;
    border-radius: 8px;
    color: var(--text-muted);
  }
  .segmented button.active {
    background: var(--accent);
    color: #fff;
  }

  button {
    font-family: inherit;
    font-size: 13px;
    font-weight: 600;
    border-radius: 10px;
    border: 1px solid var(--border);
    background: var(--bg-card);
    color: var(--text);
    padding: 8px 13px;
    cursor: pointer;
    transition: transform 0.12s ease, background 0.16s ease, border-color 0.16s ease;
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }
  button:hover { background: var(--bg-card-hover); border-color: var(--border-strong); }
  button:active { transform: scale(0.98); }

  .btn-primary { background: var(--accent); border-color: transparent; color: #fff; }
  .btn-primary:hover { background: var(--accent-hover); border-color: transparent; }

  .btn-success { background: rgba(48, 209, 88, 0.16); border-color: rgba(48, 209, 88, 0.34); color: var(--green); }
  .btn-success:hover { background: rgba(48, 209, 88, 0.24); }

  .btn-purple { background: rgba(191, 90, 242, 0.16); border-color: rgba(191, 90, 242, 0.34); color: var(--purple); }
  .btn-purple:hover { background: rgba(191, 90, 242, 0.24); }

  .btn-danger { background: rgba(255, 69, 58, 0.13); border-color: rgba(255, 69, 58, 0.3); color: var(--red); }
  .btn-danger:hover { background: rgba(255, 69, 58, 0.22); }

  .btn-sm { padding: 6px 10px; font-size: 12px; border-radius: 8px; }

  .banner {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 12px 16px;
    border-radius: var(--radius-sm);
    background: rgba(255, 159, 10, 0.12);
    border: 1px solid rgba(255, 159, 10, 0.32);
    font-size: 13px;
  }
  .banner.hidden { display: none; }

  .keychain-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 12px 16px;
    border-radius: var(--radius);
    background: var(--bg-elev);
    border: 1px solid var(--border);
    flex-wrap: wrap;
  }
  .keychain-bar.hidden { display: none; }
  .keychain-info { font-size: 13px; color: var(--text-muted); }
  .keychain-info strong { color: var(--text); }

  .workspace-bar {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 12px 16px;
    border-radius: var(--radius);
    background: var(--bg-elev);
    border: 1px solid var(--border);
    flex-wrap: wrap;
  }
  .workspace-bar label { font-size: 12px; font-weight: 600; color: var(--text-muted); text-transform: uppercase; letter-spacing: 0.05em; }
  .workspace-input {
    flex: 1;
    min-width: 240px;
    background: var(--bg-card);
    border: 1px solid var(--border);
    color: var(--text);
    border-radius: 10px;
    padding: 8px 12px;
    font-size: 13px;
    outline: none;
  }
  .workspace-input:focus { border-color: var(--accent); }

  .stats-row { display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; }
  .stat-card { padding: 14px 16px; border-radius: var(--radius-sm); background: var(--bg-elev); border: 1px solid var(--border); }
  .stat-label { font-size: 11px; color: var(--text-muted); text-transform: uppercase; letter-spacing: 0.06em; }
  .stat-val { font-size: 22px; font-weight: 700; margin-top: 4px; letter-spacing: -0.02em; }

  .grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(305px, 1fr)); gap: 14px; }
  .card {
    padding: 18px;
    border-radius: var(--radius);
    background: var(--bg-card);
    border: 1px solid var(--border);
    backdrop-filter: blur(18px);
    display: flex;
    flex-direction: column;
    gap: 14px;
    transition: transform 0.16s ease, border-color 0.16s ease, box-shadow 0.16s ease;
  }
  .card:hover { transform: translateY(-2px); border-color: var(--border-strong); box-shadow: var(--shadow); }
  .card.active { border-color: var(--accent); box-shadow: 0 0 0 1px var(--accent), var(--shadow); }

  .card-head { display: flex; align-items: center; gap: 12px; }
  .avatar {
    width: 42px;
    height: 42px;
    border-radius: 13px;
    display: grid;
    place-items: center;
    color: #fff;
    font-weight: 700;
    font-size: 16px;
    flex-shrink: 0;
  }
  .card-title { font-size: 15px; font-weight: 650; }
  .card-email { font-size: 12px; color: var(--text-muted); margin-top: 2px; word-break: break-all; }

  .badges { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
  .badge {
    font-size: 11px;
    font-weight: 600;
    padding: 4px 9px;
    border-radius: 999px;
    border: 1px solid var(--border);
    background: rgba(255, 255, 255, 0.04);
    color: var(--text-muted);
  }
  .badge.ready { color: var(--green); border-color: rgba(48, 209, 88, 0.35); background: rgba(48, 209, 88, 0.12); }
  .badge.exhausted { color: var(--red); border-color: rgba(255, 69, 58, 0.35); background: rgba(255, 69, 58, 0.12); }
  .badge.active-tag { color: var(--accent); border-color: rgba(10, 132, 255, 0.4); background: rgba(10, 132, 255, 0.14); }
  .badge.vault { color: var(--purple); border-color: rgba(191, 90, 242, 0.35); background: rgba(191, 90, 242, 0.12); }

  .card-actions { display: flex; gap: 8px; flex-wrap: wrap; margin-top: auto; }
  .card-actions .btn-primary { flex: 1; justify-content: center; }

  .empty {
    text-align: center;
    padding: 48px 24px;
    border-radius: var(--radius);
    border: 1px dashed var(--border-strong);
    background: var(--bg-elev);
  }
  .empty h2 { font-size: 18px; margin-bottom: 8px; }
  .empty p { font-size: 13px; color: var(--text-muted); max-width: 520px; margin: 0 auto 18px; line-height: 1.55; }

  .modal-backdrop {
    position: fixed;
    inset: 0;
    background: rgba(0, 0, 0, 0.56);
    backdrop-filter: blur(8px);
    display: none;
    place-items: center;
    padding: 20px;
    z-index: 50;
  }
  .modal-backdrop.open { display: grid; }
  .modal {
    width: 100%;
    max-width: 500px;
    background: var(--bg);
    border: 1px solid var(--border-strong);
    border-radius: 20px;
    padding: 22px;
    box-shadow: var(--shadow);
    display: flex;
    flex-direction: column;
    gap: 14px;
  }
  .modal h3 { font-size: 17px; font-weight: 650; }
  .field { display: flex; flex-direction: column; gap: 6px; }
  .field label { font-size: 12px; font-weight: 600; color: var(--text-muted); }
  .field input[type="text"], .field input[type="email"], .field input[type="number"] {
    background: var(--bg-card);
    border: 1px solid var(--border);
    color: var(--text);
    border-radius: 10px;
    padding: 9px 12px;
    font-size: 13px;
    outline: none;
  }
  .field input:focus { border-color: var(--accent); }
  .field-row { display: flex; gap: 8px; align-items: center; }
  .field-row input { flex: 1; }
  .toggle-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 10px 12px;
    border-radius: 12px;
    background: var(--bg-card);
    border: 1px solid var(--border);
    font-size: 13px;
  }
  .modal-foot { display: flex; justify-content: flex-end; gap: 8px; margin-top: 4px; }

  .toast {
    position: fixed;
    bottom: 20px;
    right: 20px;
    padding: 11px 16px;
    border-radius: 12px;
    background: var(--bg-card-hover);
    border: 1px solid var(--border-strong);
    box-shadow: var(--shadow);
    font-size: 13px;
    opacity: 0;
    transform: translateY(10px);
    pointer-events: none;
    transition: opacity 0.2s ease, transform 0.2s ease;
    z-index: 80;
    max-width: 460px;
  }
  .toast.show { opacity: 1; transform: translateY(0); }

  @media (max-width: 680px) {
    .stats-row { grid-template-columns: 1fr; }
    .topbar { flex-direction: column; align-items: stretch; }
  }
</style>
</head>
<body>
  <div class="shell">
    <header class="topbar">
      <div class="brand">
        <div class="logo">⚡</div>
        <div>
          <h1>Antigravity Switcher</h1>
          <p>OS Keychain Token Swap &amp; Isolated Profile Launcher</p>
        </div>
      </div>
      <div class="top-actions">
        <div class="segmented" role="group" aria-label="Switching Mode">
          <button id="modeTokenSwap" onclick="setSwitchMode('token_swap')">Token Swap</button>
          <button id="modeIsolated" onclick="setSwitchMode('isolated_profile')">Isolated Profiles</button>
        </div>
        <button class="btn-success" id="btnNextReady">↻ Next Ready</button>
        <button class="btn-primary" id="btnAdd">+ Add</button>
        <button id="btnSettings">⚙</button>
        <button id="btnTheme" title="Toggle Dark/Light Theme">◐</button>
      </div>
    </header>

    <div class="banner hidden" id="exeBanner">
      <span><strong>Antigravity IDE executable not found.</strong> Point Settings to <code>Antigravity IDE.exe</code> (or <code>Antigravity.exe</code>).</span>
      <button class="btn-sm" onclick="openSettings()">Locate Executable</button>
    </div>

    <section class="keychain-bar" id="keychainBar">
      <div class="keychain-info" id="keychainStatusText">Checking OS Keychain...</div>
      <div style="display:flex;gap:8px;flex-wrap:wrap;">
        <button class="btn-sm btn-purple" id="btnCaptureActive">Capture Active Login</button>
        <button class="btn-sm" id="btnSignInNew">Sign In New Account</button>
      </div>
    </section>

    <section class="workspace-bar">
      <label for="workspaceInput">Workspace</label>
      <input class="workspace-input" id="workspaceInput" type="text" placeholder="Optional project folder to reopen automatically on switch..." />
      <button class="btn-sm" id="btnBrowseWorkspace">Browse</button>
      <button class="btn-sm" id="btnSaveWorkspace">Save</button>
    </section>

    <section class="stats-row">
      <div class="stat-card">
        <div class="stat-label">Ready Accounts</div>
        <div class="stat-val" id="statReady">0</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">Cooling Down</div>
        <div class="stat-val" id="statCooldown">0</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">Active Account</div>
        <div class="stat-val" id="statActive" style="font-size:16px;padding-top:4px;">None</div>
      </div>
    </section>

    <main id="accountsContainer"></main>
  </div>

  <!-- Add Account Modal -->
  <div class="modal-backdrop" id="addModal">
    <div class="modal">
      <h3>Add Google Account</h3>
      <div class="field">
        <label>Profile Label (e.g. Personal Pro, Work, Secondary)</label>
        <input type="text" id="accLabel" placeholder="Personal Account" />
      </div>
      <div class="field">
        <label>Google Email (optional — auto-detected on Keychain capture)</label>
        <input type="email" id="accEmail" placeholder="you@gmail.com" />
      </div>
      <div class="field">
        <label>Plan / Tier Note (optional)</label>
        <input type="text" id="accTier" placeholder="Google AI Pro / Free" />
      </div>
      <div class="modal-foot">
        <button onclick="closeModal('addModal')">Cancel</button>
        <button class="btn-primary" id="btnConfirmAdd">Save Account</button>
      </div>
    </div>
  </div>

  <!-- Settings Modal -->
  <div class="modal-backdrop" id="settingsModal">
    <div class="modal">
      <h3>Launcher Settings</h3>
      <div class="field">
        <label>Antigravity IDE Executable Path</label>
        <div class="field-row">
          <input type="text" id="setExe" placeholder="C:\Users\...\Antigravity IDE.exe" />
          <button class="btn-sm" id="btnBrowseExe">Browse</button>
        </div>
      </div>
      <div class="field">
        <label>Shared Extensions Directory (Isolated Profile Mode)</label>
        <input type="text" id="setExtDir" />
      </div>
      <div class="field">
        <label>Default Quota Cooldown (hours)</label>
        <input type="number" id="setCooldown" min="0.5" max="168" step="0.5" value="5" />
      </div>
      <label class="toggle-row">
        <span>Share extensions across isolated profiles</span>
        <input type="checkbox" id="setShareExt" />
      </label>
      <label class="toggle-row">
        <span>Close running Antigravity window before switching</span>
        <input type="checkbox" id="setCloseSwitch" />
      </label>
      <label class="toggle-row">
        <span>Copy default settings.json into new profiles</span>
        <input type="checkbox" id="setSyncCreate" />
      </label>
      <div class="modal-foot">
        <button class="btn-danger" id="btnQuitApp" style="margin-right:auto;">Quit App &amp; Tray</button>
        <button onclick="closeModal('settingsModal')">Cancel</button>
        <button class="btn-primary" id="btnSaveSettings">Save Settings</button>
      </div>
    </div>
  </div>

  <div class="toast" id="toast"></div>

<script>
  const AUTH_TOKEN = "__AUTH_TOKEN__";
  let STATE = null;

  async function api(path, method = "GET", body = null) {
    const opts = {
      method,
      headers: { "X-Auth-Token": AUTH_TOKEN, "Content-Type": "application/json" }
    };
    if (body !== null) opts.body = JSON.stringify(body);
    const res = await fetch(path, opts);
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Request failed");
    return data;
  }

  function showToast(msg) {
    const el = document.getElementById("toast");
    el.textContent = msg;
    el.classList.add("show");
    clearTimeout(el._t);
    el._t = setTimeout(() => el.classList.remove("show"), 3800);
  }

  function formatCountdown(resetAt) {
    if (!resetAt) return "";
    const diff = Math.max(0, Math.floor(resetAt - Date.now() / 1000));
    if (diff <= 0) return "Resetting...";
    const h = Math.floor(diff / 3600);
    const m = Math.floor((diff % 3600) / 60);
    const s = diff % 60;
    if (h > 0) return `${h}h ${m}m left`;
    if (m > 0) return `${m}m ${s}s left`;
    return `${s}s left`;
  }

  function escapeHtml(str) {
    return String(str || "").replace(/[&<>"']/g, c => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
    }[c]));
  }

  async function setSwitchMode(mode) {
    try {
      const res = await api("/api/settings", "POST", { switch_mode: mode });
      STATE = res.state;
      render();
      showToast(mode === "token_swap" ? "Switched to OS Keychain Token Swap mode." : "Switched to Isolated Profiles (--user-data-dir) mode.");
    } catch (e) {
      showToast(e.message);
    }
  }

  function render() {
    if (!STATE) return;
    document.documentElement.setAttribute("data-theme", STATE.theme || "dark");
    document.getElementById("exeBanner").classList.toggle("hidden", STATE.exe_exists);

    const isTokenSwap = (STATE.switch_mode || "token_swap") === "token_swap";
    document.getElementById("modeTokenSwap").classList.toggle("active", isTokenSwap);
    document.getElementById("modeIsolated").classList.toggle("active", !isTokenSwap);
    document.getElementById("keychainBar").classList.toggle("hidden", !isTokenSwap);

    const kcText = document.getElementById("keychainStatusText");
    if (STATE.keychain_source && STATE.keychain_source !== "none") {
      kcText.innerHTML = `<strong>OS Keychain Active:</strong> ${escapeHtml(STATE.keychain_active_email || "Signed-in Antigravity session detected")} <span style="opacity:0.7;">(${escapeHtml(STATE.keychain_source)})</span>`;
    } else {
      kcText.innerHTML = `<strong>OS Keychain:</strong> No active Antigravity session detected. Sign in inside Antigravity IDE, then click Capture.`;
    }

    const wsInput = document.getElementById("workspaceInput");
    if (document.activeElement !== wsInput) {
      wsInput.value = STATE.default_workspace || "";
    }

    const accounts = STATE.accounts || [];
    const readyCount = accounts.filter(a => (a.quota_status || "ready") === "ready").length;
    const coolCount = accounts.filter(a => a.quota_status === "exhausted").length;
    const activeAcc = accounts.find(a => a.id === STATE.active_account_id);

    document.getElementById("statReady").textContent = readyCount;
    document.getElementById("statCooldown").textContent = coolCount;
    document.getElementById("statActive").textContent = activeAcc ? activeAcc.label : "None";

    const container = document.getElementById("accountsContainer");
    if (!accounts.length) {
      container.innerHTML = `
        <div class="empty">
          <h2>No Google accounts saved yet</h2>
          <p>${isTokenSwap
            ? "In <strong>Token Swap</strong> mode, click <strong>Capture Active Login</strong> to vault your current Antigravity session (encrypted via Windows DPAPI), then use <strong>Sign In New Account</strong> to add another."
            : "In <strong>Isolated Profiles</strong> mode, add each Google account to give it a dedicated <code>--user-data-dir</code> folder so multiple accounts can run side-by-side."
          }</p>
          <div style="display:flex;gap:10px;justify-content:center;flex-wrap:wrap;">
            ${isTokenSwap ? `<button class="btn-purple" onclick="captureActive()">Capture Active Login</button>` : ""}
            <button class="btn-primary" onclick="openAddModal()">+ Add Account</button>
          </div>
        </div>`;
      return;
    }

    container.innerHTML = `<div class="grid">${accounts.map(acc => {
      const isActive = acc.id === STATE.active_account_id;
      const status = acc.quota_status || "ready";
      const initials = (acc.label || acc.email || "A").trim().slice(0, 2).toUpperCase();
      const statusLabel = status === "ready" ? "Full Quota Ready" : `Cooldown · ${formatCountdown(acc.reset_at)}`;

      return `
        <article class="card ${isActive ? "active" : ""}">
          <div class="card-head">
            <div class="avatar" style="background:${escapeHtml(acc.color || "#0A84FF")}">${escapeHtml(initials)}</div>
            <div style="min-width:0;">
              <div class="card-title">${escapeHtml(acc.label)}</div>
              <div class="card-email">${escapeHtml(acc.email || "Email not set")}</div>
            </div>
          </div>
          <div class="badges">
            <span class="badge ${status}">${escapeHtml(statusLabel)}</span>
            ${isActive ? '<span class="badge active-tag">Active</span>' : ""}
            ${acc.tier ? `<span class="badge">${escapeHtml(acc.tier)}</span>` : ""}
            ${isTokenSwap
              ? `<span class="badge ${acc.has_token ? "vault" : ""}">${acc.has_token ? "Keychain Vaulted" : "No Token Yet"}</span>`
              : `<span class="badge">${acc.initialized ? "Profile Saved" : "Needs 1st Login"}</span>`
            }
          </div>
          <div class="card-actions">
            <button class="btn-primary" onclick="launchAccount('${acc.id}')">
              ${isTokenSwap ? "Swap & Relaunch" : (acc.initialized ? "Switch & Launch" : "Launch & Sign In")}
            </button>
            ${isTokenSwap
              ? `<button class="btn-sm btn-purple" onclick="captureIntoAccount('${acc.id}')" title="Save current OS Keychain login into this card">Capture</button>`
              : `<button class="btn-sm" onclick="syncSettings('${acc.id}')" title="Copy default settings.json">Sync</button>`
            }
            ${status !== "exhausted"
              ? `<button class="btn-sm" onclick="markQuota('${acc.id}', 'exhausted')" title="Start cooldown timer">Quota Hit</button>`
              : `<button class="btn-sm btn-success" onclick="markQuota('${acc.id}', 'ready')" title="Mark quota ready">Reset</button>`
            }
            <button class="btn-sm btn-danger" onclick="deleteAccount('${acc.id}', '${escapeHtml(acc.label)}')" title="Remove account">✕</button>
          </div>
        </article>`;
    }).join("")}</div>`;
  }

  async function refreshState() {
    try {
      STATE = await api("/api/state");
      render();
    } catch (e) {
      showToast(e.message);
    }
  }

  function openAddModal() {
    document.getElementById("accLabel").value = "";
    document.getElementById("accEmail").value = "";
    document.getElementById("accTier").value = "";
    document.getElementById("addModal").classList.add("open");
    document.getElementById("accLabel").focus();
  }

  function openSettings() {
    if (!STATE) return;
    document.getElementById("setExe").value = STATE.antigravity_exe || "";
    document.getElementById("setExtDir").value = STATE.extensions_dir || "";
    document.getElementById("setCooldown").value = STATE.default_cooldown_hours || 5;
    document.getElementById("setShareExt").checked = !!STATE.share_extensions;
    document.getElementById("setCloseSwitch").checked = !!STATE.close_before_switch;
    document.getElementById("setSyncCreate").checked = !!STATE.sync_settings_on_create;
    document.getElementById("settingsModal").classList.add("open");
  }

  function closeModal(id) { document.getElementById(id).classList.remove("open"); }

  async function captureActive() {
    try {
      const res = await api("/api/keychain/capture", "POST", {});
      STATE = res.state;
      render();
      showToast(res.message);
    } catch (e) {
      showToast(e.message);
    }
  }

  async function captureIntoAccount(id) {
    try {
      const res = await api("/api/keychain/capture", "POST", { id });
      STATE = res.state;
      render();
      showToast(res.message);
    } catch (e) {
      showToast(e.message);
    }
  }

  async function launchAccount(id) {
    try {
      const ws = document.getElementById("workspaceInput").value.trim();
      const res = await api("/api/accounts/launch", "POST", { id, workspace: ws });
      STATE = res.state;
      render();
      showToast(res.message);
    } catch (e) {
      showToast(e.message);
    }
  }

  async function markQuota(id, status) {
    try {
      const hours = status === "exhausted" ? (STATE?.default_cooldown_hours || 5) : 0;
      const res = await api("/api/accounts/quota", "POST", { id, status, cooldown_hours: hours });
      STATE = res.state;
      render();
      showToast(res.message);
    } catch (e) {
      showToast(e.message);
    }
  }

  async function syncSettings(id) {
    try {
      const res = await api("/api/accounts/sync-settings", "POST", { id });
      showToast(res.message);
    } catch (e) {
      showToast(e.message);
    }
  }

  async function deleteAccount(id, label) {
    if (!confirm(`Delete "${label}" and its saved token / profile data?`)) return;
    try {
      const res = await api("/api/accounts/delete", "POST", { id });
      STATE = res.state;
      render();
      showToast(res.message);
    } catch (e) {
      showToast(e.message);
    }
  }

  document.getElementById("btnAdd").addEventListener("click", openAddModal);
  document.getElementById("btnSettings").addEventListener("click", openSettings);
  document.getElementById("btnCaptureActive").addEventListener("click", captureActive);

  document.getElementById("btnSignInNew").addEventListener("click", async () => {
    try {
      const res = await api("/api/keychain/new-signin", "POST", {});
      STATE = res.state;
      render();
      showToast(res.message);
    } catch (e) {
      showToast(e.message);
    }
  });

  document.getElementById("btnTheme").addEventListener("click", async () => {
    const next = (STATE?.theme || "dark") === "dark" ? "light" : "dark";
    const res = await api("/api/settings", "POST", { theme: next });
    STATE = res.state;
    render();
  });

  document.getElementById("btnConfirmAdd").addEventListener("click", async () => {
    const label = document.getElementById("accLabel").value.trim();
    const email = document.getElementById("accEmail").value.trim();
    const tier = document.getElementById("accTier").value.trim();
    if (!label) return showToast("Please enter a profile label.");
    try {
      const launchNow = (STATE?.switch_mode || "token_swap") === "isolated_profile";
      const res = await api("/api/accounts/add", "POST", { label, email, tier, launch_now: launchNow });
      STATE = res.state;
      closeModal("addModal");
      render();
      showToast(res.message);
    } catch (e) {
      showToast(e.message);
    }
  });

  document.getElementById("btnNextReady").addEventListener("click", async () => {
    try {
      const ws = document.getElementById("workspaceInput").value.trim();
      const res = await api("/api/accounts/next-ready", "POST", { workspace: ws });
      STATE = res.state;
      render();
      showToast(res.message);
    } catch (e) {
      showToast(e.message);
    }
  });

  document.getElementById("btnBrowseWorkspace").addEventListener("click", async () => {
    const res = await api("/api/browse", "POST", { mode: "folder" });
    if (res.path) {
      document.getElementById("workspaceInput").value = res.path;
      const saved = await api("/api/settings", "POST", { default_workspace: res.path });
      STATE = saved.state;
      showToast("Workspace folder selected.");
    }
  });

  document.getElementById("btnSaveWorkspace").addEventListener("click", async () => {
    const ws = document.getElementById("workspaceInput").value.trim();
    const res = await api("/api/settings", "POST", { default_workspace: ws });
    STATE = res.state;
    showToast("Workspace saved.");
  });

  document.getElementById("btnBrowseExe").addEventListener("click", async () => {
    const res = await api("/api/browse", "POST", { mode: "exe" });
    if (res.path) document.getElementById("setExe").value = res.path;
  });

  document.getElementById("btnSaveSettings").addEventListener("click", async () => {
    try {
      const payload = {
        antigravity_exe: document.getElementById("setExe").value.trim(),
        extensions_dir: document.getElementById("setExtDir").value.trim(),
        default_cooldown_hours: parseFloat(document.getElementById("setCooldown").value) || 5,
        share_extensions: document.getElementById("setShareExt").checked,
        close_before_switch: document.getElementById("setCloseSwitch").checked,
        sync_settings_on_create: document.getElementById("setSyncCreate").checked,
      };
      const res = await api("/api/settings", "POST", payload);
      STATE = res.state;
      closeModal("settingsModal");
      render();
      showToast("Settings saved.");
    } catch (e) {
      showToast(e.message);
    }
  });

  document.getElementById("btnQuitApp").addEventListener("click", async () => {
    await api("/api/shutdown", "POST", {});
    document.body.innerHTML = `<div style="display:grid;place-items:center;height:80vh;font-size:16px;color:var(--text-muted);">Antigravity Switcher stopped. You can close this window.</div>`;
  });

  refreshState();
  setInterval(() => {
    if (STATE && STATE.accounts.some(a => a.quota_status === "exhausted")) render();
  }, 1000);
  setInterval(refreshState, 15000);
</script>
</body>
</html>
"""


class SwitcherHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_json(self, code: int, payload: dict[str, Any]) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def _check_auth(self) -> bool:
        if self.headers.get("X-Auth-Token") != SESSION_TOKEN:
            self._send_json(403, {"error": "Invalid session token."})
            return False
        return True

    def _read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return {}
        data = self.rfile.read(min(length, 1024 * 1024))
        return json.loads(data.decode("utf-8"))

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path in ("/", "/index.html"):
            page = HTML_TEMPLATE.replace("__AUTH_TOKEN__", html.escape(SESSION_TOKEN)).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(page)))
            self.end_headers()
            self.wfile.write(page)
            return

        if parsed.path == "/api/state":
            if not self._check_auth():
                return
            self._send_json(200, enrich_state(load_config()))
            return

        self._send_json(404, {"error": "Not found."})

    def do_POST(self) -> None:
        if not self._check_auth():
            return
        parsed = urllib.parse.urlparse(self.path)
        try:
            body = self._read_json()
        except Exception:
            self._send_json(400, {"error": "Invalid JSON payload."})
            return

        cfg = load_config()

        if parsed.path == "/api/settings":
            for key in (
                "antigravity_exe",
                "switch_mode",
                "default_workspace",
                "extensions_dir",
                "share_extensions",
                "close_before_switch",
                "sync_settings_on_create",
                "default_cooldown_hours",
                "theme",
            ):
                if key in body:
                    cfg[key] = body[key]
            save_config(cfg)
            self._send_json(200, {"message": "Settings updated.", "state": enrich_state(cfg)})
            return

        if parsed.path == "/api/browse":
            mode = body.get("mode", "folder")
            selected = open_native_picker("exe" if mode == "exe" else "folder")
            self._send_json(200, {"path": selected})
            return

        if parsed.path == "/api/keychain/capture":
            ok, msg = capture_active_keychain_login(
                cfg,
                account_id=body.get("id"),
                label=body.get("label"),
                tier=str(body.get("tier", "")),
            )
            self._send_json(200 if ok else 400, {"message": msg, "error": None if ok else msg, "state": enrich_state(cfg)})
            return

        if parsed.path == "/api/keychain/new-signin":
            ok, msg = start_new_keychain_signin(cfg)
            self._send_json(200 if ok else 400, {"message": msg, "error": None if ok else msg, "state": enrich_state(cfg)})
            return

        if parsed.path == "/api/accounts/add":
            label = str(body.get("label", "")).strip()
            if not label:
                self._send_json(400, {"error": "Account label is required."})
                return
            acc_id = f"acc_{uuid.uuid4().hex[:10]}"
            color = AVATAR_COLORS[len(cfg["accounts"]) % len(AVATAR_COLORS)]
            account = {
                "id": acc_id,
                "label": label,
                "email": str(body.get("email", "")).strip(),
                "tier": str(body.get("tier", "")).strip(),
                "color": color,
                "quota_status": "ready",
                "reset_at": None,
                "created_at": time.time(),
                "last_used_at": None,
            }
            profile_dir_for(acc_id).mkdir(parents=True, exist_ok=True)
            if cfg.get("sync_settings_on_create", True):
                sync_user_settings_to_profile(acc_id)
            cfg["accounts"].append(account)
            save_config(cfg)

            msg = f"Created account '{label}'."
            if body.get("launch_now") and cfg.get("antigravity_exe") and Path(cfg["antigravity_exe"]).is_file():
                ok, launch_msg = launch_antigravity_account(cfg, acc_id, mode_override="isolated_profile")
                msg = launch_msg if ok else f"{msg} ({launch_msg})"
            self._send_json(200, {"message": msg, "state": enrich_state(cfg)})
            return

        if parsed.path == "/api/accounts/launch":
            acc_id = str(body.get("id", ""))
            ws = body.get("workspace")
            ok, msg = launch_antigravity_account(cfg, acc_id, workspace_override=ws)
            self._send_json(200 if ok else 400, {"message": msg, "error": None if ok else msg, "state": enrich_state(cfg)})
            return

        if parsed.path == "/api/accounts/quota":
            acc_id = str(body.get("id", ""))
            status = str(body.get("status", "ready"))
            hours = float(body.get("cooldown_hours", cfg.get("default_cooldown_hours", 5.0)))
            acc = next((a for a in cfg["accounts"] if a["id"] == acc_id), None)
            if not acc:
                self._send_json(404, {"error": "Account not found."})
                return
            acc["quota_status"] = status
            acc["reset_at"] = (time.time() + hours * 3600) if status == "exhausted" and hours > 0 else None
            save_config(cfg)
            self._send_json(200, {"message": f"{acc['label']} marked as {status}.", "state": enrich_state(cfg)})
            return

        if parsed.path == "/api/accounts/next-ready":
            ok, msg = switch_to_next_ready(cfg, workspace_override=body.get("workspace"))
            self._send_json(200 if ok else 400, {"message": msg, "error": None if ok else msg, "state": enrich_state(cfg)})
            return

        if parsed.path == "/api/accounts/sync-settings":
            acc_id = str(body.get("id", ""))
            ok, msg = sync_user_settings_to_profile(acc_id)
            self._send_json(200 if ok else 400, {"message": msg, "error": None if ok else msg})
            return

        if parsed.path == "/api/accounts/delete":
            acc_id = str(body.get("id", ""))
            before = len(cfg["accounts"])
            cfg["accounts"] = [a for a in cfg["accounts"] if a["id"] != acc_id]
            if len(cfg["accounts"]) == before:
                self._send_json(404, {"error": "Account not found."})
                return
            if cfg.get("active_account_id") == acc_id:
                cfg["active_account_id"] = None
            save_config(cfg)
            try:
                pdir = profile_dir_for(acc_id)
                if pdir.is_dir():
                    shutil.rmtree(pdir, ignore_errors=True)
                vf = vault_file_for(acc_id)
                if vf.is_file():
                    vf.unlink()
            except (ValueError, OSError):
                pass
            self._send_json(200, {"message": "Account deleted.", "state": enrich_state(cfg)})
            return

        if parsed.path == "/api/shutdown":
            self._send_json(200, {"message": "Shutting down..."})
            threading.Thread(target=SHUTDOWN_EVENT.set, daemon=True).start()
            return

        self._send_json(404, {"error": "Endpoint not found."})


class ReusableTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def open_app_window(url: str) -> None:
    """Open the UI in a clean standalone app window via Edge/Chrome --app mode."""
    system = platform.system()
    browser_candidates: list[str] = []
    if system == "Windows":
        for root in (
            os.environ.get("ProgramFiles(x86)", ""),
            os.environ.get("ProgramFiles", ""),
            os.environ.get("LOCALAPPDATA", ""),
        ):
            if not root:
                continue
            browser_candidates.extend([
                os.path.join(root, "Microsoft", "Edge", "Application", "msedge.exe"),
                os.path.join(root, "Google", "Chrome", "Application", "chrome.exe"),
            ])
    elif system == "Darwin":
        browser_candidates.extend([
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        ])
    else:
        for cmd in ("google-chrome", "chromium", "chromium-browser", "microsoft-edge"):
            found = shutil.which(cmd)
            if found:
                browser_candidates.append(found)

    for browser in browser_candidates:
        if os.path.isfile(browser):
            try:
                subprocess.Popen(
                    [browser, f"--app={url}", "--window-size=1080,760"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                return
            except OSError:
                continue

    webbrowser.open(url)


def build_windows_exe() -> int:
    if not shutil.which("pyinstaller"):
        print("PyInstaller is not installed. Run: pip install pyinstaller")
        return 1
    icon_file = ensure_tray_icon_file()
    script_path = Path(__file__).resolve()
    cmd = [
        "pyinstaller",
        "--onefile",
        "--windowed",
        "--icon",
        str(icon_file),
        "--name",
        "AntigravitySwitcher",
        str(script_path),
    ]
    print("Building standalone executable:", " ".join(cmd))
    return subprocess.call(cmd)


def main() -> int:
    global SERVER_URL
    parser = argparse.ArgumentParser(description="Antigravity IDE Multi-Account Switcher")
    parser.add_argument("--port", type=int, default=0, help="Local port (default: auto)")
    parser.add_argument("--tray-only", action="store_true", help="Start minimized in the Windows system tray")
    parser.add_argument("--no-tray", action="store_true", help="Disable Windows system tray icon")
    parser.add_argument("--no-browser", action="store_true", help="Do not open the desktop UI window on startup")
    parser.add_argument("--build-exe", action="store_true", help="Build a standalone Windows .exe via PyInstaller")
    args = parser.parse_args()

    if args.build_exe:
        return build_windows_exe()

    ensure_storage()
    server = ReusableTCPServer(("127.0.0.1", args.port), SwitcherHandler)
    port = server.server_address[1]
    SERVER_URL = f"http://127.0.0.1:{port}"
    print(f"{APP_NAME} v{APP_VERSION} running at {SERVER_URL}")

    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    tray: WindowsSystemTray | None = None
    if platform.system() == "Windows" and not args.no_tray:
        tray = WindowsSystemTray(SERVER_URL)
        tray.start()

    if not args.no_browser and not args.tray_only:
        open_app_window(SERVER_URL)

    try:
        while not SHUTDOWN_EVENT.is_set():
            time.sleep(0.25)
    except KeyboardInterrupt:
        pass
    finally:
        if tray:
            tray.stop()
        server.shutdown()
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())