"""
THE LIGHTHOUSE — Pi 4 Coordination Server

FastAPI VPN coordination server with:
  - YAML config file (like headscale)
  - GPIO UART link to the Vault (Pi Zero 2 W)
  - SQLite persistence for peer directory
  - WireGuard tunnel automation
  - ML-KEM-1024 handshake brokering
  - Scheduled quantum PSK rotation

Dependencies:
    pip install fastapi uvicorn pyserial pyyaml liboqs-python

Run:
    python lighthouse.py serve --config /etc/lighthouse/config.yaml
"""

import base64
import hashlib
import json
import os
import re
import sqlite3
import struct
import subprocess
import sys
import threading
import queue
import time
import uuid
import logging
import atexit
import signal as _signal
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
import ssl
import secrets
import ipaddress

import yaml
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

try:
    import oqs
except ImportError:
    print("WARNING: liboqs-python not installed — KEM brokering will fail")
    oqs = None

try:
    import serial
except ImportError:
    print("WARNING: pyserial not installed — Vault UART link disabled")
    serial = None
# ─── Enrollment ──────────────────────────────────────────────────────────────
ENROLLMENT_TOKEN_TTL = 900  # 15 minutes in seconds
# ─── Logging ─────────────────────────────────────────────────────────────────

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [LIGHTHOUSE] %(levelname)s %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger("lighthouse")


# ─── Global Config ───────────────────────────────────────────────────────────

CONFIG: dict = {}

# Timestamp of when the Lighthouse process started — used to provide a grace
# period before aggressive mesh tunnel cleanup, and to signal clients that
# the Lighthouse recently restarted so they should rebuild mesh state.
_lighthouse_start_time: float = 0.0

# ─── wstunnel subprocess handle ──────────────────────────────────────────────
_wstunnel_process: subprocess.Popen | None = None
_wstunnel_started_at: float = 0.0
_wstunnel_stopping = threading.Event()   # set on shutdown so the watchdog doesn't restart it
WSTUNNEL_LOG = "/var/log/lighthouse-wstunnel.log"

# ─── UART Frame Protocol (matches Vault's protocol) ─────────────────────────

STX = 0x02
ETX = 0x03


def frame_message(msg_type: str, data: dict) -> bytes:
    """Build a framed UART message."""
    payload = json.dumps({"type": msg_type, "data": data}).encode()
    length = struct.pack(">H", len(payload))
    return bytes([STX]) + length + payload + bytes([ETX])


def read_frame(ser, timeout: float = 5.0) -> dict | None:
    """Read a single framed UART message."""
    deadline = time.time() + timeout

    while time.time() < deadline:
        byte = ser.read(1)
        if len(byte) == 1 and byte[0] == STX:
            break
    else:
        return None

    length_bytes = ser.read(2)
    if len(length_bytes) < 2:
        return None
    payload_len = struct.unpack(">H", length_bytes)[0]

    if payload_len > 65535:
        return None

    raw = ser.read(payload_len + 1)
    if len(raw) < payload_len + 1:
        return None

    if raw[payload_len] != ETX:
        return None

    try:
        return json.loads(raw[:payload_len].decode())
    except (json.JSONDecodeError, UnicodeDecodeError):
        return None

# ─── Config Loader ───────────────────────────────────────────────────────────


def load_config(path: str) -> dict:
    """Load and validate the YAML config file."""
    config_path = Path(path)
    if not config_path.exists():
        log.error(f"Config file not found: {path}")
        sys.exit(1)

    with open(config_path) as f:
        cfg = yaml.safe_load(f)

    # Set defaults for optional fields
    cfg.setdefault("listen_addr", "0.0.0.0")
    cfg.setdefault("listen_port", 8443)
    cfg.setdefault("peer_timeout", 180)
    cfg.setdefault("max_clients", 25)
    cfg.setdefault("tls", {"enabled": False})
    cfg.setdefault("vault_uart", {"enabled": True, "device": "/dev/ttyAMA0", "baud_rate": 115200})
    cfg.setdefault("wireguard", {
        "listen_port": 51820, "address_pool": "10.100.0.0/24",
        "server_address": "10.100.0.1/24", "interface": "wg0",
        "dns": ["1.1.1.1"], "exit_node": True,
        "key_dir": "/etc/lighthouse/wg_keys",
    })
    cfg.setdefault("mesh", {"address_pool": "10.200.0.0/24"})
    cfg.setdefault("pqc", {"algorithm": "ML-KEM-1024", "key_rotation_hours": 24})
    cfg.setdefault("database", {"path": "/var/lib/lighthouse/lighthouse.db"})
    cfg.setdefault("discovery", {"enabled": True, "broadcast_port": 5391, "broadcast_interval": 30})
    cfg.setdefault("local_server_url", "")
    cfg.setdefault("log", {"level": "info"})

    # Device authentication. Every device gets a secret at enrollment and must
    # present it on every call. allow_unauthenticated_lan is a migration aid:
    # while it is true, devices that have not been re-enrolled yet can still
    # talk to the Lighthouse — but only from a private (LAN/VPN) address, never
    # from the internet. Turn it off once `lighthouse list-nodes` shows every
    # node with auth=yes.
    cfg.setdefault("security", {})
    cfg["security"].setdefault("allow_unauthenticated_lan", True)

    # wstunnel TCP fallback — defaults track WireGuard listen port
    wg_port = cfg.get("wireguard", {}).get("listen_port", 51820)
    cfg.setdefault("wstunnel", {
        "enabled": True,
        "listen_port": 443,
        "forward_to": f"127.0.0.1:{wg_port}",
    })

    log.info(f"Config loaded from {path}")
    return cfg

# ─── wstunnel TCP Fallback ────────────────────────────────────────────────────


def _find_wstunnel() -> str:
    """Search for the wstunnel binary. Returns path or empty string."""
    search_paths = [
        "/usr/local/bin/wstunnel",
        "/opt/lighthouse/wstunnel",
    ]
    for p in search_paths:
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    # Fall back to PATH
    import shutil as _shutil
    found = _shutil.which("wstunnel")
    return found or ""


def _start_wstunnel_server() -> None:
    """Launch the wstunnel server as a managed subprocess."""
    global _wstunnel_process, _wstunnel_started_at

    ws_cfg = CONFIG.get("wstunnel", {})
    if not ws_cfg.get("enabled", False):
        log.info("wstunnel: disabled in config — skipping")
        return

    binary = _find_wstunnel()
    if not binary:
        log.warning("wstunnel: binary not found — TCP fallback unavailable")
        log.warning("wstunnel: install from https://github.com/erebe/wstunnel/releases")
        log.warning("wstunnel: clients on restricted networks will not be able to connect")
        return

    listen_port = ws_cfg.get("listen_port", 443)
    forward_to = ws_cfg.get("forward_to", "127.0.0.1:51820")

    cmd = [
        binary, "server",
        f"ws://0.0.0.0:{listen_port}",
        "--restrict-to", forward_to,
    ]

    try:
        # Log to a file: an unread stderr=PIPE fills its 64 KB buffer and
        # then wstunnel blocks on its next log write, freezing every
        # client that is on the TCP fallback.
        try:
            ws_log = open(WSTUNNEL_LOG, "ab")
        except OSError:
            ws_log = subprocess.DEVNULL
        _wstunnel_process = subprocess.Popen(
            cmd,
            stdout=ws_log,
            stderr=subprocess.STDOUT,
        )
        if ws_log is not subprocess.DEVNULL:
            ws_log.close()
        _wstunnel_started_at = time.time()
        log.info(f"wstunnel: started (PID {_wstunnel_process.pid}) "
                 f"ws://0.0.0.0:{listen_port} → {forward_to}")
    except Exception as e:
        log.warning(f"wstunnel: failed to start — {e}")
        _wstunnel_process = None


def _stop_wstunnel_server() -> None:
    """Terminate the wstunnel subprocess gracefully."""
    global _wstunnel_process

    _wstunnel_stopping.set()             # tell the watchdog this exit is on purpose
    if _wstunnel_process is None:
        return

    pid = _wstunnel_process.pid
    log.info(f"wstunnel: stopping (PID {pid})...")

    try:
        _wstunnel_process.terminate()
        try:
            _wstunnel_process.wait(timeout=5)
            log.info("wstunnel: stopped gracefully")
        except subprocess.TimeoutExpired:
            log.warning("wstunnel: SIGTERM timed out — sending SIGKILL")
            _wstunnel_process.kill()
            _wstunnel_process.wait(timeout=3)
            log.info("wstunnel: killed")
    except Exception as e:
        log.warning(f"wstunnel: error during shutdown — {e}")
    finally:
        _wstunnel_process = None


def _wstunnel_log_tail(n: int = 8) -> list[str]:
    """Last few lines of wstunnel's own log (its output doesn't go to the journal)."""
    try:
        with open(WSTUNNEL_LOG, "rb") as f:
            f.seek(0, 2)
            f.seek(max(0, f.tell() - 8192))
            lines = f.read().decode(errors="replace").splitlines()
        return [l for l in lines if l.strip()][-n:]
    except OSError:
        return []


def _wstunnel_watchdog() -> None:
    """Restart wstunnel if it exits on its own, and log why it died.

    Before this, wstunnel was started once and never checked again: if it
    crashed, the Lighthouse kept running without the TCP fallback until
    someone restarted the whole service.
    """
    delay = 5
    while not _wstunnel_stopping.wait(10):
        proc = _wstunnel_process
        if proc is None or proc.poll() is None:
            # Running (or never started). Reset the back-off once it has been
            # stable for 10 minutes so an occasional crash restarts quickly.
            if proc is not None and time.time() - _wstunnel_started_at > 600:
                delay = 5
            continue
        if _wstunnel_stopping.is_set():
            return

        code = proc.returncode
        if code is not None and code < 0:
            try:
                why = f"killed by signal {_signal.Signals(-code).name}"
            except ValueError:
                why = f"killed by signal {-code}"
            if code == -9:
                why += " (often the kernel's out-of-memory killer — check: dmesg | grep -i oom)"
        else:
            why = f"exit code {code}"
        ran_for = int(time.time() - _wstunnel_started_at)
        log.warning(f"wstunnel: stopped unexpectedly after {ran_for}s ({why}) "
                    f"— restarting in {delay}s")
        for line in _wstunnel_log_tail():
            log.warning(f"wstunnel log: {line}")

        if _wstunnel_stopping.wait(delay):
            return
        _start_wstunnel_server()
        delay = min(delay * 2, 300)          # back off if it keeps crashing


# ─── TLS Certificate Management ─────────────────────────────────────────────


def get_cert_fingerprint(cert_path: str) -> str:
    """Compute the SHA-256 fingerprint of a DER-encoded certificate."""
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import Encoding
    cert_pem = Path(cert_path).read_bytes()
    cert = x509.load_pem_x509_certificate(cert_pem)
    der_bytes = cert.public_bytes(Encoding.DER)
    return hashlib.sha256(der_bytes).hexdigest()


def request_entropy_from_vault(nbytes: int = 64, timeout: float = 10.0) -> bytes | None:
    """Request entropy from the Vault over UART for TLS cert generation."""
    if vault_uart is None:
        return None

    request_id = uuid.uuid4().hex[:8]
    send_to_vault("entropy_request", {
        "request_id": request_id,
        "bytes_needed": nbytes,
    })

    deadline = time.time() + timeout
    while time.time() < deadline:
        with vault_lock:
            if vault_uart and vault_uart.in_waiting > 0:
                msg = read_frame(vault_uart, timeout=2.0)
                if msg and msg.get("type") == "entropy_response":
                    data = msg.get("data", {})
                    entropy_b64 = data.get("entropy", "")
                    if entropy_b64:
                        return base64.b64decode(entropy_b64)
        time.sleep(0.5)

    return None


def generate_self_signed_cert(config: dict, force: bool = False) -> tuple[str, str]:
    """
    Generate a self-signed TLS certificate.
    Uses ESP32 entropy via Vault UART if available, falls back to OS entropy.
    Returns (cert_path, fingerprint).

    If a valid cert already exists and force=False, returns the existing cert's
    fingerprint without regenerating. This prevents accidental cert rotation
    that would break all enrolled clients' pinned fingerprints.
    """
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.backends import default_backend
    from ipaddress import ip_address
    import datetime as dt

    tls_cfg = config.get("tls", {})
    cert_path = tls_cfg.get("cert_file", "/etc/lighthouse/server.crt")
    key_path = tls_cfg.get("key_file", "/etc/lighthouse/server.key")
    cert_days = tls_cfg.get("cert_days", 365)
    subject_name = tls_cfg.get("cert_subject", "The Lighthouse")

    Path(cert_path).parent.mkdir(parents=True, exist_ok=True)

    # Check if a valid cert already exists — don't overwrite unless forced
    if not force and Path(cert_path).exists() and Path(key_path).exists():
        try:
            cert_pem = Path(cert_path).read_bytes()
            existing_cert = x509.load_pem_x509_certificate(cert_pem)
            # Check if cert is still valid (not expired)
            now = dt.datetime.now(dt.timezone.utc)
            if existing_cert.not_valid_after_utc > now:
                days_remaining = (existing_cert.not_valid_after_utc - now).days
                der_bytes = existing_cert.public_bytes(serialization.Encoding.DER)
                fingerprint = hashlib.sha256(der_bytes).hexdigest()
                log.info(f"TLS certificate already exists and is valid ({days_remaining}d remaining)")
                log.info(f"Fingerprint: {fingerprint}")
                log.info(f"Use --force or force=True to regenerate (will break enrolled clients!)")
                return cert_path, fingerprint
        except Exception as e:
            log.warning(f"Existing cert is invalid or unreadable ({e}) — regenerating")

    # Try to get ESP32 entropy from the Vault
    esp32_entropy = None
    log.info("Requesting ESP32 entropy from Vault for TLS cert generation...")
    try:
        esp32_entropy = request_entropy_from_vault(64, timeout=10.0)
    except Exception as e:
        log.warning(f"Could not get Vault entropy: {e}")

    if esp32_entropy:
        log.info(f"Received {len(esp32_entropy)} bytes of ESP32 hardware entropy")
        try:
            with open("/dev/urandom", "wb") as f:
                f.write(esp32_entropy)
            log.info("ESP32 entropy mixed into system pool")
        except PermissionError:
            log.warning("Cannot write to /dev/urandom — using OS entropy only")
    else:
        log.warning("Vault not available — generating cert with OS entropy only")

    # Generate EC P-256 private key
    private_key = ec.generate_private_key(ec.SECP256R1(), default_backend())

    # Build self-signed certificate
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, subject_name),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Quantum Scale VPN"),
    ])

    # Include SANs for both IP addresses so TLS validates on LAN and public
    san_list = [x509.DNSName(subject_name)]
    server_url = config.get("server_url", "")
    local_url = config.get("local_server_url", "")
    for url in [server_url, local_url]:
        if url:
            try:
                host = url.split("://")[1].split(":")[0]
                san_list.append(x509.IPAddress(ip_address(host)))
            except (ValueError, IndexError):
                pass

    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(dt.datetime.now(dt.timezone.utc))
        .not_valid_after(dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=cert_days))
        .add_extension(
            x509.SubjectAlternativeName(san_list),
            critical=False,
        )
        .sign(private_key, hashes.SHA256(), default_backend())
    )

    # Write cert and key
    Path(cert_path).write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    Path(key_path).write_bytes(private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ))
    os.chmod(key_path, 0o600)

    # Compute fingerprint
    der_bytes = cert.public_bytes(serialization.Encoding.DER)
    fingerprint = hashlib.sha256(der_bytes).hexdigest()

    log.info(f"TLS certificate written to {cert_path}")
    log.info(f"TLS private key written to {key_path}")
    log.info(f"Certificate valid for {cert_days} days")
    log.info("")
    log.info("=" * 60)
    log.info("CERTIFICATE FINGERPRINT (give this to your clients):")
    log.info(f"  {fingerprint}")
    log.info("=" * 60)
    log.info("")
    log.info("Client usage:")
    log.info(f"  python client.py service --cert-fingerprint {fingerprint} \\")
    log.info(f"    --lighthouse-public {config.get('server_url', '')} \\")
    log.info(f"    --lighthouse-local {config.get('local_server_url', '')}")

    return cert_path, fingerprint

def display_cert_fingerprint(config: dict) -> str | None:
    """Display the current cert fingerprint on startup. Returns fingerprint or None."""
    tls_cfg = config.get("tls", {})
    cert_path = tls_cfg.get("cert_file", "/etc/lighthouse/server.crt")

    if not Path(cert_path).exists():
        return None

    try:
        from cryptography import x509
        from cryptography.hazmat.primitives.serialization import Encoding
        import datetime as dt

        cert_pem = Path(cert_path).read_bytes()
        cert = x509.load_pem_x509_certificate(cert_pem)
        der_bytes = cert.public_bytes(Encoding.DER)
        fingerprint = hashlib.sha256(der_bytes).hexdigest()

        now = dt.datetime.now(dt.timezone.utc)
        days_left = (cert.not_valid_after_utc - now).days

        log.info(f"TLS cert fingerprint: {fingerprint}")
        log.info(f"TLS cert expires in {days_left} days")
        if days_left < 30:
            log.warning("TLS certificate expires soon — regenerate with: python lighthouse.py generate-cert")

        return fingerprint
    except Exception as e:
        log.error(f"Failed to read TLS cert: {e}")
        return None


# ─── SQLite Database ─────────────────────────────────────────────────────────


def init_database(db_path: str) -> None:
    """Create the SQLite tables if they don't exist."""
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)

    with sqlite3.connect(db_path) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS peers (
                device_id TEXT PRIMARY KEY,
                device_type TEXT NOT NULL,
                public_key TEXT,
                kem_algorithm TEXT,
                ip_address TEXT,
                wireguard_pubkey TEXT,
                vpn_address TEXT,
                wg_psk TEXT,
                registered_at TEXT,
                last_seen REAL,
                status TEXT DEFAULT 'online'
            )
        """)
        # Migrate: add columns if missing (existing databases)
        for col in ["wg_psk TEXT", "lan_ip TEXT", "public_ip TEXT",
                     "stun_endpoint TEXT", "nat_type TEXT",
                     "mesh_address TEXT"]:
            try:
                conn.execute(f"ALTER TABLE peers ADD COLUMN {col}")
            except sqlite3.OperationalError:
                pass  # Column already exists

        # Phase 5B: IPv6 deterministic token columns
        for col in ["ipv6_token TEXT", "ipv6_prefix TEXT", "ipv6_token_addr TEXT"]:
            try:
                conn.execute(f"ALTER TABLE peers ADD COLUMN {col}")
            except sqlite3.OperationalError:
                pass  # Column already exists

        conn.execute("""
            CREATE TABLE IF NOT EXISTS handshakes (
                request_id TEXT PRIMARY KEY,
                client_device_id TEXT,
                vault_device_id TEXT,
                status TEXT DEFAULT 'pending',
                quantum_psk TEXT,
                created_at TEXT,
                completed_at TEXT
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS mesh_tunnels (
                request_id TEXT PRIMARY KEY,
                initiator_id TEXT NOT NULL,
                target_id TEXT NOT NULL,
                status TEXT DEFAULT 'pending',
                initiator_wg_pubkey TEXT,
                target_wg_pubkey TEXT,
                initiator_endpoint TEXT,
                target_endpoint TEXT,
                initiator_wg_port INTEGER DEFAULT 51821,
                target_wg_port INTEGER DEFAULT 51821,
                initiator_mesh_ip TEXT,
                target_mesh_ip TEXT,
                quantum_psk TEXT,
                created_at TEXT,
                completed_at TEXT
            )
        """)
        # Migrate: add mesh IP columns if missing (existing databases)
        for col in ["initiator_mesh_ip TEXT", "target_mesh_ip TEXT"]:
            try:
                conn.execute(f"ALTER TABLE mesh_tunnels ADD COLUMN {col}")
            except sqlite3.OperationalError:
                pass  # Column already exists
        # Migrate: add NAT traversal columns if missing (Phase 1)
        for col in ["initiator_candidates TEXT", "target_candidates TEXT",
                     "initiator_nat_type TEXT", "target_nat_type TEXT"]:
            try:
                conn.execute(f"ALTER TABLE mesh_tunnels ADD COLUMN {col}")
            except sqlite3.OperationalError:
                pass  # Column already exists
        # Migrate: add Phase 2 pairing confidence column
        for col in ["pairing_confidence TEXT"]:
            try:
                conn.execute(f"ALTER TABLE mesh_tunnels ADD COLUMN {col}")
            except sqlite3.OperationalError:
                pass  # Column already exists
        # ── Per-device API secrets (only the SHA-256 is stored) ──
        conn.execute("""
            CREATE TABLE IF NOT EXISTS device_secrets (
                device_id TEXT PRIMARY KEY,
                secret_hash TEXT NOT NULL UNIQUE,
                created_at REAL NOT NULL,
                last_used REAL
            )
        """)
        # ── Enrollment tokens for node authorization ──
        conn.execute("""
            CREATE TABLE IF NOT EXISTS enrollment_tokens (
                token TEXT PRIMARY KEY,
                node_name TEXT NOT NULL,
                device_id TEXT,
                created_at REAL NOT NULL,
                expires_at REAL NOT NULL,
                used_at TEXT,
                used_by_ip TEXT,
                status TEXT DEFAULT 'pending'
            )
        """)
        conn.commit()
    log.info(f"Database ready: {db_path}")

@contextmanager
def get_db():
    """Context manager for database connections."""
    conn = sqlite3.connect(CONFIG["database"]["path"])
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


# ─── WireGuard Management ───────────────────────────────────────────────────


def setup_wireguard() -> tuple[str, str]:
    """
    Initialize the WireGuard interface on the Pi 4.
    Generates server keys if needed and brings up the interface.
    Returns (private_key, public_key).

    If wg0 is already up with the correct keypair (e.g. this is a service
    restart, not a fresh boot), skip the down/up cycle so existing tunnel
    sessions through it (such as an SSH session from a peer) survive.
    """
    wg = CONFIG["wireguard"]
    key_dir = Path(wg["key_dir"])
    key_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(key_dir, 0o700)

    priv_path = key_dir / "server_private.key"
    pub_path = key_dir / "server_public.key"

    if not priv_path.exists():
        log.info("Generating WireGuard server keypair...")
        privkey = subprocess.check_output(["wg", "genkey"]).decode().strip()
        pubkey = subprocess.check_output(
            ["wg", "pubkey"], input=privkey.encode()
        ).decode().strip()
        priv_path.write_text(privkey)
        pub_path.write_text(pubkey)
        os.chmod(priv_path, 0o600)
        log.info(f"WireGuard public key: {pubkey}")
    else:
        privkey = priv_path.read_text().strip()
        pubkey = pub_path.read_text().strip()
        log.info(f"Loaded WireGuard keys (pub: {pubkey[:20]}...)")

    # Fast path: if wg0 is already up with our pubkey, leave it alone so
    # active sessions through the tunnel aren't killed by a down/up cycle.
    try:
        result = subprocess.run(
            ["wg", "show", wg["interface"], "public-key"],
            capture_output=True, timeout=5,
        )
        if result.returncode == 0 and result.stdout.decode().strip() == pubkey:
            log.info(
                f"WireGuard interface {wg['interface']} is already up with matching "
                f"keypair — skipping down/up to preserve active sessions"
            )
            try:
                restore_wireguard_peers()
            except Exception as e:
                log.warning(f"Peer restore failed: {e}")
            return privkey, pubkey
    except Exception:
        pass

    # Write wg0.conf
    conf_path = Path(f"/etc/wireguard/{wg['interface']}.conf")
    conf_content = (
        "[Interface]\n"
        f"PrivateKey = {privkey}\n"
        f"Address = {wg['server_address']}\n"
        f"ListenPort = {wg['listen_port']}\n"
        "SaveConfig = false\n"
    )

    conf_content += (
        "PostUp = sysctl -w net.ipv4.ip_forward=1\n"
    )

    conf_content += (
        "PostUp = iptables -A FORWARD -i %i -o %i -j ACCEPT\n"
        "PostDown = iptables -D FORWARD -i %i -o %i -j ACCEPT\n"
    )

    if wg.get("exit_node"):
        conf_content += (
            "PostUp = iptables -A FORWARD -i %i -o $(ip route show default | awk '/default/ {print $5}' | head -1) -j ACCEPT; "
            "iptables -A FORWARD -i $(ip route show default | awk '/default/ {print $5}' | head -1) -o %i -m state --state RELATED,ESTABLISHED -j ACCEPT; "
            "iptables -t nat -A POSTROUTING -o $(ip route show default | awk '/default/ {print $5}' | head -1) -j MASQUERADE\n"
            "PostDown = iptables -D FORWARD -i %i -o $(ip route show default | awk '/default/ {print $5}' | head -1) -j ACCEPT; "
            "iptables -D FORWARD -i $(ip route show default | awk '/default/ {print $5}' | head -1) -o %i -m state --state RELATED,ESTABLISHED -j ACCEPT; "
            "iptables -t nat -D POSTROUTING -o $(ip route show default | awk '/default/ {print $5}' | head -1) -j MASQUERADE\n"
        )

    conf_path.write_text(conf_content)
    os.chmod(conf_path, 0o600)

    try:
        subprocess.run(["wg-quick", "down", wg["interface"]],
                       capture_output=True, timeout=10)
    except Exception:
        pass

    try:
        subprocess.run(["wg-quick", "up", wg["interface"]],
                       check=True, capture_output=True, timeout=10)
        log.info(f"WireGuard interface {wg['interface']} is up on port {wg['listen_port']}")
    except subprocess.CalledProcessError as e:
        log.error(f"Failed to bring up WireGuard: {e.stderr.decode()}")

    try:
        restore_wireguard_peers()
    except Exception as e:
        log.warning(f"Peer restore failed: {e}")

    return privkey, pubkey

def allocate_vpn_address() -> str:
    """Allocate the next available VPN address from the pool."""
    pool = CONFIG["wireguard"]["address_pool"]
    base = pool.split("/")[0]
    octets = base.split(".")

    with get_db() as conn:
        used = {row["vpn_address"] for row in
                conn.execute("SELECT vpn_address FROM peers WHERE vpn_address IS NOT NULL")}

    # Start from .2 (server is .1)
    for i in range(2, 255):
        addr = f"{octets[0]}.{octets[1]}.{octets[2]}.{i}"
        if addr not in used:
            return addr

    raise RuntimeError("VPN address pool exhausted")

def allocate_mesh_address(exclude: set = None) -> str:
    """Allocate the next available mesh VPN address from the mesh pool (10.200.0.0/24).
    Mesh addresses are separate from the main VPN pool to avoid routing conflicts
    on Windows where wg_quantum claims the entire 10.100.0.0/24 subnet."""
    pool = CONFIG.get("mesh", {}).get("address_pool", "10.200.0.0/24")
    base = pool.split("/")[0]
    octets = base.split(".")

    with get_db() as conn:
        # Collect all mesh IPs already in use from active/pending tunnels
        used = set()
        rows = conn.execute(
            "SELECT initiator_mesh_ip, target_mesh_ip FROM mesh_tunnels "
            "WHERE status IN ('pending', 'active')"
        ).fetchall()
        for row in rows:
            if row["initiator_mesh_ip"]:
                used.add(row["initiator_mesh_ip"])
            if row["target_mesh_ip"]:
                used.add(row["target_mesh_ip"])

        # Also collect persistently assigned mesh addresses from the peers table
        for row in conn.execute(
            "SELECT mesh_address FROM peers WHERE mesh_address IS NOT NULL"
        ).fetchall():
            used.add(row["mesh_address"])

    # Also exclude any IPs passed in (e.g., the initiator IP when allocating the target)
    if exclude:
        used.update(exclude)

    # Start from .1 (no server in mesh — all peers)
    for i in range(1, 255):
        addr = f"{octets[0]}.{octets[1]}.{octets[2]}.{i}"
        if addr not in used:
            return addr

    raise RuntimeError("Mesh address pool exhausted")

def get_or_allocate_mesh_address(device_id: str, exclude: set = None) -> str:
    """Get the device's persistent mesh address, or allocate one if it doesn't have one yet.

    Unlike allocate_mesh_address() which hands out a fresh IP every time,
    this ensures each device keeps the SAME mesh IP across all its tunnels.
    The mesh address is stored in the peers table so it survives tunnel
    teardowns and re-registrations.
    """
    with get_db() as conn:
        row = conn.execute(
            "SELECT mesh_address FROM peers WHERE device_id = ?", (device_id,)
        ).fetchone()

    if row and row["mesh_address"]:
        return row["mesh_address"]

    # First time in mesh — allocate and persist
    addr = allocate_mesh_address(exclude=exclude)
    with get_db() as conn:
        conn.execute(
            "UPDATE peers SET mesh_address = ? WHERE device_id = ?",
            (addr, device_id),
        )
    log.info(f"Assigned persistent mesh address {addr} to {device_id}")
    return addr

def add_wireguard_peer(wg_pubkey: str, vpn_address: str, psk: str = None) -> None:
    """Add a peer to the live WireGuard interface and persist it.

    If the WireGuard interface is not up (e.g. wg-quick failed at startup,
    or we're running on a host without kernel WireGuard), this function
    persists the PSK to the database and returns silently. The peer will
    be added when the interface comes up and restore_wireguard_peers()
    runs, or on the next lighthouse restart.
    """
    iface = CONFIG["wireguard"]["interface"]

    # Guard: only attempt `wg set` if the interface actually exists.
    # `wg show <iface>` exits 0 if up, non-zero otherwise. Quiet either way.
    iface_up = subprocess.run(
        ["wg", "show", iface],
        capture_output=True,
    ).returncode == 0

    if iface_up:
        cmd = ["wg", "set", iface, "peer", wg_pubkey, "allowed-ips", f"{vpn_address}/32"]
        if psk:
            cmd.extend(["preshared-key", "/dev/stdin"])
            subprocess.run(cmd, input=psk.encode(), check=True, capture_output=True)
        else:
            subprocess.run(cmd, check=True, capture_output=True)
        log.info(f"Added WireGuard peer {wg_pubkey[:20]}... → {vpn_address}")
    else:
        log.debug(
            f"WireGuard interface {iface} not up — skipping live peer add for "
            f"{wg_pubkey[:20]}... (PSK will persist to DB)"
        )

    # Persist the PSK in the database so we can restore on reboot
    # (or when the interface comes up later).
    if psk:
        with get_db() as conn:
            conn.execute(
                "UPDATE peers SET wg_psk = ? WHERE wireguard_pubkey = ? OR vpn_address = ?",
                (psk, wg_pubkey, vpn_address),
            )

def restore_wireguard_peers() -> None:
    """Restore previously connected WireGuard peers from the database."""
    with get_db() as conn:
        rows = conn.execute(
            "SELECT wireguard_pubkey, vpn_address, wg_psk FROM peers "
            "WHERE device_type = 'client' AND wireguard_pubkey IS NOT NULL "
            "AND wireguard_pubkey != '' AND wireguard_pubkey != 'GENERATE_ME'"
        ).fetchall()

    if not rows:
        log.info("No saved WireGuard peers to restore")
        return

    restored = 0
    for row in rows:
        try:
            add_wireguard_peer(row["wireguard_pubkey"], row["vpn_address"], row["wg_psk"])
            restored += 1
        except Exception as e:
            log.warning(f"Failed to restore peer {row['vpn_address']}: {e}")

    log.info(f"Restored {restored}/{len(rows)} WireGuard peers from database")

def reset_peer_status_on_startup() -> None:
    """Mark ALL peers as offline on startup so stale last_seen values don't
    cause false 'online' status. Peers will re-register/heartbeat to come back.

    Previously only reset vault peers — but after a Lighthouse power cycle,
    client last_seen timestamps are equally stale. This caused
    _cleanup_stale_mesh_tunnels() and _is_alive() to make wrong decisions
    during the critical first minutes after restart, deleting mesh tunnels
    that nodes were about to reclaim."""
    with get_db() as conn:
        vault_updated = conn.execute(
            "UPDATE peers SET status = 'offline' WHERE device_type = 'vault'"
        ).rowcount
        client_updated = conn.execute(
            "UPDATE peers SET status = 'offline' WHERE device_type = 'client'"
        ).rowcount
    if vault_updated or client_updated:
        log.info(
            f"Reset {vault_updated} vault + {client_updated} client peer(s) to offline "
            f"— waiting for re-registration/heartbeat"
        )

# ─── Key Rotation ────────────────────────────────────────────────────────────


def rotate_peer_psk(device_id: str, wg_pubkey: str, vpn_address: str) -> bool:
    """Perform a fresh KEM encap/decap cycle and update a single peer's PSK.
    Uses HKDF to derive the WireGuard PSK from the ML-KEM shared secret,
    binding it to the peer pubkey and rotation id. The Vault is sent the
    full HKDF info string and re-derives the same PSK independently."""
    if oqs is None:
        log.error("liboqs not available — cannot rotate PSK")
        return False

    with get_db() as conn:
        vault = conn.execute(
            "SELECT * FROM peers WHERE device_type = 'vault' AND status = 'online'"
        ).fetchone()

    if not vault:
        log.error("No online vault — cannot rotate PSK")
        return False

    try:
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF
        from cryptography.hazmat.primitives import hashes

        vault_public_key = base64.b64decode(vault["public_key"])
        kem = oqs.KeyEncapsulation(CONFIG["pqc"]["algorithm"])
        ciphertext, shared_secret = kem.encap_secret(vault_public_key)

        rotation_id = f"{device_id}-{int(time.time())}"
        info_string = f"cobratail-wg-psk-v1|{wg_pubkey}|{rotation_id}"
        psk_bytes = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=info_string.encode(),
        ).derive(shared_secret)
        new_psk = base64.b64encode(psk_bytes).decode()

        # Send ciphertext + HKDF info to Vault for decapsulation.
        # Vault re-derives the same PSK from the same shared secret.
        send_to_vault("kem_request", {
            "request_id": f"rotate-{rotation_id}",
            "client_id": device_id,
            "hkdf_info": info_string,
            "ciphertext": base64.b64encode(ciphertext).decode(),
        })

        # Update WireGuard interface with new PSK
        add_wireguard_peer(wg_pubkey, vpn_address, new_psk)

        log.info(f"Rotated PSK for {device_id} ({vpn_address}) [HKDF-bound]")
        return True

    except Exception as e:
        log.error(f"PSK rotation failed for {device_id}: {e}")
        return False

def rotate_all_peers() -> dict:
    """Rotate PSKs for all connected client peers."""
    log.info("=" * 40)
    log.info("KEY ROTATION — Starting PSK rotation cycle")
    log.info("=" * 40)

    with get_db() as conn:
        clients = conn.execute(
            "SELECT device_id, wireguard_pubkey, vpn_address FROM peers "
            "WHERE device_type = 'client' AND wireguard_pubkey IS NOT NULL "
            "AND wireguard_pubkey != '' AND wireguard_pubkey != 'GENERATE_ME'"
        ).fetchall()

    if not clients:
        log.info("No clients to rotate")
        log.info("=" * 40)
        log.info("KEY ROTATION — Cycle complete (no eligible clients)")
        log.info("=" * 40)
        return {"rotated": 0, "failed": 0, "total": 0}

    rotated = 0
    failed = 0
    start_time = time.time()

    for client in clients:
        success = rotate_peer_psk(
            client["device_id"],
            client["wireguard_pubkey"],
            client["vpn_address"],
        )
        if success:
            rotated += 1
        else:
            failed += 1
        # Small delay between rotations to avoid overwhelming UART
        time.sleep(0.5)

    elapsed = time.time() - start_time

    # Closing banner — mirrors the opening banner so it's visible in log scrollback
    log.info("=" * 40)
    if failed == 0:
        log.info(f"KEY ROTATION — Cycle complete: {rotated}/{len(clients)} rotated in {elapsed:.1f}s")
    else:
        log.info(f"KEY ROTATION — Cycle complete: {rotated} rotated, {failed} FAILED out of {len(clients)} in {elapsed:.1f}s")
    log.info("=" * 40)

    return {"rotated": rotated, "failed": failed, "total": len(clients)}

def request_vault_rekeygen() -> bool:
    """Ask the Vault to regenerate its ML-KEM keypair from fresh entropy."""
    log.info("Requesting Vault keypair regeneration...")
    return send_to_vault("regen_keys", {
        "reason": "scheduled_rotation",
        "timestamp": _now_iso(),
    })


def key_rotation_thread() -> None:
    """Background thread that rotates keys on the configured schedule.

    The first rotation fires after one full rotation_seconds interval, not
    immediately on startup. An on-startup rotation would change every peer's
    PSK ~60s after every restart and kill any active wg0 sessions.
    """
    rotation_hours = CONFIG["pqc"].get("key_rotation_hours", 0)
    if rotation_hours <= 0:
        log.info("Key rotation disabled (key_rotation_hours = 0)")
        return

    rotation_seconds = rotation_hours * 3600
    log.info(f"Key rotation enabled: every {rotation_hours} hours")

    while True:
        time.sleep(rotation_seconds)
        try:
            rekeygen_sent = request_vault_rekeygen()
            if rekeygen_sent:
                log.info("Waiting for Vault to regenerate keypair...")
                time.sleep(30)

            result = rotate_all_peers()
            log.info(f"Rotation cycle result: {result}")

        except Exception as e:
            log.error(f"Key rotation cycle failed: {e}")


# ─── Vault UART Thread ──────────────────────────────────────────────────────

vault_uart = None
vault_lock = threading.Lock()
_vault_write_queue: queue.Queue = queue.Queue()


def vault_uart_thread() -> None:
    """
    Background thread that reads UART messages from the Vault.
    Handles: register, heartbeat, decap_result, regen_complete
    Also processes queued outbound messages to avoid UART contention.
    """
    global vault_uart

    uart_cfg = CONFIG["vault_uart"]
    if not uart_cfg.get("enabled") or serial is None:
        log.info("Vault UART link disabled")
        return

    device = uart_cfg["device"]
    baud = uart_cfg["baud_rate"]

    log.info(f"Opening Vault UART link on {device} at {baud} baud...")

    while True:
        try:
            vault_uart = serial.Serial(device, baud, timeout=0.5)
            log.info("Vault UART link established")

            # Request the Vault to re-register immediately so we get
            # a fresh public key and last_seen timestamp
            try:
                vault_uart.write(frame_message("ping", {}))
                vault_uart.flush()
                log.info("Sent ping to Vault — requesting re-registration")
            except Exception as e:
                log.warning(f"Failed to send initial ping to Vault: {e}")

            while True:
                # ── Drain write queue and track whether we sent a KEM ──
                sent_kem = False
                while not _vault_write_queue.empty():
                    try:
                        frame_data = _vault_write_queue.get_nowait()
                        vault_uart.write(frame_data)
                        vault_uart.flush()
                        # Peek at the frame to see if it's a kem_request
                        # so we can wait longer for the Vault's response
                        try:
                            payload = frame_data[3:-1]  # skip STX+len, strip ETX
                            if b'"kem_request"' in payload:
                                sent_kem = True
                        except Exception:
                            pass
                    except queue.Empty:
                        break
                    except Exception as e:
                        log.error(f"UART write from queue failed: {e}")

                # ── Read inbound messages ──
                # Short timeout (0.3s) for idle polling so the write
                # queue gets serviced promptly. After sending a
                # kem_request, extend to 5s so the Pi Zero has time
                # for AES-GCM decrypt + ML-KEM-1024 decap without
                # the thread looping back and blocking the response.
                read_timeout = 5.0 if sent_kem else 0.3
                message = read_frame(vault_uart, timeout=read_timeout)

                if message is None:
                    continue

                # Process this message, then drain any back-to-back
                # messages (e.g. two simultaneous client requests)
                while message is not None:
                    msg_type = message.get("type", "")
                    data = message.get("data", {})

                    if msg_type == "register":
                        _handle_vault_register(data)
                    elif msg_type == "heartbeat":
                        _handle_vault_heartbeat(data)
                    elif msg_type == "decap_result":
                        _handle_vault_decap_result(data)
                    elif msg_type == "regen_complete":
                        _handle_vault_regen_complete(data)
                    elif msg_type == "entropy_response":
                        pass  # Handled inline by request_entropy_from_vault()
                    else:
                        log.debug(f"Unknown UART message type: {msg_type}")

                    # Try to grab another queued message immediately
                    message = read_frame(vault_uart, timeout=0.1)

        except Exception as e:
            log.error(f"Vault UART error: {e} — reconnecting in 5s")
            if vault_uart:
                try:
                    vault_uart.close()
                except Exception:
                    pass
                vault_uart = None
            time.sleep(5)

def _handle_vault_register(data: dict) -> None:
    """Process a registration message from the Vault."""
    device_id = data["device_id"]

    with get_db() as conn:
        conn.execute("""
            INSERT OR REPLACE INTO peers
            (device_id, device_type, public_key, kem_algorithm, registered_at, last_seen, status)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            device_id, "vault", data["public_key"],
            data["kem_algorithm"], data["timestamp"],
            time.time(), "online",
        ))

    log.info(f"Vault registered: {device_id}")

    # Send ACK — we're already on the UART thread, write directly
    if vault_uart:
        vault_uart.write(frame_message("ack", {"status": "registered"}))
        vault_uart.flush()

def _handle_vault_heartbeat(data: dict) -> None:
    """Update the Vault's last-seen timestamp."""
    with get_db() as conn:
        conn.execute(
            "UPDATE peers SET last_seen = ?, status = 'online' WHERE device_id = ?",
            (time.time(), data["device_id"]),
        )


def _handle_vault_decap_result(data: dict) -> None:
    """Process a decapsulation result from the Vault."""
    request_id = data["request_id"]

    with get_db() as conn:
        conn.execute("""
            UPDATE handshakes SET status = ?, completed_at = ?
            WHERE request_id = ?
        """, (data["status"], datetime.now(timezone.utc).isoformat(), request_id))

    # If the Vault returned a shared secret (client-encap flow), store it
    # so the API endpoint can pick it up
    psk = data.get("quantum_psk", "")
    if psk:
        _store_pending_psk(request_id, psk)
        log.info(f"Handshake {request_id}: PSK received from Vault")
    else:
        log.info(f"Handshake {request_id}: {data['status']}")


def _handle_vault_regen_complete(data: dict) -> None:
    """Process a keypair regeneration result from the Vault."""
    device_id = data.get("device_id", "")
    new_pubkey = data.get("public_key", "")

    if not new_pubkey:
        log.error("Vault regen_complete missing public_key")
        return

    with get_db() as conn:
        conn.execute(
            "UPDATE peers SET public_key = ?, last_seen = ? WHERE device_id = ?",
            (new_pubkey, time.time(), device_id),
        )

    log.info(f"Vault keypair regenerated — new public key stored for {device_id}")


def send_to_vault(msg_type: str, data: dict) -> bool:
    """Queue a framed message for the UART thread to send to the Vault."""
    try:
        _vault_write_queue.put(frame_message(msg_type, data))
        return True
    except Exception as e:
        log.error(f"Failed to queue message for Vault: {e}")
        return False

# ─── Pending PSK Store (for client-side encap) ──────────────────────────────
# When the Vault decapsulates and returns the shared secret, it lands here
# keyed by request_id. The API endpoint polls this dict to pick it up.

_pending_psks: dict[str, str] = {}
_pending_psks_lock = threading.Lock()

# In-memory tracker for candidate change detection (heartbeat diffing)
_candidate_versions: dict[str, str] = {}  # "request_id:side" → last known candidates JSON

# ─── Rate Limiting ─────────────────────────────────────────────────────────
# Per-device and per-IP rate limiting to prevent API abuse.
# Tracks request counts in sliding time windows. No external deps needed.

_rate_limits: dict[str, list[float]] = {}  # key → list of timestamps
_rate_limits_lock = threading.Lock()

# Limits: (max_requests, window_seconds)
RATE_LIMIT_RULES = {
    "/api/v1/register":           (3, 60),     # 3 per minute
    "/api/v1/enroll":             (5, 300),    # 5 per 5 minutes
    "/api/v1/heartbeat":          (6, 60),     # 6 per minute
    "/api/v1/handshake/initiate": (4, 60),     # 4 per minute
    "/api/v1/handshake/client-encap": (4, 60), # 4 per minute
    "/api/v1/mesh/request":       (10, 60),    # 10 per minute
    "/api/v1/mesh/accept":        (10, 60),    # 10 per minute
    "/api/v1/kem-relay/send":     (30, 60),    # 30 per minute (chatty)
    "/api/v1/auth/claim":         (5, 300),    # 5 per 5 minutes
}

def _check_rate_limit(key: str, path: str) -> bool:
    """Returns True if the request is allowed, False if rate-limited."""
    rule = None
    for prefix, limits in RATE_LIMIT_RULES.items():
        if path.startswith(prefix):
            rule = limits
            break
    if rule is None:
        return True  # No rule for this path — allow

    max_requests, window = rule
    now = time.time()
    cutoff = now - window

    with _rate_limits_lock:
        if key not in _rate_limits:
            _rate_limits[key] = []
        # Prune old entries
        _rate_limits[key] = [t for t in _rate_limits[key] if t > cutoff]
        if len(_rate_limits[key]) >= max_requests:
            return False
        _rate_limits[key].append(now)
        return True

def _rate_limit_cleanup() -> None:
    """Periodic cleanup of stale rate limit entries."""
    now = time.time()
    with _rate_limits_lock:
        stale = [k for k, v in _rate_limits.items() if not v or v[-1] < now - 300]
        for k in stale:
            del _rate_limits[k]


def _store_pending_psk(request_id: str, psk: str) -> None:
    """Store a PSK returned by the Vault for pickup by the API handler."""
    with _pending_psks_lock:
        _pending_psks[request_id] = psk


def _wait_for_vault_psk(request_id: str, timeout: float = 30.0) -> str | None:
    """
    Block until the Vault's decap_result arrives with the shared secret,
    or timeout. Returns the base64-encoded PSK or None.
    Polls every 100ms for faster pickup when the Vault responds quickly.
    """
    deadline = time.time() + timeout
    while time.time() < deadline:
        with _pending_psks_lock:
            psk = _pending_psks.pop(request_id, None)
            if psk is not None:
                elapsed = timeout - (deadline - time.time())
                log.info(f"Vault PSK received for {request_id} in {elapsed:.1f}s")
                return psk
        time.sleep(0.1)
    log.warning(f"Timed out waiting for Vault PSK for request {request_id} ({timeout:.0f}s)")
    return None

# ─── Peer KEM Relay Mailbox ─────────────────────────────────────────────────
# When two peers can't reach each other directly (different networks, NAT),
# they relay their KEM handshake messages through the Lighthouse API.
# The Lighthouse only sees opaque KEM public keys and ciphertexts — it cannot
# derive the shared secret. Messages expire after 120 seconds.


_kem_relay: dict[str, list[dict]] = {}   # device_id → [messages]
_kem_relay_lock = threading.Lock()
KEM_RELAY_TTL = 120  # seconds


def _kem_relay_store(target_device_id: str, message: dict) -> None:
    """Store a KEM relay message for a target device to pick up."""
    message["_stored_at"] = time.time()
    with _kem_relay_lock:
        box = _kem_relay.setdefault(target_device_id, [])
        box.append(message)
        del box[:-50]               # a flood can't grow memory without bound


def _kem_relay_fetch(device_id: str) -> list[dict]:
    """Fetch and remove all pending KEM relay messages for a device."""
    with _kem_relay_lock:
        messages = _kem_relay.pop(device_id, [])
    # Filter expired messages
    now = time.time()
    return [m for m in messages if now - m.get("_stored_at", 0) < KEM_RELAY_TTL]


def _kem_relay_cleanup() -> None:
    """Remove expired KEM relay messages. Called periodically."""
    now = time.time()
    with _kem_relay_lock:
        for device_id in list(_kem_relay.keys()):
            _kem_relay[device_id] = [
                m for m in _kem_relay[device_id]
                if now - m.get("_stored_at", 0) < KEM_RELAY_TTL
            ]
            if not _kem_relay[device_id]:
                del _kem_relay[device_id]


# ─── Mesh Peer Notifications ────────────────────────────────────────────────
# When a peer registers or re-registers, we notify all other online clients
# so they can immediately initiate mesh tunnels instead of waiting for their
# next periodic discovery cycle. This dramatically speeds up mesh convergence.

_mesh_notifications: dict[str, list[dict]] = {}  # device_id → [notifications]
_mesh_notifications_lock = threading.Lock()
MESH_NOTIFICATION_TTL = 120  # seconds


def _notify_peers_of_mesh_event(event_device_id: str, event_type: str = "peer_online") -> None:
    """Notify all other online client peers that a mesh-relevant event occurred.
    Each online peer gets a notification in their mailbox that they pick up
    on their next heartbeat, triggering an immediate mesh reconciliation."""
    with get_db() as conn:
        online_clients = conn.execute(
            "SELECT device_id FROM peers WHERE device_type = 'client' "
            "AND device_id != ? AND last_seen > ?",
            (event_device_id, time.time() - CONFIG.get("peer_timeout", 120)),
        ).fetchall()

    notification = {
        "event": event_type,
        "device_id": event_device_id,
        "timestamp": time.time(),
    }

    with _mesh_notifications_lock:
        for row in online_clients:
            target_id = row["device_id"]
            if target_id not in _mesh_notifications:
                _mesh_notifications[target_id] = []
            # Avoid duplicate notifications for the same event
            existing = _mesh_notifications[target_id]
            if not any(n["device_id"] == event_device_id and n["event"] == event_type for n in existing):
                _mesh_notifications[target_id].append(notification)

    if online_clients:
        log.info(f"Mesh notification: {event_type} for {event_device_id} → {len(online_clients)} peers")


def _fetch_mesh_notifications(device_id: str) -> list[dict]:
    """Fetch and clear all pending mesh notifications for a device."""
    now = time.time()
    with _mesh_notifications_lock:
        notifications = _mesh_notifications.pop(device_id, [])
    # Filter expired
    return [n for n in notifications if now - n.get("timestamp", 0) < MESH_NOTIFICATION_TTL]


def _mesh_notifications_cleanup() -> None:
    """Remove expired mesh notifications. Called periodically."""
    now = time.time()
    with _mesh_notifications_lock:
        for device_id in list(_mesh_notifications.keys()):
            _mesh_notifications[device_id] = [
                n for n in _mesh_notifications[device_id]
                if now - n.get("timestamp", 0) < MESH_NOTIFICATION_TTL
            ]
            if not _mesh_notifications[device_id]:
                del _mesh_notifications[device_id]

# ─── FastAPI App ─────────────────────────────────────────────────────────────

app = FastAPI(
    title="The Lighthouse",
    description="Post-Quantum VPN Coordination Server",
    version="0.6.0",
)

# No CORS middleware on purpose. Nothing legitimate calls this API from a web
# page, and allowing every origin let any site a LAN user visited script it.

@app.middleware("http")
async def rate_limit_middleware(request: Request, call_next):
    """Per-IP rate limiting on sensitive endpoints."""
    client_ip = request.client.host if request.client else "unknown"
    path = request.url.path

    if not _check_rate_limit(f"ip:{client_ip}:{path}", path):
        log.warning(f"Rate limit exceeded: {client_ip} on {path}")
        return JSONResponse(
            status_code=429,
            content={"detail": "Rate limit exceeded — try again later"},
        )

    response = await call_next(request)
    return response

# ─── Device Authentication ──────────────────────────────────────────────────
# Before this, every endpoint trusted whatever device_id the request carried,
# and /api/v1/peers handed those ids to anyone. Now each enrolled device holds a
# random 256-bit secret, issued once at enrollment and stored here only as its
# SHA-256. The device sends it as "Authorization: Bearer <secret>"; the server
# works out who is calling from the secret alone and refuses any request that
# claims to be someone else.

def _hash_secret(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def issue_device_secret(device_id: str) -> str:
    """Create (or replace) a device's API secret and return it. Shown once."""
    secret = secrets.token_urlsafe(32)
    with get_db() as conn:
        conn.execute(
            "INSERT INTO device_secrets (device_id, secret_hash, created_at) "
            "VALUES (?, ?, ?) ON CONFLICT(device_id) DO UPDATE SET "
            "secret_hash = excluded.secret_hash, created_at = excluded.created_at, "
            "last_used = NULL",
            (device_id, _hash_secret(secret), time.time()),
        )
    return secret


def _device_for_secret(secret: str) -> str | None:
    if not secret or len(secret) > 200:
        return None
    with get_db() as conn:
        row = conn.execute(
            "SELECT d.device_id, d.last_used FROM device_secrets d "
            "JOIN enrollment_tokens e ON e.device_id = d.device_id AND e.status = 'used' "
            "WHERE d.secret_hash = ?",
            (_hash_secret(secret),),
        ).fetchone()
        if row and time.time() - (row["last_used"] or 0) > 300:
            conn.execute("UPDATE device_secrets SET last_used = ? WHERE device_id = ?",
                         (time.time(), row["device_id"]))
    return row["device_id"] if row else None


def _is_private_source(request: Request) -> bool:
    host = request.client.host if request.client else ""
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return False
    # RFC1918 (which includes the 10.100/10.200 VPN pools), IPv6 ULA,
    # link-local and loopback. CGNAT (100.64/10) is deliberately not included:
    # on a phone that is the carrier's network, not yours.
    if getattr(addr, "ipv4_mapped", None):
        addr = addr.ipv4_mapped
    return addr.is_loopback or any(addr in net for net in _LAN_NETS
                                   if net.version == addr.version)


_LAN_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16",
    "fc00::/7", "fe80::/10")]


_legacy_seen: dict[str, float] = {}


async def authenticate(request: Request) -> str | None:
    """FastAPI dependency: the device_id of the caller.

    Returns None only for a legacy (not yet re-enrolled) caller on a private
    address while security.allow_unauthenticated_lan is on. Endpoints treat
    None as "identity unknown" and skip the ownership checks for it.
    """
    header = request.headers.get("authorization", "")
    if header[:7].lower() == "bearer ":
        device_id = _device_for_secret(header[7:].strip())
        if device_id:
            return device_id
        _note_auth_failure(request)
        raise HTTPException(401, "Invalid or revoked device credentials",
                            headers={"WWW-Authenticate": "Bearer"})

    if (CONFIG.get("security", {}).get("allow_unauthenticated_lan", False)
            and _is_private_source(request)):
        host = request.client.host if request.client else "?"
        now = time.time()
        if now - _legacy_seen.get(host, 0) > 600:      # one line per host per 10 min
            _legacy_seen[host] = now
            log.warning(f"AUTH: unauthenticated legacy client at {host} "
                        f"({request.url.path}) — re-enroll it, then set "
                        f"security.allow_unauthenticated_lan: false")
        return None

    _note_auth_failure(request)
    raise HTTPException(401, "Authentication required",
                        headers={"WWW-Authenticate": "Bearer"})


async def require_device(caller: str | None = Depends(authenticate)) -> str:
    """Like authenticate, but legacy callers are refused (sensitive routes)."""
    if caller is None:
        raise HTTPException(401, "This endpoint requires device credentials — re-enroll this device")
    return caller


def _has_secret(device_id: str) -> bool:
    with get_db() as conn:
        return conn.execute("SELECT 1 FROM device_secrets WHERE device_id = ?",
                            (device_id,)).fetchone() is not None


def _require_self(caller: str | None, claimed: str) -> None:
    """Refuse a request that names a device other than the authenticated one.

    An unauthenticated (legacy) caller may still act for a device only while
    that device has no secret. Once a device holds one, nothing can speak for
    it without it — so each device is fully protected the moment it gets its
    secret, even with migration mode still on for the others.
    """
    if caller is not None:
        if caller != claimed:
            raise HTTPException(403, "device_id does not match the authenticated device")
    elif claimed and _has_secret(claimed):
        raise HTTPException(401, "This device has credentials — send them",
                            headers={"WWW-Authenticate": "Bearer"})


# Failed credentials are counted per source address; past the limit the
# address is refused outright for a while, so secrets cannot be guessed.
_auth_failures: dict[str, list[float]] = {}
_AUTH_FAIL_LIMIT, _AUTH_FAIL_WINDOW = 10, 600


def _note_auth_failure(request: Request) -> None:
    host = request.client.host if request.client else "?"
    now = time.time()
    with _rate_limits_lock:
        hits = [t for t in _auth_failures.get(host, []) if t > now - _AUTH_FAIL_WINDOW]
        hits.append(now)
        _auth_failures[host] = hits
    if len(hits) in (1, _AUTH_FAIL_LIMIT):
        log.warning(f"AUTH: rejected credentials from {host} ({request.url.path}, "
                    f"{len(hits)} in {_AUTH_FAIL_WINDOW // 60} min)")


def _auth_blocked(host: str) -> bool:
    now = time.time()
    with _rate_limits_lock:
        hits = [t for t in _auth_failures.get(host, []) if t > now - _AUTH_FAIL_WINDOW]
        if hits:
            _auth_failures[host] = hits
        else:
            _auth_failures.pop(host, None)
    return len(hits) >= _AUTH_FAIL_LIMIT


@app.middleware("http")
async def auth_lockout_middleware(request: Request, call_next):
    host = request.client.host if request.client else "unknown"
    if _auth_blocked(host):
        return JSONResponse(status_code=429,
                            content={"detail": "Too many failed authentication attempts"})
    return await call_next(request)


def _is_localhost(request: Request) -> bool:
    host = request.client.host if request.client else ""
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False

# ─── Pydantic Models ────────────────────────────────────────────────────────


class RegisterRequest(BaseModel):
    device_id: str
    device_type: str = Field(..., pattern="^(vault|client)$")
    public_key: str
    kem_algorithm: str = "ML-KEM-1024"
    ip_address: Optional[str] = None
    lan_ip: Optional[str] = None
    public_ip: Optional[str] = None
    wireguard_public_key: Optional[str] = None
    timestamp: str = ""
    # Phase 5B: IPv6 deterministic identity
    ipv6_token: Optional[str] = None
    ipv6_prefix: Optional[str] = None
    ipv6_token_addr: Optional[str] = None

class HeartbeatRequest(BaseModel):
    device_id: str
    ip_address: Optional[str] = None
    lan_ip: Optional[str] = None
    public_ip: Optional[str] = None
    timestamp: str = ""
    # Phase 4 M3: fresh NAT data every heartbeat
    stun_endpoint: Optional[str] = None
    nat_type: Optional[str] = None
    # Phase 5B: IPv6 deterministic identity
    ipv6_token: Optional[str] = None
    ipv6_prefix: Optional[str] = None
    ipv6_token_addr: Optional[str] = None

class HandshakeInitRequest(BaseModel):
    client_device_id: str
    target_device_id: str

class ClientEncapHandshakeRequest(BaseModel):
    """v0.5.0 — Client performs encapsulation and sends ciphertext."""
    client_device_id: str
    target_device_id: str
    ciphertext: str  # base64-encoded KEM ciphertext from client's encap_secret()
    kem_algorithm: str = "ML-KEM-1024"


class MeshHandshakeRequest(BaseModel):
    """v0.6.0 — Request a mesh tunnel between two clients."""
    initiator_device_id: str
    target_device_id: str
    initiator_wg_pubkey: str
    initiator_lan_ip: Optional[str] = None
    initiator_public_ip: Optional[str] = None
    initiator_wg_listen_port: int = 51821
    # Phase 1: multi-candidate NAT traversal
    initiator_candidates: Optional[str] = None  # JSON-encoded candidate list
    initiator_nat_type: Optional[str] = None


class MeshAcceptRequest(BaseModel):
    """v0.6.0 — Accept a pending mesh tunnel and provide WG info."""
    request_id: str
    acceptor_device_id: str
    acceptor_wg_pubkey: str
    acceptor_lan_ip: Optional[str] = None
    acceptor_public_ip: Optional[str] = None
    acceptor_wg_listen_port: int = 51821
    # Phase 1: multi-candidate NAT traversal
    acceptor_candidates: Optional[str] = None  # JSON-encoded candidate list
    acceptor_nat_type: Optional[str] = None

class PeerKEMRelayMessage(BaseModel):
    """v0.9.0 — Relay a KEM handshake message between two peers via the Lighthouse.
    The Lighthouse only sees opaque public keys and ciphertext — it cannot derive
    the shared secret. Used when peers can't reach each other directly (NAT, etc)."""
    sender_device_id: str
    target_device_id: str
    msg_type: str       # "kem_hello", "kem_ciphertext", or "kem_confirm"
    payload: str        # base64-encoded JSON (public_key, ciphertext, etc.)

class MeshUpdateCandidatesRequest(BaseModel):
    """Phase 4 M4 — Push fresh candidate data for an existing active tunnel."""
    device_id: str
    request_id: str
    candidates: str        # JSON-encoded candidate list
    nat_type: Optional[str] = None

class EnrollRequest(BaseModel):
    """Node enrollment request — validates a one-time token."""
    token: str
    hostname: str = ""

# ─── Helper ──────────────────────────────────────────────────────────────────


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _is_alive(last_seen: float) -> bool:
    return (time.time() - last_seen) < CONFIG.get("peer_timeout", 120)

def _construct_peer_ipv6(peer_id: str) -> str | None:
    """Phase 5B LH3: Construct a peer's full IPv6 address from its token + prefix.
    Returns the constructed address or None if token/prefix data is missing."""
    with get_db() as conn:
        row = conn.execute(
            "SELECT ipv6_token, ipv6_prefix, ipv6_token_addr FROM peers WHERE device_id = ?",
            (peer_id,),
        ).fetchone()

    if not row:
        return None

    # If we already have the full constructed address, return it directly
    if row["ipv6_token_addr"]:
        return row["ipv6_token_addr"]

    # Otherwise construct from prefix + token
    token = row["ipv6_token"]
    prefix = row["ipv6_prefix"]
    if not token or not prefix:
        return None

    # Combine: prefix (e.g. "2603:6000:9a01:bfe::") + token (e.g. "::c0de:1")
    # Strip the trailing :: from prefix and leading :: from token
    prefix_clean = prefix.rstrip(":")
    token_clean = token.lstrip(":")
    constructed = f"{prefix_clean}:{token_clean}" if token_clean else prefix_clean

    # Validate the constructed address
    try:
        import ipaddress
        addr = ipaddress.ip_address(constructed)
        if addr.is_global:
            log.debug(f"Constructed IPv6 for {peer_id}: {constructed}")
            return str(addr)
    except (ValueError, ImportError):
        pass

    return None

# ─── API Endpoints ───────────────────────────────────────────────────────────


@app.post("/api/v1/register")
async def register_device(req: RegisterRequest, caller: str | None = Depends(authenticate)):
    """Register a remote client device."""
    # The Vault registers over its UART link (_handle_vault_register), never
    # over HTTP. Accepting device_type="vault" here let anyone on the network
    # skip enrollment and plant a fake Vault whose public key clients would
    # then encapsulate against.
    if req.device_type != "client":
        raise HTTPException(403, "Only client devices register over HTTP")
    _require_self(caller, req.device_id)
    try:
        base64.b64decode(req.public_key)
    except Exception:
        raise HTTPException(400, "Invalid base64 public key")

    # Verify this device was enrolled via a valid token
    with get_db() as conn:
        enrolled = conn.execute(
            "SELECT node_name FROM enrollment_tokens WHERE device_id = ? AND status = 'used'",
            (req.device_id,),
        ).fetchone()

    if not enrolled:
        raise HTTPException(
            403,
            f"Device {req.device_id} is not enrolled. "
            f"Run 'python lighthouse.py add-node <n>' on the Lighthouse first."
        )

    # Check if this device already has a VPN address (and mesh address)
    # AND whether this is a re-registration (key change → genuine restart)
    with get_db() as conn:
        existing = conn.execute(
            "SELECT vpn_address, mesh_address, wireguard_pubkey FROM peers WHERE device_id = ?",
            (req.device_id,),
        ).fetchone()

    # Without credentials, nobody may swap an existing device's WireGuard key:
    # that is how a device would be hijacked, and the hijacked tunnel could
    # then claim the device's secret through /auth/claim.
    if (caller is None and existing is not None and existing["wireguard_pubkey"]
            and req.wireguard_public_key
            and existing["wireguard_pubkey"] != req.wireguard_public_key):
        log.warning(f"AUTH: refused unauthenticated WireGuard key change for {req.device_id}")
        raise HTTPException(403, "Changing this device's keys needs credentials — "
                                 "re-enroll it (lighthouse add-node <name> --reissue)")

    is_first_registration = existing is None
    wg_pubkey_changed = (
        existing is not None
        and existing["wireguard_pubkey"]
        and existing["wireguard_pubkey"] != req.wireguard_public_key
    )

    vpn_addr = existing["vpn_address"] if existing and existing["vpn_address"] else allocate_vpn_address()
    mesh_addr = existing["mesh_address"] if existing and existing["mesh_address"] else get_or_allocate_mesh_address(req.device_id)

    with get_db() as conn:
        conn.execute("""
            INSERT OR REPLACE INTO peers
            (device_id, device_type, public_key, kem_algorithm, ip_address,
             lan_ip, public_ip, wireguard_pubkey, vpn_address, mesh_address,
             ipv6_token, ipv6_prefix, ipv6_token_addr,
             registered_at, last_seen, status)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            req.device_id, req.device_type, req.public_key,
            req.kem_algorithm, req.ip_address, req.lan_ip, req.public_ip,
            req.wireguard_public_key,
            vpn_addr, mesh_addr,
            req.ipv6_token, req.ipv6_prefix, req.ipv6_token_addr,
            _now_iso(), time.time(), "online",
        ))

    log.info(f"Registered client: {req.device_id} → VPN {vpn_addr} (public: {req.public_ip or 'unknown'}"
             f", ipv6_token: {req.ipv6_token or 'none'})")

    # Only clear mesh tunnels when this is a genuine fresh start:
    #   - first time we've ever seen this device, OR
    #   - the WireGuard pubkey changed (which means the client lost its keys
    #     and any previous mesh PSKs are useless)
    # A simple re-register from a still-running client (heartbeat hiccup,
    # network blip, reconnect loop) preserves all active mesh tunnels.
    # Pending tunnels are always safe to clear since they haven't been
    # accepted by the other side yet.
    try:
        with get_db() as conn:
            # Always clear pending — they're stuck and the client will re-request if needed
            pending_cleared = conn.execute(
                "DELETE FROM mesh_tunnels WHERE (initiator_id = ? OR target_id = ?) "
                "AND status = 'pending'",
                (req.device_id, req.device_id),
            ).rowcount

            # Only clear ACTIVE tunnels when key changed or first registration
            active_cleared = 0
            if is_first_registration or wg_pubkey_changed:
                active_cleared = conn.execute(
                    "DELETE FROM mesh_tunnels WHERE (initiator_id = ? OR target_id = ?) "
                    "AND status = 'active'",
                    (req.device_id, req.device_id),
                ).rowcount

            if pending_cleared > 0 or active_cleared > 0:
                reason = "first registration" if is_first_registration else (
                    "WG pubkey changed (genuine restart)" if wg_pubkey_changed else "pending only"
                )
                log.info(
                    f"Cleared {pending_cleared} pending + {active_cleared} active mesh tunnel(s) "
                    f"for {req.device_id} ({reason})"
                )
    except Exception as e:
        log.warning(f"Mesh tunnel cleanup failed: {e}")

    wg_pub = Path(CONFIG["wireguard"]["key_dir"]) / "server_public.key"
    server_pubkey = wg_pub.read_text().strip() if wg_pub.exists() else "NOT_GENERATED"

    # Include local endpoint info so client knows both options
    local_url = CONFIG.get("local_server_url", "")
    local_wg_endpoint = ""
    if local_url:
        local_host = local_url.split("://")[1].split(":")[0]
        local_wg_endpoint = f"{local_host}:{CONFIG['wireguard']['listen_port']}"

    # Notify all other online peers that this device just came online
    # so they can immediately initiate mesh tunnels with it
    try:
        _notify_peers_of_mesh_event(req.device_id, "peer_online")
    except Exception as e:
        log.debug(f"Mesh notification failed: {e}")

    return {
        "status": "registered",
        "device_id": req.device_id,
        "vpn_address": vpn_addr,
        "mesh_address": mesh_addr,
        "server_public_key": server_pubkey,
        "server_endpoint": f"{CONFIG['server_url'].split('://')[1].split(':')[0]}:{CONFIG['wireguard']['listen_port']}",
        "local_endpoint": local_wg_endpoint,
        "server_vpn_address": CONFIG["wireguard"].get("server_address", "10.100.0.1/24").split("/")[0],
        "dns": CONFIG["wireguard"].get("dns", []),
        "discovery": CONFIG.get("discovery", {}),
        "lighthouse_restarted": (time.time() - _lighthouse_start_time) < 180,
        "wstunnel_enabled": CONFIG.get("wstunnel", {}).get("enabled", False),
        "wstunnel_port": CONFIG.get("wstunnel", {}).get("listen_port", 443),
    }

def _wg_peer_for_ip(ip: str) -> str | None:
    """The WireGuard public key that owns `ip` on the server interface, read
    from the kernel. None if it can't be determined (fail closed)."""
    iface = CONFIG["wireguard"]["interface"]
    for cmd in (["wg", "show", iface, "allowed-ips"],
                ["sudo", "-n", "wg", "show", iface, "allowed-ips"]):
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            continue
        if out.returncode != 0:
            continue
        addr = ipaddress.ip_address(ip)
        for line in out.stdout.splitlines():
            parts = line.split()
            if len(parts) < 2:
                continue
            for net in parts[1:]:
                try:
                    if addr in ipaddress.ip_network(net, strict=False) and \
                            ipaddress.ip_network(net, strict=False).prefixlen == addr.max_prefixlen:
                        return parts[0]
                except ValueError:
                    pass
        return None
    return None


@app.post("/api/v1/auth/claim")
async def claim_device_secret(request: Request):
    """Give an already-enrolled device its secret without re-enrolling it.

    Proof of identity is WireGuard itself: the call must arrive *through the
    tunnel*, from the device's own VPN address, and the kernel must confirm
    that address belongs to the WireGuard key on record for that device. A
    packet can only come from that address inside the tunnel if it was sealed
    with that device's WireGuard private key, and a TCP connection can't be
    completed by someone merely forging the address on the LAN — the replies
    go down the tunnel to the real device.

    One-shot: a device that already has a secret can't claim again (that
    takes add-node --reissue), so a later impostor gains nothing.
    """
    src = request.client.host if request.client else ""
    try:
        pool = ipaddress.ip_network(CONFIG["wireguard"]["address_pool"], strict=False)
        in_tunnel = ipaddress.ip_address(src) in pool
    except ValueError:
        in_tunnel = False
    if not in_tunnel:
        raise HTTPException(403, "Claim only works through the VPN tunnel")

    with get_db() as conn:
        peer = conn.execute(
            "SELECT p.device_id, p.wireguard_pubkey FROM peers p "
            "JOIN enrollment_tokens e ON e.device_id = p.device_id AND e.status = 'used' "
            "WHERE p.device_type = 'client' AND p.vpn_address = ?", (src,),
        ).fetchone()
    if not peer or not peer["wireguard_pubkey"]:
        raise HTTPException(404, "No enrolled device at this VPN address")
    if _has_secret(peer["device_id"]):
        raise HTTPException(409, "This device already has credentials")

    live_key = _wg_peer_for_ip(src)
    if not live_key or live_key != peer["wireguard_pubkey"]:
        log.warning(f"AUTH: claim from {src} refused — WireGuard key does not match "
                    f"{peer['device_id']} (or wg could not be read)")
        raise HTTPException(403, "WireGuard identity does not match this device")

    secret = issue_device_secret(peer["device_id"])
    log.info(f"AUTH: {peer['device_id']} claimed its device secret through the tunnel ({src})")
    return {"device_id": peer["device_id"], "device_secret": secret}


@app.post("/api/v1/enroll")
async def enroll_node(req: EnrollRequest, request: Request):
    """
    Validate a one-time enrollment token and return the node's identity.
    Called once during first-time setup on a new device.
    Token must be used within 15 minutes of creation.
    """
    with get_db() as conn:
        row = conn.execute(
            "SELECT * FROM enrollment_tokens WHERE token = ?", (req.token,)
        ).fetchone()

    if not row:
        raise HTTPException(403, "Invalid enrollment token")

    if row["status"] != "pending":
        # Don't tell an unknown caller which node used it, or when
        raise HTTPException(409, "Enrollment token has already been used")

    # Check expiry
    if time.time() > row["expires_at"]:
        with get_db() as conn:
            conn.execute(
                "UPDATE enrollment_tokens SET status = 'expired' WHERE token = ?",
                (req.token,),
            )
        raise HTTPException(
            410,
            f"Token expired. Generate a new one with: "
            f"python lighthouse.py add-node {row['node_name']}"
        )

    # Generate a deterministic device_id from the node name
    node_name = row["node_name"]
    device_id = hashlib.sha256(f"cobra-{node_name}".encode()).hexdigest()[:16]

    # Mark token as used. Claim it atomically so two racing requests with the
    # same token can't both enroll. Any older token for this node (a re-issue)
    # is retired, and the device gets a fresh API secret either way.
    with get_db() as conn:
        claimed = conn.execute(
            "UPDATE enrollment_tokens SET status = 'used', device_id = ?, "
            "used_at = ?, used_by_ip = ? WHERE token = ? AND status = 'pending'",
            (device_id, _now_iso(), request.client.host if request.client else "",
             req.token),
        ).rowcount
        if claimed:
            conn.execute(
                "UPDATE enrollment_tokens SET status = 'superseded' "
                "WHERE node_name = ? AND status = 'used' AND token != ?",
                (node_name, req.token),
            )
    if not claimed:
        raise HTTPException(409, "Enrollment token has already been used")
    device_secret = issue_device_secret(device_id)

    # Get the cert fingerprint so the client can pin it
    tls_cfg = CONFIG.get("tls", {})
    fingerprint = tls_cfg.get("cert_fingerprint", "")
    if not fingerprint:
        cert_path = tls_cfg.get("cert_file", "")
        if cert_path and Path(cert_path).exists():
            fingerprint = get_cert_fingerprint(cert_path)

    log.info(f"Node enrolled: {node_name} -> device_id {device_id}")

    return {
        "status": "enrolled",
        "device_id": device_id,
        # Shown exactly once. The client sends it as "Authorization: Bearer ..."
        # on every later call; the Lighthouse keeps only its hash.
        "device_secret": device_secret,
        "node_name": node_name,
        "cert_fingerprint": fingerprint,
        "lighthouse_public": CONFIG.get("server_url", ""),
        "lighthouse_local": CONFIG.get("local_server_url", ""),
    }

@app.post("/api/v1/heartbeat")
async def heartbeat(req: HeartbeatRequest, caller: str | None = Depends(authenticate)):
    _require_self(caller, req.device_id)
    # Perform database updates and queries first
    with get_db() as conn:
        result = conn.execute(
            "UPDATE peers SET last_seen = ?, ip_address = ?, lan_ip = COALESCE(?, lan_ip), "
            "public_ip = COALESCE(?, public_ip), "
            "stun_endpoint = COALESCE(?, stun_endpoint), "
            "nat_type = COALESCE(?, nat_type), "
            "ipv6_token = COALESCE(?, ipv6_token), "
            "ipv6_prefix = COALESCE(?, ipv6_prefix), "
            "ipv6_token_addr = COALESCE(?, ipv6_token_addr), "
            "status = 'online' WHERE device_id = ?",
            (time.time(), req.ip_address, req.lan_ip, req.public_ip,
             req.stun_endpoint, req.nat_type,
             req.ipv6_token, req.ipv6_prefix, req.ipv6_token_addr,
             req.device_id),
        )
        if result.rowcount == 0:
            raise HTTPException(404, "Device not registered")

        # Fetch this device's persistent mesh address to return to the client
        peer_row = conn.execute(
            "SELECT mesh_address FROM peers WHERE device_id = ?",
            (req.device_id,),
        ).fetchone()
        device_mesh_address = peer_row["mesh_address"] if peer_row and peer_row["mesh_address"] else ""

        # Check for pending mesh tunnel requests targeting this device
        pending_mesh = conn.execute(
            "SELECT COUNT(*) FROM mesh_tunnels WHERE target_id = ? AND status = 'pending'",
            (req.device_id,)
        ).fetchone()[0]

        # Check if any mesh peer has pushed fresh candidates since our last heartbeat
        # This tells the client "your peer moved networks, re-punch NOW"
        peer_candidates_updated = False
        active_tunnels = conn.execute(
            "SELECT request_id, initiator_id, target_id, "
            "initiator_candidates, target_candidates FROM mesh_tunnels "
            "WHERE status = 'active' AND (initiator_id = ? OR target_id = ?)",
            (req.device_id, req.device_id),
        ).fetchall()

        for tunnel in active_tunnels:
            # Check if the OTHER peer's candidates were updated recently
            # We piggyback on the candidates_updated_at column if it exists,
            # otherwise we use a simple in-memory tracker
            peer_side = "target" if tunnel["initiator_id"] == req.device_id else "initiator"
            tunnel_key = f"{tunnel['request_id']}:{peer_side}"
            last_known = _candidate_versions.get(tunnel_key, "")
            current = tunnel[f"{peer_side}_candidates"] or ""
            if current and current != last_known:
                _candidate_versions[tunnel_key] = current
                if last_known:
                    # Compare endpoint sets, not raw JSON — avoids false positives
                    # from STUN port churn, candidate reordering, or timestamp diffs
                    try:
                        old_eps = {c.get("endpoint") for c in json.loads(last_known) if c.get("endpoint")}
                        new_eps = {c.get("endpoint") for c in json.loads(current) if c.get("endpoint")}
                        if new_eps != old_eps:
                            peer_candidates_updated = True
                    except (json.JSONDecodeError, TypeError):
                        peer_candidates_updated = True

    # DEDENTED: The 'with' block is closed, and the database lock is released.
    # Now it is safe to call cleanup functions that open their own connections.
    try:
        _cleanup_stale_mesh_tunnels()
        _kem_relay_cleanup()
        _rate_limit_cleanup()
        _mesh_notifications_cleanup()
    except Exception as e:
        log.error(f"Heartbeat cleanup failed: {e}")
        pass

    # Fetch any pending mesh notifications (e.g., "a new peer just came online")
    mesh_events = _fetch_mesh_notifications(req.device_id)

    # Signal clients that the Lighthouse recently restarted so they know to
    # aggressively rebuild mesh state. 3-minute window matches the grace period
    # in _cleanup_stale_mesh_tunnels.
    lighthouse_restarted = (time.time() - _lighthouse_start_time) < 180

    return {
        "status": "ok",
        "your_mesh_ip": device_mesh_address,
        "pending_mesh_requests": pending_mesh,
        "peer_candidates_updated": peer_candidates_updated,
        "mesh_events": [{"event": e["event"], "device_id": e["device_id"]} for e in mesh_events],
        "lighthouse_restarted": lighthouse_restarted,
    }

@app.get("/api/v1/peers")
async def list_peers(caller: str | None = Depends(authenticate)):
    with get_db() as conn:
        rows = conn.execute("""
            SELECT p.*, e.node_name AS hostname
            FROM peers p
            LEFT JOIN enrollment_tokens e
                   ON e.device_id = p.device_id AND e.status = 'used'
        """).fetchall()

    peers = []
    for row in rows:
        status = "online" if _is_alive(row["last_seen"] or 0) else "offline"
        peers.append({
            "device_id": row["device_id"],
            "device_type": row["device_type"],
            "hostname": row["hostname"] or "",
            "vpn_address": row["vpn_address"],
            "status": status,
            "kem_algorithm": row["kem_algorithm"],
        })
    return {"peers": peers, "count": len(peers)}

@app.get("/api/v1/discovery/config")
async def discovery_config(caller: str | None = Depends(authenticate)):
    """Return discovery settings and online peer info for LAN discovery."""
    disc = CONFIG.get("discovery", {})
    local_url = CONFIG.get("local_server_url", "")

    with get_db() as conn:
        rows = conn.execute(
            "SELECT device_id, device_type, vpn_address, lan_ip, ip_address, wireguard_pubkey "
            "FROM peers WHERE last_seen > ?",
            (time.time() - CONFIG.get("peer_timeout", 120),)
        ).fetchall()

    peers = []
    for row in rows:
        peers.append({
            "device_id": row["device_id"],
            "device_type": row["device_type"],
            "vpn_address": row["vpn_address"],
            "lan_ip": row["lan_ip"],
            "ip_address": row["ip_address"],
        })

    local_host = ""
    if local_url:
        local_host = local_url.split("://")[1].split(":")[0]

    return {
        "discovery_enabled": disc.get("enabled", False),
        "broadcast_port": disc.get("broadcast_port", 5391),
        "broadcast_interval": disc.get("broadcast_interval", 30),
        "server_lan_ip": local_host,
        "server_wg_port": CONFIG["wireguard"]["listen_port"],
        "online_peers": peers,
    }

@app.get("/api/v1/vault/public-key")
async def get_vault_public_key(caller: str | None = Depends(authenticate)):
    """
    Return the Vault's ML-KEM-1024 public key so clients can perform
    encapsulation locally. The Lighthouse never sees the shared secret.
    """
    with get_db() as conn:
        vault = conn.execute(
            "SELECT device_id, public_key, kem_algorithm, last_seen "
            "FROM peers WHERE device_type = 'vault'"
        ).fetchone()

    if not vault:
        raise HTTPException(404, "No vault registered")
    if not _is_alive(vault["last_seen"] or 0):
        raise HTTPException(503, "Vault is offline")

    return {
        "device_id": vault["device_id"],
        "public_key": vault["public_key"],
        "kem_algorithm": vault["kem_algorithm"] or CONFIG["pqc"]["algorithm"],
    }


@app.post("/api/v1/handshake/client-encap")
async def client_encap_handshake(req: ClientEncapHandshakeRequest,
                                 caller: str | None = Depends(authenticate)):
    """
    v0.5.0 — Client-side encapsulation handshake.

    Idempotent: if the peer already has a PSK in the database, return it
    without triggering a new Vault KEM cycle. Doing a fresh KEM here would
    cause `wg set preshared-key` to run on a live peer and invalidate any
    active flows (e.g. SSH). Real PSK rotation is handled on schedule by
    key_rotation_thread.
    """
    _require_self(caller, req.client_device_id)
    with get_db() as conn:
        client = conn.execute(
            "SELECT * FROM peers WHERE device_id = ?", (req.client_device_id,)
        ).fetchone()
        vault = conn.execute(
            "SELECT * FROM peers WHERE device_id = ?", (req.target_device_id,)
        ).fetchone()

    if not client:
        raise HTTPException(404, "Client not registered")
    if not vault:
        raise HTTPException(404, "Vault not registered")
    if vault["device_type"] != "vault":
        raise HTTPException(400, "Target must be a vault")

    wg = CONFIG["wireguard"]
    wg_pub = Path(wg["key_dir"]) / "server_public.key"
    server_pubkey = wg_pub.read_text().strip() if wg_pub.exists() else ""

    def _response(psk_value: str, req_id: str) -> dict:
        return {
            "request_id": req_id,
            "status": "complete",
            "quantum_psk": psk_value,
            "vpn_address": client["vpn_address"],
            "server_public_key": server_pubkey,
            "server_endpoint": f"{CONFIG['server_url'].split('://')[1].split(':')[0]}:{wg['listen_port']}",
            "dns": wg.get("dns", []),
            "allowed_ips": "0.0.0.0/0, ::/0" if wg.get("exit_node") else client["vpn_address"] + "/32",
        }

    # Fast path: reuse stored PSK if one exists. Avoids a `wg set preshared-key`
    # on a live peer, which would kill active SSH/data flows.
    existing_psk = client["wg_psk"] if "wg_psk" in client.keys() else None
    if existing_psk:
        request_id = uuid.uuid4().hex[:12]
        log.info(
            f"Reusing existing PSK for {req.client_device_id} "
            f"(skipping Vault KEM to preserve active tunnels)"
        )
        with get_db() as conn:
            conn.execute("""
                INSERT INTO handshakes
                (request_id, client_device_id, vault_device_id, status, quantum_psk, created_at, completed_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (request_id, req.client_device_id, req.target_device_id,
                  "complete", existing_psk, _now_iso(), _now_iso()))
        return _response(existing_psk, request_id)

    # New peer — proceed with full Vault KEM
    if not _is_alive(vault["last_seen"] or 0):
        raise HTTPException(503, "Vault is offline")

    request_id = uuid.uuid4().hex[:12]

    with get_db() as conn:
        conn.execute("""
            INSERT INTO handshakes
            (request_id, client_device_id, vault_device_id, status, created_at)
            VALUES (?, ?, ?, ?, ?)
        """, (request_id, req.client_device_id, req.target_device_id,
              "forwarding", _now_iso()))

    client_wg_pubkey = client["wireguard_pubkey"] or ""
    info_string = f"cobratail-wg-psk-v1|{client_wg_pubkey}|{request_id}"
    send_to_vault("kem_request", {
        "request_id": request_id,
        "client_id": req.client_device_id,
        "hkdf_info": info_string,
        "ciphertext": req.ciphertext,
    })

    psk = _wait_for_vault_psk(request_id, timeout=30.0)

    if not psk:
        raise HTTPException(504, "Vault did not respond with decapsulated secret in time")

    if client["wireguard_pubkey"] and client["vpn_address"]:
        try:
            add_wireguard_peer(client["wireguard_pubkey"], client["vpn_address"], psk)
        except Exception as e:
            log.error(f"Failed to add WG peer: {e}")

    with get_db() as conn:
        conn.execute("""
            UPDATE handshakes SET status = ?, quantum_psk = ?, completed_at = ?
            WHERE request_id = ?
        """, ("complete", psk, _now_iso(), request_id))

    log.info(f"Client-encap handshake complete: {req.client_device_id} → {req.target_device_id}")
    return _response(psk, request_id)

@app.post("/api/v1/handshake/initiate")
async def initiate_handshake(req: HandshakeInitRequest,
                             caller: str | None = Depends(authenticate)):
    """
    Client requests a KEM handshake with the Vault.
    Lighthouse encapsulates against Vault's public key, derives the PSK via
    HKDF (binding it to the client's WG pubkey + request_id), sends the
    ciphertext + same HKDF info to the Vault over UART so the Vault re-derives
    the identical PSK, and returns the PSK to the client over TLS.
    """
    _require_self(caller, req.client_device_id)
    with get_db() as conn:
        client = conn.execute(
            "SELECT * FROM peers WHERE device_id = ?", (req.client_device_id,)
        ).fetchone()
        vault = conn.execute(
            "SELECT * FROM peers WHERE device_id = ?", (req.target_device_id,)
        ).fetchone()

    if not client:
        raise HTTPException(404, "Client not registered")
    if not vault:
        raise HTTPException(404, "Vault not registered")
    if vault["device_type"] != "vault":
        raise HTTPException(400, "Target must be a vault")
    if not _is_alive(vault["last_seen"] or 0):
        raise HTTPException(503, "Vault is offline")
    if oqs is None:
        raise HTTPException(500, "liboqs not available")

    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from cryptography.hazmat.primitives import hashes

    vault_public_key = base64.b64decode(vault["public_key"])
    kem = oqs.KeyEncapsulation(CONFIG["pqc"]["algorithm"])
    ciphertext, shared_secret = kem.encap_secret(vault_public_key)

    request_id = uuid.uuid4().hex[:12]

    # Derive the PSK via HKDF, binding it to the client's WG pubkey and the
    # request_id. The Vault re-derives the same PSK from the same shared
    # secret using the same info string we send below.
    client_wg_pubkey = client["wireguard_pubkey"] or ""
    info_string = f"cobratail-wg-psk-v1|{client_wg_pubkey}|{request_id}"
    psk_bytes = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=info_string.encode(),
    ).derive(shared_secret)
    psk = base64.b64encode(psk_bytes).decode()

    with get_db() as conn:
        conn.execute("""
            INSERT INTO handshakes
            (request_id, client_device_id, vault_device_id, status, quantum_psk, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (request_id, req.client_device_id, req.target_device_id,
              "encapsulated", psk, _now_iso()))

    # Send ciphertext + HKDF info to Vault over UART for decapsulation
    send_to_vault("kem_request", {
        "request_id": request_id,
        "client_id": req.client_device_id,
        "hkdf_info": info_string,
        "ciphertext": base64.b64encode(ciphertext).decode(),
    })

    # If client provided a WG pubkey, add them as a WireGuard peer
    if client["wireguard_pubkey"] and client["vpn_address"]:
        try:
            add_wireguard_peer(client["wireguard_pubkey"], client["vpn_address"], psk)
        except Exception as e:
            log.error(f"Failed to add WG peer: {e}")

    log.info(f"Handshake initiated: {req.client_device_id} → {req.target_device_id} [HKDF-bound]")

    wg = CONFIG["wireguard"]
    wg_pub = Path(wg["key_dir"]) / "server_public.key"
    server_pubkey = wg_pub.read_text().strip() if wg_pub.exists() else ""

    return {
        "request_id": request_id,
        "status": "encapsulated",
        "quantum_psk": psk,
        "vpn_address": client["vpn_address"],
        "server_public_key": server_pubkey,
        "server_endpoint": f"{CONFIG['server_url'].split('://')[1].split(':')[0]}:{wg['listen_port']}",
        "dns": wg.get("dns", []),
        "allowed_ips": "0.0.0.0/0, ::/0" if wg.get("exit_node") else client["vpn_address"] + "/32",
    }


@app.get("/api/v1/handshake/status/{request_id}")
async def handshake_status(request_id: str, caller: str | None = Depends(authenticate)):
    with get_db() as conn:
        row = conn.execute(
            "SELECT * FROM handshakes WHERE request_id = ?", (request_id,)
        ).fetchone()
    if not row:
        raise HTTPException(404, "Handshake not found")
    result = dict(row)
    # The PSK goes only to the device the handshake was for. An unauthenticated
    # legacy caller gets the status but never the key.
    if caller is None or caller != row["client_device_id"]:
        if caller is not None:
            raise HTTPException(404, "Handshake not found")
        result.pop("quantum_psk", None)
    return result


@app.get("/api/v1/health")
async def health():
    with get_db() as conn:
        total = conn.execute("SELECT COUNT(*) FROM peers").fetchone()[0]
        online = conn.execute(
            "SELECT COUNT(*) FROM peers WHERE last_seen > ?",
            (time.time() - CONFIG.get("peer_timeout", 120),)
        ).fetchone()[0]

    tls_cfg = CONFIG.get("tls", {})
    tls_enabled = tls_cfg.get("enabled", False)
    fingerprint = tls_cfg.get("cert_fingerprint", "")

    return {
        "status": "operational",
        "timestamp": _now_iso(),
        "peers_total": total,
        "peers_online": online,
        "vault_uart": "connected" if vault_uart else "disconnected",
        "wireguard": CONFIG["wireguard"]["interface"],
        "tls_enabled": tls_enabled,
        "cert_fingerprint": fingerprint if tls_enabled else "",
    }

@app.get("/api/v1/tls/fingerprint")
async def tls_fingerprint():
    """Return the TLS certificate fingerprint for client pinning."""
    tls_cfg = CONFIG.get("tls", {})
    if not tls_cfg.get("enabled"):
        raise HTTPException(404, "TLS not enabled")

    fingerprint = tls_cfg.get("cert_fingerprint", "")
    cert_path = tls_cfg.get("cert_file", "")

    if not fingerprint and Path(cert_path).exists():
        fingerprint = get_cert_fingerprint(cert_path)

    return {
        "fingerprint": fingerprint,
        "algorithm": "SHA-256",
        "usage": "Pass to client with: --cert-fingerprint <fingerprint>",
    }

@app.get("/api/v1/rotation/status")
async def rotation_status(caller: str | None = Depends(authenticate)):
    """Check key rotation configuration and last rotation info."""
    rotation_hours = CONFIG["pqc"].get("key_rotation_hours", 0)

    with get_db() as conn:
        clients = conn.execute(
            "SELECT COUNT(*) FROM peers WHERE device_type = 'client' "
            "AND wireguard_pubkey IS NOT NULL AND wireguard_pubkey != '' "
            "AND wireguard_pubkey != 'GENERATE_ME'"
        ).fetchone()[0]
        vault = conn.execute(
            "SELECT device_id, last_seen FROM peers WHERE device_type = 'vault'"
        ).fetchone()

    return {
        "rotation_enabled": rotation_hours > 0,
        "rotation_interval_hours": rotation_hours,
        "eligible_clients": clients,
        "vault_status": "online" if vault and _is_alive(vault["last_seen"] or 0) else "offline",
        "pqc_algorithm": CONFIG["pqc"]["algorithm"],
    }


@app.post("/api/v1/rotation/trigger")
async def trigger_rotation(request: Request):
    """Manually trigger a key rotation cycle. Only from the Lighthouse itself."""
    if not _is_localhost(request):
        raise HTTPException(403, "Key rotation can only be triggered on the Lighthouse host")
    if oqs is None:
        raise HTTPException(500, "liboqs not available")

    # Run rotation in background to avoid blocking the API
    def _do_rotation():
        request_vault_rekeygen()
        time.sleep(30)
        rotate_all_peers()

    t = threading.Thread(target=_do_rotation, daemon=True)
    t.start()

    return {"status": "rotation_triggered", "message": "Rotation cycle started in background"}

def _verify_same_lan(initiator_public_ip: str, target_public_ip: str,
                     initiator_lan_ip: str, target_lan_ip: str) -> bool:
    """
    Verify two peers are genuinely on the same LAN.
    Subnet match alone is not enough — 192.168.1.0/24 is used by nearly every
    consumer router. Two peers on different WiFi networks (e.g. home vs cafe)
    will both report 192.168.1.x but can't reach each other.
    Requires BOTH: same /24 subnet AND same public IP.
    """
    if not initiator_lan_ip or not target_lan_ip:
        return False
    init_prefix = ".".join(initiator_lan_ip.split(".")[:3])
    tgt_prefix = ".".join(target_lan_ip.split(".")[:3])
    if init_prefix != tgt_prefix:
        return False
    # Subnet matches — now verify they share the same public IP
    if not initiator_public_ip or not target_public_ip:
        # Can't confirm — don't assume same LAN
        return False
    if initiator_public_ip != target_public_ip:
        log.info(f"  LAN subnet match ({init_prefix}.x) but different public IPs "
                 f"({initiator_public_ip} vs {target_public_ip}) — NOT same LAN")
        return False
    return True


def _select_best_endpoint(candidates_json: str | None, fallback_endpoint: str,
                          same_lan: bool = False) -> str:
    """
    Pick the best single endpoint from a JSON candidate list.
    Priority: ipv6_token > IPv6 > UPnP > STUN full_cone/restricted > any STUN > public > LAN > VPN-routed > fallback.
    When same_lan is True, LAN candidates are promoted above non-token IPv6
    because LAN IPs are stable while SLAAC privacy addresses rotate.
    """
    if not candidates_json:
        return fallback_endpoint

    try:
        candidates = json.loads(candidates_json) if isinstance(candidates_json, str) else candidates_json
    except (json.JSONDecodeError, TypeError):
        return fallback_endpoint

    if not candidates:
        return fallback_endpoint

    # Sort by priority field
    candidates.sort(key=lambda c: c.get("priority", 999))

    # 0. IPv6 token candidate (Phase 5B — deterministic, highest priority always)
    for c in candidates:
        if c.get("type") == "ipv6_token":
            log.info(f"  Best endpoint: IPv6 token {c['endpoint']} (deterministic, no NAT)")
            return c["endpoint"]

    # 0.5. Same-LAN shortcut: if both peers share a subnet, prefer LAN
    # over non-token IPv6 because SLAAC privacy addresses rotate
    if same_lan:
        for c in candidates:
            if c.get("type") == "lan":
                log.info(f"  Best endpoint: LAN {c['endpoint']} (same subnet, stable)")
                return c["endpoint"]

    # 1. IPv6 candidate (Phase 3 — no NAT involved, direct connection)
    for c in candidates:
        if c.get("type") == "ipv6":
            log.info(f"  Best endpoint: IPv6 {c['endpoint']} (no NAT)")
            return c["endpoint"]

    # 2. UPnP candidate (guaranteed open port — highest IPv4 priority)
    for c in candidates:
        if c.get("type") == "upnp":
            log.info(f"  Best endpoint: UPnP {c['endpoint']}")
            return c["endpoint"]

    # 3. STUN candidate with easy NAT type
    for c in candidates:
        if c.get("type") == "stun" and c.get("nat_type") in ("full_cone", "restricted"):
            log.info(f"  Best endpoint: STUN {c['endpoint']} (NAT: {c['nat_type']})")
            return c["endpoint"]

    # 4. Any STUN candidate
    for c in candidates:
        if c.get("type") == "stun":
            log.info(f"  Best endpoint: STUN {c['endpoint']}")
            return c["endpoint"]

    # 5. Raw public IP candidate
    for c in candidates:
        if c.get("type") == "public":
            log.info(f"  Best endpoint: public {c['endpoint']}")
            return c["endpoint"]

    # 6. LAN candidate
    for c in candidates:
        if c.get("type") == "lan":
            log.info(f"  Best endpoint: LAN {c['endpoint']}")
            return c["endpoint"]

    # 7. VPN-routed candidate (through Lighthouse tunnel — guaranteed to work)
    for c in candidates:
        if c.get("type") == "vpn_routed":
            log.info(f"  Best endpoint: VPN-routed {c['endpoint']} (via Lighthouse tunnel)")
            return c["endpoint"]

    # 8. Fallback
    log.info(f"  Best endpoint: fallback {fallback_endpoint}")
    return fallback_endpoint

def _compute_nat_pairing(
    initiator_nat_type: str | None,
    target_nat_type: str | None,
    initiator_candidates_json: str | None,
    target_candidates_json: str | None,
    initiator_public_ip: str = "",
    target_public_ip: str = "",
) -> dict:
    """
    Phase 2 B7: Smart NAT pairing logic.
    Considers BOTH peers' NAT types together to pick optimal endpoints
    and estimate connection confidence.

    Returns:
        {
            "initiator_endpoint": str,
            "target_endpoint": str,
            "confidence": "high" | "medium" | "low",
            "strategy": str,  # human-readable description
        }
    """
    def _parse_candidates(cj):
        if not cj:
            return []
        try:
            return json.loads(cj) if isinstance(cj, str) else cj
        except (json.JSONDecodeError, TypeError):
            return []

    init_candidates = _parse_candidates(initiator_candidates_json)
    tgt_candidates = _parse_candidates(target_candidates_json)

    init_nat = (initiator_nat_type or "unknown").lower()
    tgt_nat = (target_nat_type or "unknown").lower()

    # Helper: extract candidates by type
    def _by_type(candidates, ctype):
        return [c for c in candidates if c.get("type") == ctype]

    def _best_of_type(candidates, ctype):
        matches = _by_type(candidates, ctype)
        if matches:
            matches.sort(key=lambda c: c.get("priority", 999))
            return matches[0].get("endpoint", "")
        return ""

    # ── B7d: LAN subnet match ──────────────────────────────────────────
    init_lan = _by_type(init_candidates, "lan")
    tgt_lan = _by_type(tgt_candidates, "lan")
    if init_lan and tgt_lan:
        init_lan_ip = init_lan[0]["endpoint"].split(":")[0]
        tgt_lan_ip = tgt_lan[0]["endpoint"].split(":")[0]
        if _verify_same_lan(initiator_public_ip, target_public_ip,
                            init_lan_ip, tgt_lan_ip):
            init_prefix = ".".join(init_lan_ip.split(".")[:3])
            log.info(f"  NAT pairing: SAME LAN ({init_prefix}.x) — direct connection")
            return {
                "initiator_endpoint": init_lan[0]["endpoint"],
                "target_endpoint": tgt_lan[0]["endpoint"],
                "confidence": "high",
                "strategy": "same_lan",
            }

    # ── V1.5: Token IPv6 match (Phase 5B) ────────────────────────────
    #    When both peers have deterministic IPv6 tokens, this is highest
    #    priority after same_lan — predictable addresses, no NAT at all.
    init_token_ipv6 = _best_of_type(init_candidates, "ipv6_token")
    tgt_token_ipv6 = _best_of_type(tgt_candidates, "ipv6_token")
    if init_token_ipv6 and tgt_token_ipv6:
        log.info(f"  NAT pairing: Both have token IPv6 — deterministic direct connection")
        return {
            "initiator_endpoint": init_token_ipv6,
            "target_endpoint": tgt_token_ipv6,
            "confidence": "high",
            "strategy": "token_ipv6",
        }

    # ── V2: IPv6 match (Phase 3) ──────────────────────────────────────
    #    When both peers have public IPv6, no NAT is involved at all.
    #    This is the cleanest possible connection — direct, no hole punching.
    init_ipv6 = _best_of_type(init_candidates, "ipv6")
    tgt_ipv6 = _best_of_type(tgt_candidates, "ipv6")
    if init_ipv6 and tgt_ipv6:
        log.info(f"  NAT pairing: Both have IPv6 — direct connection, no NAT")
        return {
            "initiator_endpoint": init_ipv6,
            "target_endpoint": tgt_ipv6,
            "confidence": "high",
            "strategy": "both_ipv6",
        }

    # ── Check for UPnP candidates (Phase 2 U5) ────────────────────────
    init_upnp = _best_of_type(init_candidates, "upnp")
    tgt_upnp = _best_of_type(tgt_candidates, "upnp")

    # If either side has UPnP, it's a guaranteed open port
    if init_upnp and tgt_upnp:
        log.info(f"  NAT pairing: Both have UPnP — high confidence")
        return {
            "initiator_endpoint": init_upnp,
            "target_endpoint": tgt_upnp,
            "confidence": "high",
            "strategy": "both_upnp",
        }

    easy_nat_types = {"full_cone", "restricted"}

    # ── B7a: Both easy NAT ─────────────────────────────────────────────
    if init_nat in easy_nat_types and tgt_nat in easy_nat_types:
        init_ep = init_upnp or _best_of_type(init_candidates, "stun") or _best_of_type(init_candidates, "public")
        tgt_ep = tgt_upnp or _best_of_type(tgt_candidates, "stun") or _best_of_type(tgt_candidates, "public")
        if init_ep and tgt_ep:
            log.info(f"  NAT pairing: Both easy NAT ({init_nat} + {tgt_nat}) — high confidence")
            return {
                "initiator_endpoint": init_ep,
                "target_endpoint": tgt_ep,
                "confidence": "high",
                "strategy": "both_easy_nat",
            }

    # ── B7b: One easy, one symmetric ───────────────────────────────────
    symmetric_types = {"symmetric_predictable", "symmetric_random"}

    if init_nat in easy_nat_types and tgt_nat in symmetric_types:
        init_ep = init_upnp or _best_of_type(init_candidates, "stun") or _best_of_type(init_candidates, "public")
        # For symmetric side: prefer UPnP (bypasses symmetric NAT), then predicted ports, then VPN-routed
        tgt_ep = tgt_upnp or _best_of_type(tgt_candidates, "stun") or _best_of_type(tgt_candidates, "predicted") or _best_of_type(tgt_candidates, "vpn_routed")
        if init_ep and tgt_ep:
            confidence = "high" if tgt_upnp else "medium"
            log.info(f"  NAT pairing: Asymmetric ({init_nat} + {tgt_nat}) — {confidence} confidence")
            return {
                "initiator_endpoint": init_ep,
                "target_endpoint": tgt_ep,
                "confidence": confidence,
                "strategy": "asymmetric_nat",
            }

    if tgt_nat in easy_nat_types and init_nat in symmetric_types:
        tgt_ep = tgt_upnp or _best_of_type(tgt_candidates, "stun") or _best_of_type(tgt_candidates, "public")
        init_ep = init_upnp or _best_of_type(init_candidates, "stun") or _best_of_type(init_candidates, "predicted") or _best_of_type(init_candidates, "vpn_routed")
        if init_ep and tgt_ep:
            confidence = "high" if init_upnp else "medium"
            log.info(f"  NAT pairing: Asymmetric ({init_nat} + {tgt_nat}) — {confidence} confidence")
            return {
                "initiator_endpoint": init_ep,
                "target_endpoint": tgt_ep,
                "confidence": confidence,
                "strategy": "asymmetric_nat",
            }

    # ── B7c: Both symmetric ────────────────────────────────────────────
    if init_nat in symmetric_types and tgt_nat in symmetric_types:
        init_ep = init_upnp or _best_of_type(init_candidates, "predicted") or _best_of_type(init_candidates, "vpn_routed") or _best_of_type(init_candidates, "stun")
        tgt_ep = tgt_upnp or _best_of_type(tgt_candidates, "predicted") or _best_of_type(tgt_candidates, "vpn_routed") or _best_of_type(tgt_candidates, "stun")
        if init_ep and tgt_ep:
            has_upnp = bool(init_upnp or tgt_upnp)
            confidence = "medium" if has_upnp else "low"
            log.info(f"  NAT pairing: Both symmetric — {confidence} confidence, recommend UPnP")
            return {
                "initiator_endpoint": init_ep,
                "target_endpoint": tgt_ep,
                "confidence": confidence,
                "strategy": "both_symmetric",
            }

    # ── Fallback: use old single-side logic ────────────────────────────
    log.info(f"  NAT pairing: Fallback (init={init_nat}, tgt={tgt_nat})")
    return {
        "initiator_endpoint": "",
        "target_endpoint": "",
        "confidence": "low",
        "strategy": "fallback",
    }
# ─── Mesh Networking Endpoints (v0.6.0) ────────────────────────────────────


@app.post("/api/v1/mesh/request")
async def mesh_request(req: MeshHandshakeRequest, caller: str | None = Depends(authenticate)):
    """
    v0.6.0 — Initiate a mesh tunnel between two clients.

    The initiator asks the Lighthouse to broker a direct peer-to-peer tunnel.
    The Lighthouse performs KEM encap against the Vault to generate a quantum PSK,
    then stores the tunnel metadata for both peers to pick up.
    """
    _require_self(caller, req.initiator_device_id)
    if req.initiator_device_id == req.target_device_id:
        raise HTTPException(400, "Cannot open a mesh tunnel to yourself")
    with get_db() as conn:
        initiator = conn.execute(
            "SELECT * FROM peers WHERE device_id = ?", (req.initiator_device_id,)
        ).fetchone()
        target = conn.execute(
            "SELECT * FROM peers WHERE device_id = ?", (req.target_device_id,)
        ).fetchone()

    if not initiator:
        raise HTTPException(404, "Initiator not registered")
    if not target:
        raise HTTPException(404, "Target peer not registered")
    if target["device_type"] != "client":
        raise HTTPException(400, "Mesh tunnels are between clients only")
    if not _is_alive(target["last_seen"] or 0):
        raise HTTPException(503, "Target peer is offline")

    # Check for existing active tunnel between these two peers
    # Also count total active tunnels per peer pair to prevent accumulation
    with get_db() as conn:
        existing = conn.execute(
            "SELECT request_id FROM mesh_tunnels "
            "WHERE ((initiator_id = ? AND target_id = ?) OR (initiator_id = ? AND target_id = ?)) "
            "AND status IN ('pending', 'active')",
            (req.initiator_device_id, req.target_device_id,
             req.target_device_id, req.initiator_device_id),
        ).fetchall()

    if existing:
        if len(existing) > 1:
            # Multiple tunnels exist between same pair — keep newest, delete rest
            log.warning(f"Found {len(existing)} duplicate tunnels between "
                       f"{req.initiator_device_id} and {req.target_device_id} — cleaning up")
            with get_db() as conn:
                for row in existing[:-1]:
                    conn.execute("DELETE FROM mesh_tunnels WHERE request_id = ?",
                                (row["request_id"],))
                    log.info(f"Deleted duplicate tunnel {row['request_id']}")
        raise HTTPException(409, f"Mesh tunnel already exists: {existing[-1]['request_id']}")

    request_id = f"mesh-{uuid.uuid4().hex[:12]}"

    # Generate a quantum PSK for this peer pair via the Vault
    psk = None
    with get_db() as conn:
        vault = conn.execute(
            "SELECT * FROM peers WHERE device_type = 'vault' AND status = 'online'"
        ).fetchone()

    if vault and oqs is not None:
        try:
            from cryptography.hazmat.primitives.kdf.hkdf import HKDF
            from cryptography.hazmat.primitives import hashes

            vault_public_key = base64.b64decode(vault["public_key"])
            kem = oqs.KeyEncapsulation(CONFIG["pqc"]["algorithm"])
            ciphertext, shared_secret = kem.encap_secret(vault_public_key)

            # Bind the mesh PSK to BOTH peer WG pubkeys + the request_id.
            # Sort the pubkeys so initiator and target derive the same info
            # string regardless of which side asked first. The Vault re-derives
            # the same PSK from the same shared secret using the same info.
            initiator_wg = req.initiator_wg_pubkey or ""
            target_wg = target["wireguard_pubkey"] or ""
            pair_label = "|".join(sorted([initiator_wg, target_wg]))
            info_string = f"cobratail-mesh-psk-v1|{pair_label}|{request_id}"
            psk_bytes = HKDF(
                algorithm=hashes.SHA256(),
                length=32,
                salt=None,
                info=info_string.encode(),
            ).derive(shared_secret)
            psk = base64.b64encode(psk_bytes).decode()

            # Send ciphertext + HKDF info to Vault for decapsulation.
            # Vault re-derives the identical PSK from the same shared secret.
            send_to_vault("kem_request", {
                "request_id": request_id,
                "client_id": f"{req.initiator_device_id}<>{req.target_device_id}",
                "hkdf_info": info_string,
                "ciphertext": base64.b64encode(ciphertext).decode(),
            })

            log.info(f"Mesh PSK generated for {req.initiator_device_id} <> {req.target_device_id} [HKDF-bound]")
        except Exception as e:
            log.error(f"Mesh PSK generation failed: {e}")
            raise HTTPException(500, "Failed to generate quantum PSK for mesh tunnel")
    else:
        raise HTTPException(503, "Vault offline or liboqs unavailable — cannot generate mesh PSK")

    # Allocate persistent mesh IPs — each device keeps the same IP across all tunnels
    initiator_mesh_ip = get_or_allocate_mesh_address(req.initiator_device_id)
    target_mesh_ip = get_or_allocate_mesh_address(req.target_device_id, exclude={initiator_mesh_ip})

    # Build endpoint for initiator based on network topology
    # Priority: LAN IP (same network) > public IP (cross-network) > VPN IP (fallback)
    initiator_lan_ip = req.initiator_lan_ip or initiator["lan_ip"] or ""
    initiator_public_ip = req.initiator_public_ip or (initiator["public_ip"] if "public_ip" in initiator.keys() else "") or ""
    target_lan_ip = target["lan_ip"] or ""

    # Check if both peers are on the same LAN (subnet match + public IP match)
    target_public_ip = (target["public_ip"] if "public_ip" in target.keys() else "") or ""
    same_lan = _verify_same_lan(initiator_public_ip, target_public_ip,
                                initiator_lan_ip, target_lan_ip)

    if same_lan and initiator_lan_ip:
        initiator_endpoint = f"{initiator_lan_ip}:{req.initiator_wg_listen_port}"
        init_prefix = ".".join(initiator_lan_ip.split(".")[:3])
        log.info(f"  Mesh topology: SAME LAN (both on {init_prefix}.x)")
    elif initiator_public_ip:
        initiator_endpoint = f"{initiator_public_ip}:{req.initiator_wg_listen_port}"
        log.info(f"  Mesh topology: CROSS-NETWORK (initiator public IP: {initiator_public_ip})")
    elif initiator["vpn_address"]:
        # Last resort — VPN IP routed through the main WireGuard tunnel
        initiator_endpoint = f"{initiator['vpn_address']}:{req.initiator_wg_listen_port}"
        log.info(f"  Mesh topology: VPN-ROUTED (no public IP available)")
    elif initiator_lan_ip:
        initiator_endpoint = f"{initiator_lan_ip}:{req.initiator_wg_listen_port}"
    else:
        initiator_endpoint = ""

    if req.initiator_candidates:
        initiator_endpoint = _select_best_endpoint(req.initiator_candidates, initiator_endpoint, same_lan=same_lan)

    # Store the mesh tunnel record
    with get_db() as conn:
        conn.execute("""
            INSERT INTO mesh_tunnels
            (request_id, initiator_id, target_id, status,
             initiator_wg_pubkey, initiator_endpoint, initiator_wg_port,
             initiator_mesh_ip, target_mesh_ip,
             initiator_candidates, initiator_nat_type,
             quantum_psk, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            request_id, req.initiator_device_id, req.target_device_id,
            "pending", req.initiator_wg_pubkey, initiator_endpoint,
            req.initiator_wg_listen_port, initiator_mesh_ip, target_mesh_ip,
            req.initiator_candidates, req.initiator_nat_type,
            psk, _now_iso(),
        ))

    log.info(f"Mesh tunnel requested: {req.initiator_device_id} → {req.target_device_id} ({request_id})")
    log.info(f"  Mesh IPs: {initiator_mesh_ip} <> {target_mesh_ip}, endpoint: {initiator_endpoint or '(empty)'}")

    return {
        "request_id": request_id,
        "status": "pending",
        "message": "Waiting for target peer to accept",
    }

@app.post("/api/v1/mesh/accept")
async def mesh_accept(req: MeshAcceptRequest, caller: str | None = Depends(authenticate)):
    """
    v0.6.0 — Target peer accepts a mesh tunnel request.

    Returns the full tunnel config to the acceptor (initiator's WG pubkey,
    endpoint, and the quantum PSK). The initiator picks up the acceptor's
    info via /mesh/status.
    """
    with get_db() as conn:
        tunnel = conn.execute(
            "SELECT * FROM mesh_tunnels WHERE request_id = ?", (req.request_id,)
        ).fetchone()

    _require_self(caller, req.acceptor_device_id)
    if not tunnel:
        raise HTTPException(404, "Mesh tunnel request not found")
    if tunnel["target_id"] != req.acceptor_device_id:
        raise HTTPException(403, "You are not the target of this mesh request")
    if tunnel["status"] != "pending":
        raise HTTPException(409, f"Tunnel is already {tunnel['status']}")

    # Build acceptor endpoint
    with get_db() as conn:
        acceptor_peer = conn.execute(
            "SELECT lan_ip, public_ip, ip_address, vpn_address FROM peers WHERE device_id = ?",
            (req.acceptor_device_id,)
        ).fetchone()
        initiator_peer = conn.execute(
            "SELECT lan_ip, public_ip FROM peers WHERE device_id = ?",
            (tunnel["initiator_id"],)
        ).fetchone()

    acceptor_lan_ip = req.acceptor_lan_ip or (acceptor_peer["lan_ip"] if acceptor_peer else "")
    acceptor_public_ip = req.acceptor_public_ip or (acceptor_peer["public_ip"] if acceptor_peer and "public_ip" in acceptor_peer.keys() else "") or ""
    initiator_lan_ip = initiator_peer["lan_ip"] if initiator_peer else ""

    # Check if both peers are on the same LAN (subnet match + public IP match)
    initiator_public_ip = (initiator_peer["public_ip"] if initiator_peer and "public_ip" in initiator_peer.keys() else "") or ""
    same_lan = _verify_same_lan(initiator_public_ip, acceptor_public_ip,
                                initiator_lan_ip, acceptor_lan_ip)

    if same_lan and acceptor_lan_ip:
        acceptor_endpoint = f"{acceptor_lan_ip}:{req.acceptor_wg_listen_port}"
    elif acceptor_public_ip:
        acceptor_endpoint = f"{acceptor_public_ip}:{req.acceptor_wg_listen_port}"
    elif acceptor_peer and acceptor_peer["vpn_address"]:
        acceptor_endpoint = f"{acceptor_peer['vpn_address']}:{req.acceptor_wg_listen_port}"
    elif acceptor_lan_ip:
        acceptor_endpoint = f"{acceptor_lan_ip}:{req.acceptor_wg_listen_port}"
    else:
        acceptor_endpoint = ""

    # Phase 2 B7: Smart NAT pairing — at accept time both peers' data is available
    pairing_confidence = None
    paired_initiator_endpoint = None
    if req.acceptor_candidates and tunnel["initiator_candidates"]:
        pairing = _compute_nat_pairing(
            tunnel["initiator_nat_type"], req.acceptor_nat_type,
            tunnel["initiator_candidates"], req.acceptor_candidates,
            initiator_public_ip=initiator_public_ip,
            target_public_ip=acceptor_public_ip,
        )
        pairing_confidence = pairing["confidence"]

        # Use paired endpoints if the smart logic found them
        if pairing["target_endpoint"]:
            acceptor_endpoint = pairing["target_endpoint"]
        else:
            acceptor_endpoint = _select_best_endpoint(req.acceptor_candidates, acceptor_endpoint)

        # Also update initiator endpoint if pairing found a better one
        if pairing["initiator_endpoint"]:
            with get_db() as conn:
                conn.execute(
                    "UPDATE mesh_tunnels SET initiator_endpoint = ? WHERE request_id = ?",
                    (pairing["initiator_endpoint"], req.request_id),
                )
            # Track locally so the return dict uses the updated value
            paired_initiator_endpoint = pairing["initiator_endpoint"]

        log.info(f"  NAT pairing: strategy={pairing['strategy']}, confidence={pairing_confidence}")
    elif req.acceptor_candidates:
        # Fallback: Phase 1 single-side logic
        acceptor_endpoint = _select_best_endpoint(req.acceptor_candidates, acceptor_endpoint)

    # Update tunnel record with acceptor info + pairing confidence
    with get_db() as conn:
        conn.execute("""
            UPDATE mesh_tunnels SET
                status = 'active',
                target_wg_pubkey = ?,
                target_endpoint = ?,
                target_wg_port = ?,
                target_candidates = ?,
                target_nat_type = ?,
                pairing_confidence = ?,
                completed_at = ?
            WHERE request_id = ?
        """, (
            req.acceptor_wg_pubkey, acceptor_endpoint,
            req.acceptor_wg_listen_port,
            req.acceptor_candidates, req.acceptor_nat_type,
            pairing_confidence,
            _now_iso(), req.request_id,
        ))

    log.info(f"Mesh tunnel accepted: {tunnel['initiator_id']} <> {req.acceptor_device_id} ({req.request_id})")
    log.info(f"  Acceptor endpoint: {acceptor_endpoint or '(empty)'}")

    # Return the initiator's info + PSK to the acceptor
    return {
        "request_id": req.request_id,
        "status": "active",
        "peer_wg_pubkey": tunnel["initiator_wg_pubkey"],
        "peer_endpoint": paired_initiator_endpoint or tunnel["initiator_endpoint"],
        "peer_vpn_address": _get_peer_vpn_address(tunnel["initiator_id"]),
        "peer_mesh_ip": tunnel["initiator_mesh_ip"],
        "my_mesh_ip": tunnel["target_mesh_ip"],
        "quantum_psk": tunnel["quantum_psk"],
        "kem_algorithm": CONFIG["pqc"]["algorithm"],
        # Phase 1: send initiator's candidates to acceptor for hole punching
        "peer_candidates": tunnel["initiator_candidates"],
        # Phase 2: pairing confidence for repunch aggressiveness
        "pairing_confidence": pairing_confidence,
        # Phase 5B: constructed IPv6 for direct dialing
        "peer_constructed_ipv6": _construct_peer_ipv6(tunnel["initiator_id"]),
    }

@app.get("/api/v1/mesh/status/{request_id}")
async def mesh_status(request_id: str, device_id: str = None,
                      caller: str | None = Depends(authenticate)):
    """Check the status of a mesh tunnel and get peer info once accepted.
    Phase 4: If device_id is provided, return the OTHER side's candidates
    as peer_candidates (so both initiator and target get the right data).
    Phase 5B: Includes constructed IPv6 for direct dialing when available.
    """
    with get_db() as conn:
        tunnel = conn.execute(
            "SELECT * FROM mesh_tunnels WHERE request_id = ?", (request_id,)
        ).fetchone()

    if not tunnel:
        raise HTTPException(404, "Mesh tunnel not found")

    # Only the two ends of a tunnel may see it — this response carries the
    # mesh PSK. Anyone else gets the same 404 as a tunnel that doesn't exist.
    if caller is not None:
        if caller not in (tunnel["initiator_id"], tunnel["target_id"]):
            raise HTTPException(404, "Mesh tunnel not found")
        if device_id and device_id != caller:
            raise HTTPException(403, "device_id does not match the authenticated device")
        device_id = caller
    elif not device_id or device_id not in (tunnel["initiator_id"], tunnel["target_id"]):
        # legacy caller: must at least name one of the two ends
        raise HTTPException(404, "Mesh tunnel not found")

    result = {
        "request_id": request_id,
        "status": tunnel["status"],
        "initiator_id": tunnel["initiator_id"],
        "target_id": tunnel["target_id"],
        "created_at": tunnel["created_at"],
    }

    # If active, include full tunnel config
    if tunnel["status"] == "active":
        # Phase 4: Determine which side is asking and return the OTHER side's data
        if device_id and device_id == tunnel["target_id"]:
            # Target is asking — return initiator's data
            result.update({
                "peer_wg_pubkey": tunnel["initiator_wg_pubkey"],
                "peer_endpoint": tunnel["initiator_endpoint"],
                "peer_vpn_address": _get_peer_vpn_address(tunnel["initiator_id"]),
                "peer_mesh_ip": tunnel["initiator_mesh_ip"],
                "my_mesh_ip": tunnel["target_mesh_ip"],
                "quantum_psk": tunnel["quantum_psk"],
                "completed_at": tunnel["completed_at"],
                "peer_candidates": tunnel["initiator_candidates"],
                "pairing_confidence": tunnel["pairing_confidence"],
            })
        else:
            # Initiator is asking (default, backward compatible) — return target's data
            result.update({
                "peer_wg_pubkey": tunnel["target_wg_pubkey"],
                "peer_endpoint": tunnel["target_endpoint"],
                "peer_vpn_address": _get_peer_vpn_address(tunnel["target_id"]),
                "peer_mesh_ip": tunnel["target_mesh_ip"],
                "my_mesh_ip": tunnel["initiator_mesh_ip"],
                "quantum_psk": tunnel["quantum_psk"],
                "completed_at": tunnel["completed_at"],
                "peer_candidates": tunnel["target_candidates"],
                "pairing_confidence": tunnel["pairing_confidence"],
            })

    # Phase 5B LH6: Include constructed IPv6 for direct dialing
    if tunnel["status"] == "active":
        if device_id and device_id == tunnel["target_id"]:
            peer_id_for_ipv6 = tunnel["initiator_id"]
        else:
            peer_id_for_ipv6 = tunnel["target_id"]
        constructed_ipv6 = _construct_peer_ipv6(peer_id_for_ipv6)
        if constructed_ipv6:
            result["peer_constructed_ipv6"] = constructed_ipv6

    return result

@app.get("/api/v1/mesh/pending/{device_id}")
async def mesh_pending(device_id: str, caller: str | None = Depends(authenticate)):
    _require_self(caller, device_id)
    """Return all pending mesh tunnel requests targeting this device."""
    with get_db() as conn:
        rows = conn.execute(
            "SELECT request_id, initiator_id, created_at FROM mesh_tunnels "
            "WHERE target_id = ? AND status = 'pending'",
            (device_id,)
        ).fetchall()

    pending = []
    for row in rows:
        # Include initiator info so the target knows who's requesting
        with get_db() as conn:
            initiator = conn.execute(
                "SELECT vpn_address, lan_ip FROM peers WHERE device_id = ?",
                (row["initiator_id"],)
            ).fetchone()
        pending.append({
            "request_id": row["request_id"],
            "initiator_id": row["initiator_id"],
            "initiator_vpn_address": initiator["vpn_address"] if initiator else "",
            "initiator_lan_ip": initiator["lan_ip"] if initiator else "",
            "created_at": row["created_at"],
        })

    return {"pending": pending, "count": len(pending)}


@app.get("/api/v1/mesh/tunnels/{device_id}")
async def mesh_tunnels(device_id: str, caller: str | None = Depends(authenticate)):
    """List all active mesh tunnels for a device."""
    _require_self(caller, device_id)
    with get_db() as conn:
        rows = conn.execute(
            "SELECT * FROM mesh_tunnels "
            "WHERE (initiator_id = ? OR target_id = ?) AND status = 'active'",
            (device_id, device_id),
        ).fetchall()

    tunnels = []
    for row in rows:
        peer_id = row["target_id"] if row["initiator_id"] == device_id else row["initiator_id"]
        my_mesh_ip = row["initiator_mesh_ip"] if row["initiator_id"] == device_id else row["target_mesh_ip"]
        peer_mesh_ip = row["target_mesh_ip"] if row["initiator_id"] == device_id else row["initiator_mesh_ip"]
        tunnels.append({
            "request_id": row["request_id"],
            "peer_id": peer_id,
            "peer_vpn_address": _get_peer_vpn_address(peer_id),
            "my_mesh_ip": my_mesh_ip,
            "peer_mesh_ip": peer_mesh_ip,
            "status": row["status"],
            "created_at": row["created_at"],
        })

    return {"tunnels": tunnels, "count": len(tunnels)}

@app.post("/api/v1/mesh/update-candidates")
async def mesh_update_candidates(req: MeshUpdateCandidatesRequest,
                                 caller: str | None = Depends(authenticate)):
    """Phase 4 M4: Allow a client to push fresh candidate data for an existing
    active tunnel. The other peer picks up the new candidates on next status poll.
    """
    _require_self(caller, req.device_id)
    with get_db() as conn:
        tunnel = conn.execute(
            "SELECT * FROM mesh_tunnels WHERE request_id = ? AND status = 'active'",
            (req.request_id,),
        ).fetchone()

    if not tunnel:
        raise HTTPException(404, "Active mesh tunnel not found")

    # Determine which side this device is (initiator or target)
    if tunnel["initiator_id"] == req.device_id:
        col_candidates = "initiator_candidates"
        col_nat_type = "initiator_nat_type"
        col_endpoint = "initiator_endpoint"
    elif tunnel["target_id"] == req.device_id:
        col_candidates = "target_candidates"
        col_nat_type = "target_nat_type"
        col_endpoint = "target_endpoint"
    else:
        raise HTTPException(403, "You are not part of this mesh tunnel")

    # Detect same-LAN: verify both peers share the same public IP,
    # not just the same private subnet (which is common across different networks)
    same_lan_hint = False
    try:
        cands = json.loads(req.candidates) if isinstance(req.candidates, str) else req.candidates
        has_lan_candidate = any(c.get("type") == "lan" for c in (cands or []))
        if has_lan_candidate:
            # Look up both peers' public IPs to verify they're actually on the same network
            other_device_id = tunnel["target_id"] if tunnel["initiator_id"] == req.device_id else tunnel["initiator_id"]
            with get_db() as conn:
                my_peer = conn.execute("SELECT public_ip FROM peers WHERE device_id = ?", (req.device_id,)).fetchone()
                other_peer = conn.execute("SELECT public_ip FROM peers WHERE device_id = ?", (other_device_id,)).fetchone()
            my_pub = (my_peer["public_ip"] if my_peer and "public_ip" in my_peer.keys() else "") or ""
            other_pub = (other_peer["public_ip"] if other_peer and "public_ip" in other_peer.keys() else "") or ""
            same_lan_hint = bool(my_pub and other_pub and my_pub == other_pub)
    except (json.JSONDecodeError, TypeError):
        pass
    new_endpoint = _select_best_endpoint(req.candidates, tunnel[col_endpoint] or "", same_lan=same_lan_hint)

    with get_db() as conn:
        conn.execute(
            f"UPDATE mesh_tunnels SET {col_candidates} = ?, {col_nat_type} = ?, "
            f"{col_endpoint} = ? WHERE request_id = ?",
            (req.candidates, req.nat_type, new_endpoint, req.request_id),
        )

    log.info(
        f"Phase 4: Updated candidates for {req.device_id} in tunnel {req.request_id} "
        f"(new endpoint: {new_endpoint})"
    )

    return {
        "status": "ok",
        "updated_endpoint": new_endpoint,
    }

@app.post("/api/v1/mesh/cleanup-orphan")
async def mesh_cleanup_orphan(request: Request, caller: str | None = Depends(authenticate)):
    """Allow a client to request deletion of a tunnel it doesn't have locally.
    This prevents phantom 'active' records from blocking auto-mesh forever.
    Only the initiator or target of a tunnel can request its deletion.
    """
    body = await request.json()
    device_id = body.get("device_id", "")
    request_id = body.get("request_id", "")

    if not device_id or not request_id:
        raise HTTPException(400, "device_id and request_id required")
    _require_self(caller, device_id)

    with get_db() as conn:
        tunnel = conn.execute(
            "SELECT initiator_id, target_id FROM mesh_tunnels WHERE request_id = ?",
            (request_id,),
        ).fetchone()

    if not tunnel:
        return {"status": "not_found"}

    # Only allow deletion by a peer that's part of this tunnel
    if device_id not in (tunnel["initiator_id"], tunnel["target_id"]):
        raise HTTPException(403, "You are not part of this tunnel")

    with get_db() as conn:
        conn.execute(
            "DELETE FROM mesh_tunnels WHERE request_id = ?",
            (request_id,),
        )

        # Only notify the OTHER peer (not all peers) and use a quieter event type
        # that doesn't trigger full re-mesh storms across the entire network
        other_id = tunnel["target_id"] if device_id == tunnel["initiator_id"] else tunnel["initiator_id"]
        try:
            _notify_peers_of_mesh_event(other_id, "orphan_cleared")
        except Exception:
            pass

        log.info(f"Orphan tunnel cleanup: {request_id} deleted by {device_id}")
        return {"status": "deleted", "request_id": request_id}

def _get_peer_vpn_address(device_id: str) -> str:
    """Look up a peer's VPN address."""
    with get_db() as conn:
        row = conn.execute(
            "SELECT vpn_address FROM peers WHERE device_id = ?", (device_id,)
        ).fetchone()
    return row["vpn_address"] if row else ""

def _cleanup_stale_mesh_tunnels() -> None:
    """Remove mesh tunnels that have been pending too long or are between offline peers.

    After a Lighthouse restart, all peer last_seen timestamps are stale (from
    before the shutdown). Without a grace period, this function would immediately
    delete every active tunnel — then nodes re-register, find no tunnels, and
    have to rebuild from scratch (slowly, with timing races).

    The grace period gives nodes time to heartbeat/register and refresh their
    last_seen before we start garbage-collecting tunnels.
    """
    # Grace period: don't delete active tunnels for 3 minutes after Lighthouse
    # startup. Pending tunnels are still cleaned (they're truly stuck), but
    # active tunnels are preserved so nodes can reclaim them via rehydration.
    uptime = time.time() - _lighthouse_start_time
    skip_active_cleanup = uptime < 180  # 3 minutes

    if skip_active_cleanup:
        log.debug(
            f"Mesh cleanup: Lighthouse uptime {uptime:.0f}s < 180s — "
            f"skipping active tunnel cleanup (grace period)"
        )

    with get_db() as conn:
        # Expire pending requests older than 60 seconds
        cutoff = datetime.fromtimestamp(
            time.time() - 60, tz=timezone.utc
        ).isoformat()
        expired = conn.execute(
            "DELETE FROM mesh_tunnels WHERE status = 'pending' AND created_at < ?",
            (cutoff,)
        ).rowcount

        stale = 0
        if not skip_active_cleanup:
            # Remove active tunnels where BOTH peers have been offline for over 5 minutes.
            # Using EITHER peer was too aggressive — a single peer's missed heartbeat
            # cascade would wipe all its tunnels, causing reconcile/re-mesh churn.
            # Requiring BOTH offline with a 5-minute window ensures genuine disconnection.
            offline_cutoff = time.time() - 300
            stale = conn.execute("""
                        DELETE FROM mesh_tunnels WHERE status = 'active' AND request_id IN (
                            SELECT mt.request_id FROM mesh_tunnels mt
                            LEFT JOIN peers p1 ON mt.initiator_id = p1.device_id
                            LEFT JOIN peers p2 ON mt.target_id = p2.device_id
                            WHERE mt.status = 'active'
                            AND (p1.last_seen IS NULL OR p1.last_seen < ?)
                            AND (p2.last_seen IS NULL OR p2.last_seen < ?)
                        )
                    """, (offline_cutoff, offline_cutoff)).rowcount

        if expired > 0 or stale > 0:
            log.info(f"Mesh cleanup: {expired} expired pending, {stale} stale active tunnels removed")

# ─── Peer KEM Relay Endpoints (v0.9.0) ─────────────────────────────────────


@app.post("/api/v1/kem-relay/send")
async def kem_relay_send(req: PeerKEMRelayMessage, caller: str | None = Depends(authenticate)):
    """
    v0.9.0 — Relay a KEM handshake message to another peer.

    Used when two peers can't reach each other directly (different networks,
    NAT, no port forwarding). The Lighthouse acts as a dumb relay — it stores
    the opaque message for the target peer to poll and pick up.

    Security: The Lighthouse only sees the KEM public key and ciphertext,
    which are useless without the corresponding private key. The shared secret
    is never transmitted and cannot be derived by the relay.
    """
    _require_self(caller, req.sender_device_id)
    if len(req.payload) > 16384:
        raise HTTPException(413, "KEM relay payload too large")
    # Verify both peers are registered
    with get_db() as conn:
        sender = conn.execute(
            "SELECT device_id FROM peers WHERE device_id = ?",
            (req.sender_device_id,)
        ).fetchone()
        target = conn.execute(
            "SELECT device_id FROM peers WHERE device_id = ?",
            (req.target_device_id,)
        ).fetchone()

    if not sender:
        raise HTTPException(404, "Sender not registered")
    if not target:
        raise HTTPException(404, "Target not registered")

    if req.msg_type not in ("kem_hello", "kem_ciphertext", "kem_confirm"):
        raise HTTPException(400, f"Invalid KEM relay message type: {req.msg_type}")

    _kem_relay_store(req.target_device_id, {
        "sender_device_id": req.sender_device_id,
        "msg_type": req.msg_type,
        "payload": req.payload,
    })

    log.debug(f"KEM relay: {req.sender_device_id} → {req.target_device_id} ({req.msg_type})")

    return {"status": "relayed", "msg_type": req.msg_type}


@app.get("/api/v1/kem-relay/poll/{device_id}")
async def kem_relay_poll(device_id: str, caller: str | None = Depends(authenticate)):
    """
    v0.9.0 — Poll for pending KEM relay messages.

    Returns all queued KEM messages for this device and removes them.
    Clients call this periodically when they have active mesh tunnels
    with remote peers that need KEM exchange.
    """
    _require_self(caller, device_id)
    # Clean up expired messages while we're here
    _kem_relay_cleanup()

    messages = _kem_relay_fetch(device_id)

    return {"messages": messages, "count": len(messages)}

@app.get("/")
async def root():
    return {
        "name": "The Lighthouse",
        "version": "0.9.0",
        "description": "Post-Quantum VPN Coordination Server — Remote KEM Relay",
    }

# ─── Entry Point ─────────────────────────────────────────────────────────────

def main():
    import argparse
    import uvicorn
    import secrets

    parser = argparse.ArgumentParser(description="The Lighthouse")
    parser.add_argument(
        "command",
        choices=[
            "serve", "generate-cert", "show-fingerprint",
            "add-node", "list-nodes", "revoke-node",
        ],
    )
    parser.add_argument("--config", "-c", default="/etc/lighthouse/config.yaml")
    parser.add_argument(
        "node_name", nargs="?", default=None,
        help="Node name for add-node / revoke-node",
    )
    parser.add_argument(
        "--reissue", action="store_true",
        help="add-node: issue a new key for an already-enrolled node "
             "(keeps its VPN address; the old credentials stop working once it is used)",
    )
    args = parser.parse_args()

    global CONFIG
    CONFIG = load_config(args.config)

    log_level = CONFIG["log"].get("level", "info").upper()
    logging.getLogger().setLevel(getattr(logging, log_level, logging.INFO))

    # ── add-node command ──
    if args.command == "add-node":
        if not args.node_name:
            print("Usage: python lighthouse.py add-node <node_name>")
            print("Example: python lighthouse.py add-node cobra3")
            sys.exit(1)

        node_name = args.node_name.strip().lower()
        # DNS-safe: [a-z0-9-], must start/end alphanumeric, 1-63 chars
        if not re.match(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$", node_name):
            print(f"  Invalid node name: '{args.node_name}'")
            print(f"  Use lowercase letters, digits, or hyphens (e.g., 'cobra3', 'web-01').")
            sys.exit(1)
        init_database(CONFIG["database"]["path"])

        # Check if already enrolled
        with get_db() as conn:
            enrolled = conn.execute(
                "SELECT device_id FROM enrollment_tokens "
                "WHERE node_name = ? AND status = 'used'", (node_name,),
            ).fetchone()
        if enrolled and not args.reissue:
            print(f"\n  Node '{node_name}' is already enrolled "
                  f"(device_id: {enrolled['device_id']})")
            print(f"  New key, same VPN address:  lighthouse add-node {node_name} --reissue")
            print(f"  Remove it completely:       lighthouse revoke-node {node_name}")
            sys.exit(1)

        # Generate a one-time token with 15-minute expiry
        token = secrets.token_urlsafe(32)
        now = time.time()
        expires_at = now + ENROLLMENT_TOKEN_TTL

        with get_db() as conn:
            conn.execute(
                "DELETE FROM enrollment_tokens "
                "WHERE node_name = ? AND status IN ('pending', 'expired')",
                (node_name,),
            )
            conn.execute(
                "INSERT INTO enrollment_tokens "
                "(token, node_name, created_at, expires_at, status) "
                "VALUES (?, ?, ?, ?, ?)",
                (token, node_name, now, expires_at, "pending"),
            )

        public_url = CONFIG.get("server_url", "https://<lighthouse-ip>:9443")
        local_url = CONFIG.get("local_server_url", "")
        mins = ENROLLMENT_TOKEN_TTL // 60

        # Build smart enrollment key — base64-encoded JSON with ct_ prefix
        import base64
        key_data = {"t": token, "p": public_url}
        if local_url:
            key_data["l"] = local_url
        # The certificate fingerprint travels inside the key, so the client can
        # pin the Lighthouse from its very first request instead of trusting
        # whatever certificate answers during enrollment.
        tls_cfg = CONFIG.get("tls", {})
        fp = tls_cfg.get("cert_fingerprint", "")
        if not fp and tls_cfg.get("cert_file") and Path(tls_cfg["cert_file"]).exists():
            fp = get_cert_fingerprint(tls_cfg["cert_file"])
        if fp:
            key_data["f"] = fp
        enrollment_key = "ct_" + base64.urlsafe_b64encode(
            json.dumps(key_data, separators=(",", ":")).encode()
        ).decode().rstrip("=")

        print()
        print(f"  Node '{node_name}' authorized for enrollment")
        print(f"  Token expires in {mins} minutes")
        print()
        print(f"  ── Enrollment Key (send this to the user) ──")
        print()
        print(f"    {enrollment_key}")
        print()
        print(f"  The user pastes this single key into CobraTail and it")
        print(f"  auto-connects from any network (LAN or remote).")
        print()
        print(f"  ── Manual enrollment (advanced) ──")
        print()
        print(f"    python client.py enroll \\")
        print(f"      --token {token} \\")
        print(f"      --lighthouse-public {public_url}")
        print()
        return

    # ── list-nodes command ──
    if args.command == "list-nodes":
        init_database(CONFIG["database"]["path"])

        with get_db() as conn:
            rows = conn.execute(
                "SELECT node_name, device_id, status, created_at, "
                "expires_at, used_at "
                "FROM enrollment_tokens WHERE status != 'superseded' ORDER BY created_at"
            ).fetchall()

        if not rows:
            print("\n  No nodes enrolled or pending.\n")
            return

        # Look up VPN and mesh addresses + last_seen from the peers table
        peer_info = {}
        with get_db() as conn:
            for prow in conn.execute(
                "SELECT device_id, vpn_address, mesh_address, last_seen FROM peers"
            ).fetchall():
                peer_info[prow["device_id"]] = {
                    "vpn": prow["vpn_address"] or "—",
                    "mesh": prow["mesh_address"] or "—",
                    "last_seen": prow["last_seen"] or 0,
                }

        with get_db() as conn:
            authed = {r["device_id"]: r["last_used"] for r in conn.execute(
                "SELECT device_id, last_used FROM device_secrets").fetchall()}

        now = time.time()
        peer_timeout = CONFIG.get("peer_timeout", 120)

        print()
        print(f"  {'Name':<18} {'Status':<12} {'Device ID':<18} {'VPN IP':<16} {'Mesh IP':<16} {'Info'}")
        print(f"  {'─'*18} {'─'*12} {'─'*18} {'─'*16} {'─'*16} {'─'*30}")
        for row in rows:
            name = row["node_name"]
            status = row["status"]
            device_id = row["device_id"] or "—"

            info_entry = peer_info.get(device_id, {"vpn": "—", "mesh": "—", "last_seen": 0})

            if status == "pending" and now > row["expires_at"]:
                status = "expired"

            if status == "used":
                last_seen = info_entry["last_seen"]
                is_online = (now - last_seen) < peer_timeout if last_seen else False
                if is_online:
                    icon = "\033[92m●\033[0m"  # green
                    ago = int(now - last_seen)
                    if ago < 60:
                        seen_str = f"{ago}s ago"
                    else:
                        seen_str = f"{ago // 60}m ago"
                    info = f"online (seen {seen_str})"
                else:
                    icon = "\033[91m●\033[0m"  # red
                    if last_seen:
                        ago = int(now - last_seen)
                        if ago < 3600:
                            seen_str = f"{ago // 60}m ago"
                        else:
                            seen_str = f"{ago // 3600}h ago"
                        info = f"offline (last seen {seen_str})"
                    else:
                        info = f"offline (never connected)"
            elif status == "pending":
                remaining = int(row["expires_at"] - now)
                mins = remaining // 60
                secs = remaining % 60
                icon = "○"
                info = f"token valid for {mins}m {secs}s"
            elif status == "expired":
                icon = "✗"
                info = "token expired"
            else:
                icon = "?"
                info = status

            if status == "used":
                if device_id not in authed:
                    info += "  auth=NO (re-enroll: add-node --reissue)"
                elif authed[device_id] is None:
                    info += "  auth=issued, not used yet"
                else:
                    info += "  auth=yes"
            print(f"  {icon} {name:<16} {status:<12} {device_id:<18} {info_entry['vpn']:<16} {info_entry['mesh']:<16} {info}")
        print()
        return

    # ── revoke-node command ──
    if args.command == "revoke-node":
        if not args.node_name:
            print("Usage: python lighthouse.py revoke-node <node_name>")
            sys.exit(1)

        node_name = args.node_name
        init_database(CONFIG["database"]["path"])

        revoked_pubkey = None

        with get_db() as conn:
            row = conn.execute(
                "SELECT device_id FROM enrollment_tokens WHERE node_name = ?",
                (node_name,),
            ).fetchone()

            if not row:
                print(f"\n  Node '{node_name}' not found.\n")
                sys.exit(1)

            device_id = row["device_id"]

            conn.execute(
                "DELETE FROM enrollment_tokens WHERE node_name = ?",
                (node_name,),
            )

            if device_id:
                conn.execute("DELETE FROM device_secrets WHERE device_id = ?", (device_id,))
                # Look up the peer's WireGuard pubkey before deleting
                peer_row = conn.execute(
                    "SELECT wireguard_pubkey FROM peers WHERE device_id = ?",
                    (device_id,),
                ).fetchone()
                revoked_pubkey = peer_row["wireguard_pubkey"] if peer_row else None

                conn.execute(
                    "DELETE FROM peers WHERE device_id = ?",
                    (device_id,),
                )
                conn.execute(
                    "DELETE FROM mesh_tunnels "
                    "WHERE initiator_id = ? OR target_id = ?",
                    (device_id, device_id),
                )

        # Remove from WireGuard interface (outside the db context manager)
        if device_id and revoked_pubkey:
            try:
                subprocess.run(
                    ["sudo", "wg", "set", CONFIG["wireguard"]["interface"],
                     "peer", revoked_pubkey, "remove"],
                    capture_output=True, timeout=10,
                )
                log.info(f"Removed WG peer {revoked_pubkey[:20]}... from {CONFIG['wireguard']['interface']}")
            except Exception as e:
                log.warning(f"Could not remove WG peer: {e}")

        print(f"\n  Node '{node_name}' revoked and removed from the network.")
        if device_id:
            print(f"  Device ID {device_id} cleared from peers and mesh tunnels.")
            if revoked_pubkey:
                print(f"  WireGuard peer {revoked_pubkey[:20]}... removed from {CONFIG['wireguard']['interface']}")
        print()
        return

    # ── generate-cert command ──
    if args.command == "generate-cert":
        log.info("=" * 60)
        log.info("THE LIGHTHOUSE — Post-Quantum-Cobra VPN Coordination Server v0.9.0")
        log.info("=" * 60)

        # Try to start UART so we can get ESP32 entropy
        uart_cfg = CONFIG.get("vault_uart", {})
        if uart_cfg.get("enabled") and serial is not None:
            try:
                global vault_uart
                vault_uart = serial.Serial(
                    uart_cfg["device"], uart_cfg["baud_rate"], timeout=0.5
                )
                log.info("Vault UART connected — will use ESP32 entropy")
                time.sleep(2)
            except Exception as e:
                log.warning(f"Could not open Vault UART: {e}")

        cert_path, fingerprint = generate_self_signed_cert(CONFIG)

        # Write fingerprint back to config file
        config_path = args.config
        try:
            config_text = Path(config_path).read_text()
            if 'cert_fingerprint: ""' in config_text:
                config_text = config_text.replace(
                    'cert_fingerprint: ""',
                    f'cert_fingerprint: "{fingerprint}"',
                )
            elif "cert_fingerprint:" in config_text:
                config_text = re.sub(
                    r'cert_fingerprint:\s*"[^"]*"',
                    f'cert_fingerprint: "{fingerprint}"',
                    config_text,
                )
            Path(config_path).write_text(config_text)
            log.info(f"Fingerprint written to {config_path}")
        except Exception as e:
            log.warning(f"Could not update config file: {e}")
            log.info(f"Manually set cert_fingerprint: \"{fingerprint}\" in {config_path}")

        if vault_uart:
            vault_uart.close()
        return

    # ── show-fingerprint command ──
    if args.command == "show-fingerprint":
        fp = display_cert_fingerprint(CONFIG)
        if fp:
            print(f"\nFingerprint: {fp}")
            print(f"\nClient usage:")
            print(f"  python client.py service --cert-fingerprint {fp} \\")
            print(f"    --lighthouse-public {CONFIG.get('server_url', '')} \\")
            print(f"    --lighthouse-local {CONFIG.get('local_server_url', '')}")
        else:
            print("No TLS certificate found. Run: python lighthouse.py generate-cert")
        return

    # ── serve command ──
    log.info("=" * 60)
    log.info("THE LIGHTHOUSE — Post-Quantum VPN Coordination Server v0.9.0")
    log.info("=" * 60)

    tls_cfg = CONFIG.get("tls", {})
    if tls_cfg.get("enabled"):
        cert_path = tls_cfg.get("cert_file", "")
        key_path = tls_cfg.get("key_file", "")

        if not Path(cert_path).exists() or not Path(key_path).exists():
            log.error("TLS enabled but cert/key files not found!")
            log.error(f"  cert: {cert_path} (exists: {Path(cert_path).exists()})")
            log.error(f"  key:  {key_path} (exists: {Path(key_path).exists()})")
            log.error("Generate with: python lighthouse.py generate-cert")
            sys.exit(1)

        fp = display_cert_fingerprint(CONFIG)
        if fp and not tls_cfg.get("cert_fingerprint"):
            CONFIG["tls"]["cert_fingerprint"] = fp
        log.info("TLS: ENABLED (HTTPS)")
    else:
        log.warning("TLS: DISABLED — API traffic is unencrypted!")
        log.warning("Enable TLS in config.yaml and run: python lighthouse.py generate-cert")

    init_database(CONFIG["database"]["path"])

    # Record startup time — used for grace periods and signaling clients
    global _lighthouse_start_time
    _lighthouse_start_time = time.time()

    if CONFIG["security"].get("allow_unauthenticated_lan"):
        log.warning("SECURITY: allow_unauthenticated_lan is ON — devices that have not "
                    "re-enrolled can still connect from LAN/VPN addresses. Internet "
                    "callers always need credentials. Re-enroll every node "
                    "(add-node <name> --reissue), then set it to false in config.yaml.")
    else:
        log.info("SECURITY: every API call requires device credentials")

    # Reset ALL peer status so stale last_seen doesn't cause false positives
    reset_peer_status_on_startup()

    # Clean up stale mesh tunnels from previous runs.
    # NOTE: _cleanup_stale_mesh_tunnels now has a 3-minute grace period for
    # active tunnels after startup, so this initial call only cleans pending.
    try:
        _cleanup_stale_mesh_tunnels()
    except Exception:
        pass

    try:
        setup_wireguard()
    except Exception as e:
        log.error(f"WireGuard setup failed: {e}")
        log.info("Continuing without WireGuard — tunnel management disabled")

    uart_thread = threading.Thread(target=vault_uart_thread, daemon=True)
    uart_thread.start()

    rotation_thread = threading.Thread(target=key_rotation_thread, daemon=True)
    rotation_thread.start()

    # ── wstunnel TCP fallback ──
    ws_cfg = CONFIG.get("wstunnel", {})
    if ws_cfg.get("enabled", False):
        _start_wstunnel_server()
        threading.Thread(target=_wstunnel_watchdog, daemon=True).start()

    # Register clean shutdown for wstunnel subprocess
    atexit.register(_stop_wstunnel_server)

    def _shutdown_handler(signum, frame):
        _stop_wstunnel_server()
        sys.exit(0)

    _signal.signal(_signal.SIGTERM, _shutdown_handler)
    _signal.signal(_signal.SIGINT, _shutdown_handler)

    ssl_kwargs = {}
    if tls_cfg.get("enabled"):
        ssl_kwargs["ssl_certfile"] = tls_cfg["cert_file"]
        ssl_kwargs["ssl_keyfile"] = tls_cfg["key_file"]

    uvicorn.run(
        app,
        host=CONFIG["listen_addr"],
        port=CONFIG["listen_port"],
        log_level=CONFIG["log"].get("level", "info"),
        **ssl_kwargs,
    )

if __name__ == "__main__":
    main()
