#!/usr/bin/env python3
"""
THE LIGHTHOUSE — Launcher & Management Console

Interactive setup wizard and command center for the Lighthouse
post-quantum VPN coordination server.

First run:  Walks through guided setup → writes config.yaml → generates TLS cert
After that: Management menu for node management, service control, logs, etc.

Standard paths:
    /opt/lighthouse/lighthouse.py          — server code
    /opt/lighthouse/lighthouse_launcher.py — this file
    /etc/lighthouse/config.yaml            — configuration
    /etc/lighthouse/server.crt             — TLS certificate
    /etc/lighthouse/server.key             — TLS private key
    /etc/lighthouse/wg_keys/               — WireGuard keypair
    /var/lib/lighthouse/lighthouse.db      — SQLite database
    /etc/systemd/system/lighthouse.service — systemd unit

Usage:
    sudo python3 lighthouse_launcher.py
"""

import os
import sys
import json
import shutil
import signal
import socket
import struct
import subprocess
import textwrap
import time
from pathlib import Path

# ─── Standard Paths ──────────────────────────────────────────────────────────

LIGHTHOUSE_DIR = Path("/opt/lighthouse")
LIGHTHOUSE_PY = LIGHTHOUSE_DIR / "lighthouse.py"
LAUNCHER_PY = LIGHTHOUSE_DIR / "lighthouse_launcher.py"

CONFIG_DIR = Path("/etc/lighthouse")
CONFIG_PATH = CONFIG_DIR / "config.yaml"
CERT_PATH = CONFIG_DIR / "server.crt"
KEY_PATH = CONFIG_DIR / "server.key"
WG_KEY_DIR = CONFIG_DIR / "wg_keys"

DATA_DIR = Path("/var/lib/lighthouse")
DB_PATH = DATA_DIR / "lighthouse.db"

SERVICE_NAME = "lighthouse"
SERVICE_PATH = Path(f"/etc/systemd/system/{SERVICE_NAME}.service")

VERSION_FILE = LIGHTHOUSE_DIR / "version.txt"

def _load_version() -> str:
    """Load version from local version.txt; fall back to default if missing."""
    try:
        if VERSION_FILE.exists():
            v = VERSION_FILE.read_text().strip()
            if v:
                return v
        # Fallback: alongside this script (dev / source runs)
        local_vf = Path(__file__).parent / "version.txt"
        if local_vf.exists():
            v = local_vf.read_text().strip()
            if v:
                return v
    except Exception:
        pass
    return "0.0.0"

VERSION = _load_version()

# ─── SSH Lockdown ────────────────────────────────────────────────────────────

SSH_PORT_DEFAULT = 2244
WG_INTERFACE_DEFAULT = "wg0"
WG_LIGHTHOUSE_IP_DEFAULT = "10.100.0.1"
WG_SUBNET_DEFAULT = "10.100.0.0/24"
WG_EXTRA_SUBNETS_DEFAULT = "10.200.0.0/24"  # cobra mesh
SSHD_DROPIN_PATH = Path("/etc/ssh/sshd_config.d/99-lighthouse-lockdown.conf")
SSHD_OVERRIDE_PATH = Path("/etc/systemd/system/ssh.service.d/override.conf")
UFW_RULE_COMMENT = "lighthouse-lockdown"

SSH_HARDENING_KEYS = [
    "PermitRootLogin",
    "PasswordAuthentication",
    "PubkeyAuthentication",
    "MaxAuthTries",
    "LoginGraceTime",
    "MaxSessions",
    "KbdInteractiveAuthentication",
    "X11Forwarding",
]

DEFAULT_HARDENING = {
    "PermitRootLogin": "no",
    "PasswordAuthentication": "no",
    "PubkeyAuthentication": "yes",
    "MaxAuthTries": "3",
    "LoginGraceTime": "30",
    "MaxSessions": "4",
    "KbdInteractiveAuthentication": "no",
    "X11Forwarding": "no",
}

SSH_HARDENING_DESCRIPTIONS = {
    "PermitRootLogin": "Allow root user to SSH in (no/yes/prohibit-password)",
    "PasswordAuthentication": "Allow password-based SSH login (yes/no)",
    "PubkeyAuthentication": "Allow public-key SSH login (yes/no)",
    "MaxAuthTries": "Max failed auth attempts per connection (number)",
    "LoginGraceTime": "Seconds before unauth'd connection is dropped (number)",
    "MaxSessions": "Max concurrent sessions per network connection (number)",
    "KbdInteractiveAuthentication": "Allow PAM keyboard-interactive auth (yes/no)",
    "X11Forwarding": "Allow X11 GUI forwarding (yes/no)",
}

# ─── GitHub Update Config ────────────────────────────────────────────────────

GITHUB_REPO = "CobraTechLLC/Cobra_Tail"
GITHUB_BRANCH = "main"
GITHUB_RAW_BASE = f"https://raw.githubusercontent.com/{GITHUB_REPO}/{GITHUB_BRANCH}"

# Files that the updater will pull from GitHub
UPDATABLE_FILES = {
    "lighthouse.py": LIGHTHOUSE_PY,
    "lighthouse_launcher.py": LAUNCHER_PY,
    "version.txt": LIGHTHOUSE_DIR / "version.txt",
}

# ─── Terminal Helpers ────────────────────────────────────────────────────────

class Colors:
    BOLD = "\033[1m"
    DIM = "\033[2m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    RED = "\033[91m"
    CYAN = "\033[96m"
    MAGENTA = "\033[95m"
    RESET = "\033[0m"
    UNDERLINE = "\033[4m"


def clear_screen():
    os.system("clear" if os.name != "nt" else "cls")


def print_banner(subtitle: str = ""):
    """Print the Lighthouse banner."""
    c = Colors
    print()
    print(f"  {c.CYAN}{'═' * 56}{c.RESET}")
    print(f"  {c.CYAN}║{c.RESET}  {c.BOLD}THE LIGHTHOUSE{c.RESET} — Post-Quantum VPN Coordination Server")
    if subtitle:
        print(f"  {c.CYAN}║{c.RESET}  {c.DIM}{subtitle}{c.RESET}")
    print(f"  {c.CYAN}{'═' * 56}{c.RESET}")
    print()


def print_step(current: int, total: int, text: str):
    c = Colors
    print(f"\n  {c.YELLOW}[{current}/{total}]{c.RESET} {c.BOLD}{text}{c.RESET}")
    print(f"  {c.DIM}{'─' * 50}{c.RESET}")


def print_success(text: str):
    print(f"  {Colors.GREEN}✓{Colors.RESET} {text}")


def print_warn(text: str):
    print(f"  {Colors.YELLOW}!{Colors.RESET} {text}")


def print_error(text: str):
    print(f"  {Colors.RED}✗{Colors.RESET} {text}")


def print_info(text: str):
    print(f"  {Colors.DIM}→{Colors.RESET} {text}")


def prompt(question: str, default: str = "") -> str:
    """Ask the user a question with an optional default."""
    c = Colors
    if default:
        display = f"  {question} {c.DIM}[{default}]{c.RESET}: "
    else:
        display = f"  {question}: "
    answer = input(display).strip()
    return answer if answer else default


def prompt_confirm(question: str, default_yes: bool = True) -> bool:
    """Ask a yes/no question."""
    suffix = "[Y/n]" if default_yes else "[y/N]"
    answer = input(f"  {question} {suffix}: ").strip().lower()
    if not answer:
        return default_yes
    return answer in ("y", "yes")


def prompt_choice(options: list[str], question: str = "Select an option") -> int:
    """Show numbered options and return the selected index."""
    for i, opt in enumerate(options):
        print(f"  [{i + 1}] {opt}")
    print()
    while True:
        try:
            choice = int(input(f"  {question}: "))
            if 1 <= choice <= len(options):
                return choice - 1
        except (ValueError, EOFError):
            pass
        print_error(f"Enter a number between 1 and {len(options)}")


def wait_for_key():
    """Pause until the user presses Enter."""
    input(f"\n  {Colors.DIM}Press Enter to continue...{Colors.RESET}")


# ─── Network Detection ──────────────────────────────────────────────────────


def detect_lan_ip() -> str:
    """Auto-detect the device's LAN IP address."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return ""


def detect_public_ip() -> str:
    """Auto-detect public IP via STUN, with HTTP fallback."""
    # Try STUN first (fast, no dependencies)
    for host, port in [("stun.l.google.com", 19302), ("stun.cloudflare.com", 3478)]:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(3)
            txn_id = os.urandom(12)
            msg = struct.pack("!HHI", 0x0001, 0, 0x2112A442) + txn_id
            sock.sendto(msg, (host, port))
            data, _ = sock.recvfrom(1024)
            sock.close()

            pos = 20
            while pos < len(data) - 4:
                attr_type = struct.unpack("!H", data[pos:pos + 2])[0]
                attr_len = struct.unpack("!H", data[pos + 2:pos + 4])[0]
                if attr_type == 0x0020:  # XOR-MAPPED-ADDRESS
                    if data[pos + 5] == 0x01:
                        xor_ip = struct.unpack("!I", data[pos + 8:pos + 12])[0]
                        ip_int = xor_ip ^ 0x2112A442
                        return socket.inet_ntoa(struct.pack("!I", ip_int))
                pos += 4 + attr_len
                if attr_len % 4:
                    pos += 4 - (attr_len % 4)
        except Exception:
            continue

    # HTTP fallback
    try:
        import urllib.request
        return urllib.request.urlopen("https://api.ipify.org", timeout=5).read().decode().strip()
    except Exception:
        return ""


# ─── Service Management ─────────────────────────────────────────────────────


def is_service_installed() -> bool:
    """Check if the systemd service unit file exists."""
    return SERVICE_PATH.exists()


def is_service_running() -> bool:
    """Check if the Lighthouse systemd service is currently running."""
    try:
        result = subprocess.run(
            ["systemctl", "is-active", SERVICE_NAME],
            capture_output=True, text=True, timeout=5,
        )
        return result.stdout.strip() == "active"
    except Exception:
        return False


def is_service_enabled() -> bool:
    """Check if the service is enabled for boot."""
    try:
        result = subprocess.run(
            ["systemctl", "is-enabled", SERVICE_NAME],
            capture_output=True, text=True, timeout=5,
        )
        return result.stdout.strip() == "enabled"
    except Exception:
        return False


def get_peer_counts() -> tuple[int, int]:
    """Query the database for total and online peer counts. Returns (total, online)."""
    if not DB_PATH.exists():
        return 0, 0
    try:
        import sqlite3
        conn = sqlite3.connect(str(DB_PATH))
        total = conn.execute("SELECT COUNT(*) FROM peers").fetchone()[0]
        cutoff = time.time() - 120
        online = conn.execute(
            "SELECT COUNT(*) FROM peers WHERE last_seen > ?", (cutoff,)
        ).fetchone()[0]
        conn.close()
        return total, online
    except Exception:
        return 0, 0


def get_cert_fingerprint() -> str:
    """Read the TLS cert fingerprint."""
    if not CERT_PATH.exists():
        return ""
    try:
        import hashlib
        from cryptography import x509
        from cryptography.hazmat.primitives.serialization import Encoding
        cert_pem = CERT_PATH.read_bytes()
        cert = x509.load_pem_x509_certificate(cert_pem)
        der_bytes = cert.public_bytes(Encoding.DER)
        return hashlib.sha256(der_bytes).hexdigest()
    except Exception:
        return ""


def get_cert_days_remaining() -> int:
    """Get days until TLS cert expires."""
    try:
        from cryptography import x509
        import datetime as dt
        cert_pem = CERT_PATH.read_bytes()
        cert = x509.load_pem_x509_certificate(cert_pem)
        now = dt.datetime.now(dt.timezone.utc)
        return (cert.not_valid_after_utc - now).days
    except Exception:
        return -1


# ─── Config Generation ───────────────────────────────────────────────────────


def generate_config(
    public_ip: str,
    lan_ip: str,
    external_port: int,
    internal_port: int,
    wg_port: int,
    wstunnel_port: int = 443,
) -> str:
    """Generate a complete config.yaml from user inputs."""
    return textwrap.dedent(f"""\
        # ─────────────────────────────────────────────────────────────
        # THE LIGHTHOUSE — Configuration
        # Post-Quantum VPN Coordination Server
        # ─────────────────────────────────────────────────────────────
        # Generated by lighthouse_launcher.py
        # Edit with: lighthouse_launcher.py → Edit Config

        # ─── Server ──────────────────────────────────────────────────
        server_url: "https://{public_ip}:{external_port}"
        local_server_url: "https://{lan_ip}:{internal_port}"
        listen_addr: "0.0.0.0"
        listen_port: {internal_port}

        # ─── TLS ─────────────────────────────────────────────────────
        tls:
          enabled: true
          cert_file: "{CERT_PATH}"
          key_file: "{KEY_PATH}"
          cert_fingerprint: ""
          cert_days: 365
          cert_subject: "The Lighthouse"

        # ─── Security ────────────────────────────────────────────────
        # Every device must present the secret it was issued at
        # enrollment. Only set allow_unauthenticated_lan to true while
        # upgrading devices enrolled by an older version.
        security:
          allow_unauthenticated_lan: false

        # ─── Vault UART Link ────────────────────────────────────────
        vault_uart:
          enabled: true
          device: "/dev/ttyAMA0"
          baud_rate: 115200

        # ─── WireGuard ───────────────────────────────────────────────
        wireguard:
          listen_port: {wg_port}
          address_pool: "10.100.0.0/24"
          server_address: "10.100.0.1/24"
          interface: "wg0"
          dns:
            - "1.1.1.1"
            - "9.9.9.9"
          exit_node: true
          key_dir: "{WG_KEY_DIR}"

        # ─── wstunnel TCP Fallback ───────────────────────────────────
        # Wraps WireGuard UDP inside TCP WebSocket for clients on
        # UDP-hostile networks (public wifi, corporate firewalls).
        wstunnel:
          enabled: true
          listen_port: {wstunnel_port}
          forward_to: "127.0.0.1:{wg_port}"

        # ─── Post-Quantum Crypto ────────────────────────────────────
        pqc:
          algorithm: "ML-KEM-1024"
          key_rotation_hours: 24

        # ─── Persistence ─────────────────────────────────────────────
        database:
          path: "{DB_PATH}"

        # ─── LAN Peer Discovery ─────────────────────────────────────
        discovery:
          enabled: true
          broadcast_port: 5391
          broadcast_interval: 30

        # ─── Peers ───────────────────────────────────────────────────
        peer_timeout: 120
        max_clients: 25

        # ─── Mesh Networking ─────────────────────────────────────────
        mesh:
          enabled: true
          address_pool: "10.200.0.0/24"
          wg_listen_port: 51821
          auto_accept: true
          max_peers: 10

        # ─── Logging ─────────────────────────────────────────────────
        log:
          level: "info"
    """)


def generate_service_unit() -> str:
    """Generate the systemd service unit file."""
    return textwrap.dedent(f"""\
        [Unit]
        Description=The Lighthouse — Post-Quantum VPN Coordination Server
        After=network-online.target
        Wants=network-online.target

        [Service]
        Type=simple
        ExecStart=/usr/bin/python3 {LIGHTHOUSE_PY} serve --config {CONFIG_PATH}
        WorkingDirectory={LIGHTHOUSE_DIR}
        Restart=on-failure
        RestartSec=5
        StandardOutput=journal
        StandardError=journal

        [Install]
        WantedBy=multi-user.target
    """)


# ─── First-Run Wizard (A1) ──────────────────────────────────────────────────


def run_wizard():
    """Interactive first-time setup wizard."""
    clear_screen()
    print_banner("First-Time Setup")

    c = Colors
    print(f"  Welcome! This wizard will configure your Lighthouse server.")
    print(f"  It will create the config file, generate a TLS certificate,")
    print(f"  and get everything ready for your first client to connect.")
    print()
    print(f"  {c.DIM}Standard file locations:{c.RESET}")
    print(f"  {c.DIM}  Config:      {CONFIG_PATH}{c.RESET}")
    print(f"  {c.DIM}  TLS cert:    {CERT_PATH}{c.RESET}")
    print(f"  {c.DIM}  Database:    {DB_PATH}{c.RESET}")
    print(f"  {c.DIM}  WG keys:     {WG_KEY_DIR}{c.RESET}")
    print()

    if not prompt_confirm("Ready to begin?"):
        print_info("Setup cancelled.")
        return False

    total_steps = 8

    # ── Step 1: LAN IP ───────────────────────────────────────────────────
    print_step(1, total_steps, "Device LAN IP")
    detected_lan = detect_lan_ip()
    if detected_lan:
        print_info(f"Auto-detected LAN IP: {c.BOLD}{detected_lan}{c.RESET}")
        lan_ip = prompt("Confirm or enter a different LAN IP", detected_lan)
    else:
        print_warn("Could not auto-detect LAN IP.")
        lan_ip = prompt("Enter this device's LAN IP (e.g., YOUR_LIGHTHOUSE_IP)")

    if not lan_ip:
        print_error("LAN IP is required.")
        return False

    print()
    print(f"  {c.YELLOW}ACTION REQUIRED:{c.RESET} Reserve this IP ({c.BOLD}{lan_ip}{c.RESET}) as a static/DHCP")
    print(f"  reservation on your router so it never changes.")
    print()
    if not prompt_confirm("Have you reserved (or will you reserve) this IP?"):
        print_warn("You should reserve this IP before connecting clients.")

    # ── Step 2: Public IP ────────────────────────────────────────────────
    print_step(2, total_steps, "Router Public IPv4")
    print_info("Detecting public IP via STUN...")
    detected_public = detect_public_ip()
    if detected_public:
        print_info(f"Auto-detected public IP: {c.BOLD}{detected_public}{c.RESET}")
        public_ip = prompt("Confirm or enter a different public IP", detected_public)
    else:
        print_warn("Could not auto-detect public IP.")
        print_info("Find it at https://whatismyip.com or your router admin page.")
        public_ip = prompt("Enter your router's public IPv4")

    if not public_ip:
        print_error("Public IP is required.")
        return False

    # ── Step 3: API Port Forwarding (TCP) ────────────────────────────────
    print_step(3, total_steps, "API Port Forwarding (TCP)")
    print()
    print(f"  You need to forward a {c.BOLD}TCP{c.RESET} port on your router to this device.")
    print(f"  This is how remote clients reach the Lighthouse API.")
    print()
    print(f"  Example: Router forwards external port 9443 → {lan_ip}:8443")
    print()

    external_port_str = prompt("What EXTERNAL TCP port did you (or will you) forward?", "9443")
    external_port = int(external_port_str)

    internal_port_str = prompt("What INTERNAL TCP port does it forward TO?", "8443")
    internal_port = int(internal_port_str)

    print()
    print(f"  {c.YELLOW}ACTION REQUIRED:{c.RESET} Forward TCP port {c.BOLD}{external_port}{c.RESET} on your")
    print(f"  router to {c.BOLD}{lan_ip}:{internal_port}{c.RESET}")

    # ── Step 4: WireGuard Port (UDP) ─────────────────────────────────────
    print_step(4, total_steps, "WireGuard Port Forwarding (UDP)")
    print()
    print(f"  WireGuard needs a {c.BOLD}UDP{c.RESET} port forwarded for the VPN tunnel.")
    print()

    wg_port_str = prompt("What UDP port for WireGuard?", "51820")
    wg_port = int(wg_port_str)

    print()
    print(f"  {c.YELLOW}ACTION REQUIRED:{c.RESET} Forward UDP port {c.BOLD}{wg_port}{c.RESET} on your")
    print(f"  router to {c.BOLD}{lan_ip}:{wg_port}{c.RESET}")

    # ── Step 5: wstunnel TCP Fallback ────────────────────────────────
    print_step(5, total_steps, "wstunnel TCP Fallback")
    print()
    print(f"  wstunnel lets clients on UDP-hostile networks (public wifi,")
    print(f"  corporate firewalls) connect by wrapping WireGuard UDP inside")
    print(f"  a TCP WebSocket. Port 443 works on almost every network.")
    print()

    wstunnel_port_str = prompt("What TCP port for wstunnel fallback?", "443")
    wstunnel_port = int(wstunnel_port_str)

    print()
    print(f"  {c.YELLOW}ACTION REQUIRED:{c.RESET} Forward TCP port {c.BOLD}{wstunnel_port}{c.RESET} on your")
    print(f"  router to {c.BOLD}{lan_ip}:{wstunnel_port}{c.RESET}  (wstunnel fallback)")

    # ── Step 6: Summary & Confirmation ───────────────────────────────
    print_step(6, total_steps, "Configuration Summary")
    print()
    print(f"  {c.BOLD}Public URL:{c.RESET}       https://{public_ip}:{external_port}")
    print(f"  {c.BOLD}Local URL:{c.RESET}        https://{lan_ip}:{internal_port}")
    print(f"  {c.BOLD}Listen port:{c.RESET}      {internal_port} (TCP)")
    print(f"  {c.BOLD}WireGuard port:{c.RESET}   {wg_port} (UDP)")
    print(f"  {c.BOLD}wstunnel port:{c.RESET}    {wstunnel_port} (TCP)")
    print(f"  {c.BOLD}VPN subnet:{c.RESET}       10.100.0.0/24")
    print(f"  {c.BOLD}Mesh subnet:{c.RESET}      10.200.0.0/24")
    print(f"  {c.BOLD}PQC algorithm:{c.RESET}    ML-KEM-1024")
    print(f"  {c.BOLD}Key rotation:{c.RESET}     Every 24 hours")
    print()

    port_summary = (
        f"\n  {c.BOLD}Port forwarding checklist:{c.RESET}\n"
        f"    TCP {external_port} → {lan_ip}:{internal_port}  (API)\n"
        f"    UDP {wg_port} → {lan_ip}:{wg_port}  (WireGuard)\n"
        f"    TCP {wstunnel_port} → {lan_ip}:{wstunnel_port}  (wstunnel fallback)\n"
    )
    print(port_summary)

    if not prompt_confirm("Write this configuration?"):
        print_info("Setup cancelled. No files were changed.")
        return False

    # ── Step 7: Create Directories & Write Config ────────────────────────
    print_step(7, total_steps, "Writing Configuration")

    # Create all directories
    for d in [LIGHTHOUSE_DIR, CONFIG_DIR, WG_KEY_DIR, DATA_DIR]:
        d.mkdir(parents=True, exist_ok=True)
        print_success(f"Created {d}")

    # Lock down sensitive directories
    os.chmod(WG_KEY_DIR, 0o700)
    os.chmod(CONFIG_DIR, 0o755)

    # Write config.yaml
    config_text = generate_config(public_ip, lan_ip, external_port, internal_port, wg_port, wstunnel_port)
    CONFIG_PATH.write_text(config_text)
    os.chmod(CONFIG_PATH, 0o600)
    print_success(f"Config written to {CONFIG_PATH}")

    # Copy lighthouse.py to /opt/lighthouse/ if not already there
    _ensure_lighthouse_installed()

    # ── Step 8: Generate TLS Certificate ─────────────────────────────────
    print_step(8, total_steps, "Generating TLS Certificate")
    print_info("Generating self-signed TLS certificate...")

    try:
        result = subprocess.run(
            ["python3", str(LIGHTHOUSE_PY), "--config", str(CONFIG_PATH), "generate-cert"],
            capture_output=True, text=True, timeout=30,
        )
        if result.returncode == 0:
            print_success("TLS certificate generated")
        else:
            print_error(f"Certificate generation failed: {result.stderr.strip()}")
            print_info("You can generate it later from the management menu.")
    except FileNotFoundError:
        print_error(f"lighthouse.py not found at {LIGHTHOUSE_PY}")
        print_info("Copy lighthouse.py to /opt/lighthouse/ and try again.")
        return False
    except Exception as e:
        print_error(f"Certificate generation failed: {e}")
        return False

    # Read and display the fingerprint
    fingerprint = get_cert_fingerprint()

    # ── Setup Complete ───────────────────────────────────────────────────
    print()
    print(f"  {c.GREEN}{'═' * 56}{c.RESET}")
    print(f"  {c.GREEN}║{c.RESET}  {c.BOLD}SETUP COMPLETE{c.RESET}")
    print(f"  {c.GREEN}{'═' * 56}{c.RESET}")
    print()

    if fingerprint:
        print(f"  {c.BOLD}TLS Certificate Fingerprint:{c.RESET}")
        print(f"  {c.CYAN}{fingerprint}{c.RESET}")
        print()
        print(f"  {c.DIM}Give this fingerprint to your clients — it's how they{c.RESET}")
        print(f"  {c.DIM}verify they're talking to your Lighthouse.{c.RESET}")

    print()
    print(f"  {c.BOLD}Next steps:{c.RESET}")
    print(f"    1. Forward the ports listed above on your router")
    print(f"    2. Start the Lighthouse from the management menu")
    print(f"    3. Add your first node with 'Add Node'")
    print(f"    4. Run the enrollment command on your client device")
    print()

    wait_for_key()
    return True


def _ensure_lighthouse_installed():
    """Copy lighthouse.py to /opt/lighthouse/ if it's not already there."""
    if LIGHTHOUSE_PY.exists():
        return

    # Look for lighthouse.py in common locations
    search_paths = [
        Path(__file__).parent / "lighthouse.py",
        Path.cwd() / "lighthouse.py",
        Path.home() / "lighthouse.py",
    ]

    for src in search_paths:
        if src.exists():
            LIGHTHOUSE_DIR.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, LIGHTHOUSE_PY)
            os.chmod(LIGHTHOUSE_PY, 0o755)
            print_success(f"Copied lighthouse.py from {src} to {LIGHTHOUSE_PY}")
            return

    print_warn(f"lighthouse.py not found. Copy it to {LIGHTHOUSE_PY} manually.")


# ─── GitHub Update Mechanism ─────────────────────────────────────────────────


def get_local_version() -> str:
    """Read the locally installed version."""
    if VERSION_FILE.exists():
        return VERSION_FILE.read_text().strip()
    return VERSION


def get_remote_version() -> str | None:
    """Fetch the latest version string from GitHub."""
    url = f"{GITHUB_RAW_BASE}/version.txt"
    try:
        import urllib.request
        resp = urllib.request.urlopen(url, timeout=10)
        return resp.read().decode().strip()
    except Exception as e:
        log_debug(f"Failed to check remote version: {e}")
        return None


def log_debug(msg: str):
    """Debug logging helper — only prints if LIGHTHOUSE_DEBUG is set."""
    if os.environ.get("LIGHTHOUSE_DEBUG"):
        print(f"  {Colors.DIM}[debug] {msg}{Colors.RESET}")


def download_github_file(filename: str, dest: Path) -> bool:
    """Download a single file from the GitHub repo to the destination path."""
    url = f"{GITHUB_RAW_BASE}/{filename}"
    try:
        import urllib.request
        # Download to a temp file first, then validate and move
        tmp_path = dest.with_suffix(".tmp")
        urllib.request.urlretrieve(url, str(tmp_path))

        # Validate Python files by parsing them
        if filename.endswith(".py"):
            import ast
            try:
                ast.parse(tmp_path.read_text())
            except SyntaxError as e:
                print_error(f"Downloaded {filename} has syntax errors: {e}")
                tmp_path.unlink(missing_ok=True)
                return False

        # Backup existing file
        if dest.exists():
            backup = dest.with_suffix(f".bak.{int(time.time())}")
            shutil.copy2(dest, backup)
            log_debug(f"Backed up {dest} → {backup}")

        # Move temp file into place
        shutil.move(str(tmp_path), str(dest))
        os.chmod(dest, 0o755)
        return True

    except Exception as e:
        print_error(f"Failed to download {filename}: {e}")
        # Clean up temp file if it exists
        tmp_path = dest.with_suffix(".tmp")
        if tmp_path.exists():
            tmp_path.unlink()
        return False


def check_for_updates() -> tuple[str, str, bool]:
    """
    Check if updates are available from GitHub.
    Returns (local_version, remote_version, update_available).
    """
    local = get_local_version()
    remote = get_remote_version()

    if remote is None:
        return local, "unknown", False

    # Simple string comparison — assumes semantic versioning
    update_available = remote != local
    return local, remote, update_available


def perform_update() -> bool:
    """
    Download and install the latest files from GitHub.
    Returns True if any files were updated.
    """
    c = Colors
    updated_count = 0
    failed_count = 0

    print_info("Downloading latest files from GitHub...")
    print_info(f"Repository: {GITHUB_REPO} ({GITHUB_BRANCH} branch)")
    print()

    for filename, dest_path in UPDATABLE_FILES.items():
        print(f"  Updating {filename}...", end=" ", flush=True)
        if download_github_file(filename, dest_path):
            print(f"{c.GREEN}OK{c.RESET}")
            updated_count += 1
        else:
            print(f"{c.RED}FAILED{c.RESET}")
            failed_count += 1

    # Update version.txt
    remote_version = get_remote_version()
    if remote_version:
        VERSION_FILE.write_text(remote_version)
        print(f"  Updating version.txt...", end=" ")
        print(f"{c.GREEN}OK{c.RESET} (v{remote_version})")

    print()
    if failed_count == 0:
        print_success(f"Updated {updated_count} file(s) successfully.")
    else:
        print_warn(f"Updated {updated_count} file(s), {failed_count} failed.")

    return updated_count > 0


def menu_check_updates():
    """Check for available updates from GitHub."""
    clear_screen()
    print_banner("Check for Updates")

    c = Colors
    print_info("Checking GitHub for updates...")
    print()

    local_ver, remote_ver, available = check_for_updates()

    print(f"  {c.BOLD}Installed version:{c.RESET}  {local_ver}")
    print(f"  {c.BOLD}Latest version:{c.RESET}     {remote_ver}")
    print()

    if remote_ver == "unknown":
        print_error("Could not reach GitHub. Check your internet connection.")
    elif available:
        print(f"  {c.GREEN}Update available!{c.RESET} ({local_ver} → {remote_ver})")
        print()
        if prompt_confirm("Download and install the update?"):
            menu_update_from_github()
            return
    else:
        print_success("You're running the latest version.")

    wait_for_key()


def menu_update_from_github():
    """Download and install the latest files from GitHub."""
    clear_screen()
    print_banner("Update from GitHub")

    c = Colors
    running = is_service_running()

    if running:
        print_warn("The Lighthouse is currently running.")
        print_info("It will be restarted after the update.")
        print()

    if not prompt_confirm("Download latest files from GitHub?"):
        return

    print()
    updated = perform_update()

    if updated and running:
        print()
        if prompt_confirm("Restart the Lighthouse to apply updates?"):
            if is_service_installed():
                subprocess.run(["systemctl", "restart", SERVICE_NAME], timeout=15)
                time.sleep(2)
                if is_service_running():
                    print_success("Lighthouse restarted with updated code.")
                else:
                    print_error("Restart failed. Check: journalctl -u lighthouse -e")
            else:
                print_info("Kill the running process and start it again from the menu.")

    if updated:
        print()
        print_warn("The launcher itself was updated. Restart it to use the new version.")
        print_info("Just exit and run 'lighthouse' again.")

    wait_for_key()


# ─── SSH Lockdown Helpers ────────────────────────────────────────────────────


def _ufw_installed() -> bool:
    return shutil.which("ufw") is not None


def _ensure_ufw_installed() -> bool:
    """Install UFW via apt if missing. Returns True if available after."""
    if _ufw_installed():
        return True
    if not shutil.which("apt-get"):
        print_error("UFW is not installed and apt-get is unavailable.")
        print_info("Install UFW manually for your distro, then re-run this option.")
        return False
    print_info("Installing UFW via apt...")
    try:
        subprocess.run(["apt-get", "update"], timeout=60, check=False)
        result = subprocess.run(
            ["apt-get", "install", "-y", "ufw"],
            timeout=180, capture_output=True, text=True,
        )
        if result.returncode != 0:
            print_error(f"apt-get install ufw failed: {result.stderr.strip()}")
            return False
    except Exception as e:
        print_error(f"Failed to install UFW: {e}")
        return False
    if not _ufw_installed():
        print_error("UFW install reported success but `ufw` not found on PATH.")
        return False
    print_success("UFW installed.")
    return True


def _detect_wg_iface_and_ip() -> tuple[str, str, str]:
    """Best-effort detection. Returns (interface, ip, subnet)."""
    iface, ip, subnet = WG_INTERFACE_DEFAULT, WG_LIGHTHOUSE_IP_DEFAULT, WG_SUBNET_DEFAULT
    try:
        out = subprocess.run(
            ["wg", "show", "interfaces"],
            capture_output=True, text=True, timeout=5,
        ).stdout.strip()
        ifaces = out.split()
        for cand in ifaces:
            if cand.startswith("wg"):
                iface = cand
                break
        else:
            if ifaces:
                iface = ifaces[0]
    except Exception:
        pass
    try:
        out = subprocess.run(
            ["ip", "-4", "-o", "addr", "show", "dev", iface],
            capture_output=True, text=True, timeout=5,
        ).stdout.strip()
        for part in out.split():
            if "/" in part and "." in part:
                ip = part.split("/")[0]
                octets = ip.split(".")
                subnet = f"{octets[0]}.{octets[1]}.{octets[2]}.0/24"
                break
    except Exception:
        pass
    return iface, ip, subnet


def _check_ssh_lockdown_status() -> dict:
    """Check current state of the lockdown components."""
    state = {
        "ufw_installed": _ufw_installed(),
        "ufw_active": False,
        "sshd_dropin": SSHD_DROPIN_PATH.exists(),
        "systemd_override": SSHD_OVERRIDE_PATH.exists(),
        "ssh_running": False,
        "ssh_bound_to_mesh": False,
    }
    if state["ufw_installed"]:
        try:
            out = subprocess.run(
                ["ufw", "status"], capture_output=True, text=True, timeout=5,
            ).stdout
            state["ufw_active"] = "Status: active" in out
        except Exception:
            pass
    try:
        result = subprocess.run(
            ["systemctl", "is-active", "ssh"],
            capture_output=True, text=True, timeout=5,
        )
        state["ssh_running"] = result.stdout.strip() == "active"
    except Exception:
        pass
    try:
        out = subprocess.run(
            ["ss", "-tlnp"], capture_output=True, text=True, timeout=5,
        ).stdout
        for line in out.splitlines():
            # Any sshd socket bound to a 10.x (VPN) address, whatever the port
            if "sshd" in line and any(f.startswith("10.") for f in line.split()):
                state["ssh_bound_to_mesh"] = True
                break
    except Exception:
        pass
    return state


def _ufw_remove_managed_rules() -> None:
    """Remove all UFW rules tagged with our comment. Used before re-apply and on revert."""
    try:
        out = subprocess.run(
            ["ufw", "status", "numbered"],
            capture_output=True, text=True, timeout=5,
        ).stdout
        rule_nums = []
        for line in out.splitlines():
            if UFW_RULE_COMMENT not in line:
                continue
            stripped = line.strip()
            if not stripped.startswith("["):
                continue
            end = stripped.find("]")
            if end <= 0:
                continue
            try:
                rule_nums.append(int(stripped[1:end].strip()))
            except ValueError:
                continue
        # Delete from highest to lowest so index numbers don't shift under us
        for num in sorted(rule_nums, reverse=True):
            subprocess.run(
                ["ufw", "--force", "delete", str(num)],
                capture_output=True, timeout=10,
            )
    except Exception:
        pass


def _prompt_hardening_settings(defaults: dict) -> dict:
    """Walk through each hardening setting and let the user override."""
    c = Colors
    settings = dict(defaults)
    print()
    print(f"  {c.BOLD}SSH hardening settings:{c.RESET}")
    print(f"  {c.DIM}Press Enter to accept the default in [brackets].{c.RESET}")
    print()
    for key in SSH_HARDENING_KEYS:
        desc = SSH_HARDENING_DESCRIPTIONS.get(key, key)
        print(f"  {c.DIM}{desc}{c.RESET}")
        settings[key] = prompt(f"  {key}", settings[key])
        print()
    return settings


def _apply_ssh_lockdown(iface: str, lighthouse_ip: str, subnets: list,
                       ssh_port: int, settings: dict) -> bool:
    """Apply the SSH lockdown. Returns True on success."""
    if not _ensure_ufw_installed():
        return False

    # Make sure wg interface is up before binding sshd (the race-condition bug)
    iface_up = False
    try:
        result = subprocess.run(
            ["ip", "-o", "link", "show", "dev", iface],
            capture_output=True, text=True, timeout=5,
        )
        iface_up = result.returncode == 0 and "state UP" in result.stdout
    except Exception:
        pass
    if not iface_up:
        print_warn(f"WireGuard interface '{iface}' is not up.")
        print_info("Start the Lighthouse first, then re-run this option.")
        print_info("Otherwise sshd will fail to bind right now.")
        if not prompt_confirm("Proceed anyway?", default_yes=False):
            return False

    # sshd drop-in
    dropin_lines = [
        "# Managed by lighthouse_launcher — SSH lockdown for mesh-only access.",
        "# Remove this file (or use the launcher's revert option) to undo.",
        f"Port {ssh_port}",
        f"ListenAddress {lighthouse_ip}",
        "ListenAddress 127.0.0.1",
    ]
    for key in SSH_HARDENING_KEYS:
        if key in settings:
            dropin_lines.append(f"{key} {settings[key]}")
    dropin_lines.append("")

    SSHD_DROPIN_PATH.parent.mkdir(parents=True, exist_ok=True)
    SSHD_DROPIN_PATH.write_text("\n".join(dropin_lines))
    os.chmod(SSHD_DROPIN_PATH, 0o644)
    print_success(f"Wrote sshd drop-in: {SSHD_DROPIN_PATH}")

    # Warn if cloud-init drop-in disables password auth and the user wanted it on
    if settings.get("PasswordAuthentication") == "yes":
        try:
            for p in sorted(Path("/etc/ssh/sshd_config.d").glob("*.conf")):
                if p == SSHD_DROPIN_PATH:
                    continue
                if "PasswordAuthentication no" in p.read_text():
                    print_warn(f"{p} also sets PasswordAuthentication=no and may")
                    print_warn("override ours (load order). Edit/remove that line")
                    print_warn("if password login fails.")
                    break
        except Exception:
            pass

    # systemd override — fixes the boot race against wg-quick
    override_lines = [
        "[Unit]",
        f"After=wg-quick@{iface}.service network-online.target",
        f"Wants=wg-quick@{iface}.service",
        "",
        "[Service]",
        "Restart=on-failure",
        "RestartSec=5",
        "",
    ]
    SSHD_OVERRIDE_PATH.parent.mkdir(parents=True, exist_ok=True)
    SSHD_OVERRIDE_PATH.write_text("\n".join(override_lines))
    os.chmod(SSHD_OVERRIDE_PATH, 0o644)
    print_success(f"Wrote systemd override: {SSHD_OVERRIDE_PATH}")

    subprocess.run(["systemctl", "daemon-reload"], timeout=10)
    result = subprocess.run(
        ["systemctl", "restart", "ssh"],
        capture_output=True, text=True, timeout=15,
    )
    if result.returncode != 0:
        print_error(f"sshd restart failed: {result.stderr.strip()}")
        print_info("Check: journalctl -u ssh -e")
        return False
    print_success("sshd restarted.")

    # UFW rules — clean managed rules first so re-apply is idempotent
    _ufw_remove_managed_rules()

    # Use the ports from config.yaml — hardcoding 8443 blocked the API for
    # anyone whose internal listen_port is something else.
    ports = _lighthouse_ports_from_config()
    base_rules = [
        ["ufw", "allow", f"{ports['wg_udp']}/udp", "comment", UFW_RULE_COMMENT],
        ["ufw", "allow", f"{ports['api_tcp']}/tcp", "comment", UFW_RULE_COMMENT],
        ["ufw", "allow", "in", "on", iface, "comment", UFW_RULE_COMMENT],
    ]
    if ports["wstunnel_tcp"]:
        base_rules.append(["ufw", "allow", f"{ports['wstunnel_tcp']}/tcp",
                           "comment", UFW_RULE_COMMENT])
    for cmd in base_rules:
        subprocess.run(cmd, capture_output=True, timeout=10)

    for subnet in subnets:
        subprocess.run(
            ["ufw", "allow", "from", subnet, "to", "any",
             "port", str(ssh_port), "proto", "tcp",
             "comment", UFW_RULE_COMMENT],
            capture_output=True, timeout=10,
        )

    status = subprocess.run(
        ["ufw", "status"], capture_output=True, text=True, timeout=5,
    ).stdout
    if "Status: active" not in status:
        subprocess.run(["ufw", "--force", "enable"], capture_output=True, timeout=10)
        print_success("UFW enabled.")
    print_success("UFW rules applied.")
    return True


def _lighthouse_ports_from_config() -> dict:
    """Read the ports the Lighthouse actually uses from config.yaml.
    Falls back to the stock defaults if the config can't be read."""
    ports = {"api_tcp": 8443, "wg_udp": 51820, "wstunnel_tcp": 443}
    try:
        import yaml as _yaml
        cfg = _yaml.safe_load(CONFIG_PATH.read_text()) or {}
        ports["api_tcp"] = int(cfg.get("listen_port", ports["api_tcp"]))
        ports["wg_udp"] = int(cfg.get("wireguard", {}).get("listen_port", ports["wg_udp"]))
        ws = cfg.get("wstunnel", {}) or {}
        if ws.get("enabled", True):
            ports["wstunnel_tcp"] = int(ws.get("listen_port", ports["wstunnel_tcp"]))
        else:
            ports["wstunnel_tcp"] = None
    except Exception:
        pass
    return ports


def _restart_sshd() -> bool:
    """Restart sshd, handling both 'ssh' and 'sshd' unit names and
    socket-activated setups (where ssh.socket owns the listening port)."""
    subprocess.run(["systemctl", "daemon-reload"], timeout=10)
    # If ssh.socket is active it holds the port and ignores ListenAddress/Port
    # from sshd_config — restart it too so the default port 22 comes back.
    sock = subprocess.run(["systemctl", "is-active", "ssh.socket"],
                          capture_output=True, text=True, timeout=5)
    if sock.stdout.strip() == "active":
        subprocess.run(["systemctl", "restart", "ssh.socket"],
                       capture_output=True, timeout=15)
    for unit in ("ssh", "sshd"):
        result = subprocess.run(["systemctl", "restart", unit],
                                capture_output=True, text=True, timeout=15)
        if result.returncode == 0:
            return True
    print_error(f"sshd restart failed: {result.stderr.strip()}")
    print_info("Check: journalctl -u ssh -e")
    return False


def _revert_ssh_lockdown(disable_ufw: bool = True) -> None:
    """Undo the SSH lockdown so SSH works normally again (port 22, all interfaces).

    The old revert removed the sshd drop-in and the tagged UFW rules but left
    UFW *enabled* with its default deny-incoming policy. That meant sshd went
    back to port 22 while UFW silently blocked port 22 (and, with the tagged
    rules gone, the Lighthouse API/WireGuard ports too) — so you still could
    not SSH in, and remote clients could not reach the Lighthouse either.
    """
    # 1. sshd drop-in + systemd override
    for path in (SSHD_DROPIN_PATH, SSHD_OVERRIDE_PATH):
        if path.exists():
            path.unlink()
            print_success(f"Removed {path}")

    # 2. Firewall
    if _ufw_installed():
        _ufw_remove_managed_rules()
        print_success(f"Removed UFW rules tagged '{UFW_RULE_COMMENT}'.")
        if disable_ufw:
            subprocess.run(["ufw", "--force", "disable"], capture_output=True, timeout=10)
            print_success("UFW disabled (back to the pre-lockdown firewall state).")
        else:
            # Keep UFW on, but open SSH and every port the Lighthouse needs.
            ports = _lighthouse_ports_from_config()
            rules = [
                ["ufw", "allow", "22/tcp", "comment", "lighthouse-ssh"],
                ["ufw", "allow", f"{ports['api_tcp']}/tcp", "comment", "lighthouse-api"],
                ["ufw", "allow", f"{ports['wg_udp']}/udp", "comment", "lighthouse-wg"],
            ]
            if ports["wstunnel_tcp"]:
                rules.append(["ufw", "allow", f"{ports['wstunnel_tcp']}/tcp",
                              "comment", "lighthouse-wstunnel"])
            for cmd in rules:
                subprocess.run(cmd, capture_output=True, timeout=10)
            print_success(f"UFW kept on; allowed 22/tcp, {ports['api_tcp']}/tcp, "
                          f"{ports['wg_udp']}/udp"
                          + (f", {ports['wstunnel_tcp']}/tcp" if ports["wstunnel_tcp"] else ""))

    # 3. Always restart sshd (even if the files were already gone, a stale
    #    sshd may still be bound to the wg IP only).
    if _restart_sshd():
        print_success("sshd restarted with default config (port 22, all interfaces).")

    # 4. Show what sshd is actually listening on so the user can confirm.
    try:
        out = subprocess.run(["ss", "-tlnp"], capture_output=True, text=True, timeout=5).stdout
        lines = [l for l in out.splitlines() if "sshd" in l]
        if lines:
            print_info("sshd is now listening on:")
            for l in lines:
                print(f"      {l.split()[3]}")
    except Exception:
        pass


# ─── Management Menu (A2) ───────────────────────────────────────────────────


def show_menu():
    """Main management menu loop."""
    while True:
        clear_screen()
        _draw_menu_header()
        _draw_menu_options()

        choice = prompt("Select an option")

        if choice == "1":
            menu_start_stop_service()
        elif choice == "2":
            menu_add_node()
        elif choice == "3":
            menu_list_nodes()
        elif choice == "4":
            menu_remove_node()
        elif choice == "5":
            menu_show_fingerprint()
        elif choice == "6":
            menu_regen_cert()
        elif choice == "7":
            menu_view_logs()
        elif choice == "8":
            menu_edit_config()
        elif choice == "9":
            menu_install_service()
        elif choice == "10":
            menu_rerun_wizard()
        elif choice == "11":
            menu_check_updates()
        elif choice == "12":
            menu_update_from_github()
        elif choice == "13":
            menu_ssh_lockdown()
        elif choice == "0":
            print_info("Goodbye.")
            break
        else:
            print_error("Invalid option.")
            time.sleep(0.5)


def _draw_menu_header():
    """Draw the menu header with live status."""
    c = Colors

    # Gather status
    running = is_service_running()
    installed = is_service_installed()
    total_peers, online_peers = get_peer_counts()
    fingerprint = get_cert_fingerprint()
    cert_days = get_cert_days_remaining()

    # Status line
    if running:
        if installed:
            status_str = f"{c.GREEN}RUNNING{c.RESET} {c.DIM}(systemd){c.RESET}"
        else:
            status_str = f"{c.GREEN}RUNNING{c.RESET}"
    else:
        status_str = f"{c.RED}STOPPED{c.RESET}"

    # Cert status
    if fingerprint:
        fp_short = fingerprint[:16] + "..."
        if cert_days < 30:
            cert_str = f"{fp_short} {c.YELLOW}({cert_days}d remaining){c.RESET}"
        else:
            cert_str = f"{fp_short} {c.DIM}({cert_days}d remaining){c.RESET}"
    else:
        cert_str = f"{c.RED}NOT GENERATED{c.RESET}"

    print()
    print(f"  {c.CYAN}{'═' * 56}{c.RESET}")
    print(f"  {c.CYAN}║{c.RESET}  {c.BOLD}THE LIGHTHOUSE{c.RESET} — Command Center  {c.DIM}v{get_local_version()}{c.RESET}")
    print(f"  {c.CYAN}║{c.RESET}")
    print(f"  {c.CYAN}║{c.RESET}  Status:       {status_str}")
    print(f"  {c.CYAN}║{c.RESET}  Peers:        {online_peers} online / {total_peers} total")
    print(f"  {c.CYAN}║{c.RESET}  Fingerprint:  {cert_str}")

    # wstunnel status
    import shutil as _shutil_check
    wstunnel_bin = None
    for p in ["/usr/local/bin/wstunnel", "/opt/lighthouse/wstunnel"]:
        if os.path.isfile(p) and os.access(p, os.X_OK):
            wstunnel_bin = p
            break
    if not wstunnel_bin:
        wstunnel_bin = _shutil_check.which("wstunnel")

    if wstunnel_bin:
        # Check if wstunnel process is running
        try:
            result = subprocess.run(
                ["pgrep", "-f", "wstunnel server"],
                capture_output=True, timeout=3,
            )
            if result.returncode == 0:
                ws_str = f"{c.GREEN}RUNNING{c.RESET}"
            else:
                ws_str = f"{c.YELLOW}STOPPED{c.RESET}"
        except Exception:
            ws_str = f"{c.YELLOW}STOPPED{c.RESET}"
    else:
        ws_str = f"{c.DIM}NOT INSTALLED{c.RESET}"
    print(f"  {c.CYAN}║{c.RESET}  wstunnel:     {ws_str}")

    if installed:
        enabled = is_service_enabled()
        boot_str = f"{c.GREEN}ON{c.RESET}" if enabled else f"{c.DIM}OFF{c.RESET}"
        print(f"  {c.CYAN}║{c.RESET}  Start on boot: {boot_str}")
    print(f"  {c.CYAN}{'═' * 56}{c.RESET}")
    print()


def _draw_menu_options():
    """Draw the menu options."""
    c = Colors
    running = is_service_running()
    installed = is_service_installed()

    # Dynamic start/stop label
    if running:
        start_label = f"{c.RED}Stop Lighthouse{c.RESET}"
    else:
        start_label = f"{c.GREEN}Start Lighthouse{c.RESET}"

    print(f"  [1]  {start_label}")
    print(f"  [2]  Add Node")
    print(f"  [3]  List Nodes")
    print(f"  [4]  Remove Node")
    print(f"  [5]  Show Cert Fingerprint")
    print(f"  [6]  Regenerate TLS Certificate")
    print(f"  [7]  View Logs")
    print(f"  [8]  Edit Config")

    if installed:
        print(f"  [9]  Manage System Service")
    else:
        print(f"  [9]  Install as System Service")

    print(f"  [10] Re-run Setup Wizard")
    print(f"  {c.DIM}─────────────────────────────{c.RESET}")
    print(f"  [11] Check for Updates")
    print(f"  [12] Update from GitHub")
    print(f"  {c.DIM}─────────────────────────────{c.RESET}")
    print(f"  [13] SSH Lockdown (mesh-only)")
    print(f"  [0]  Exit")
    print()


# ─── Menu Actions ────────────────────────────────────────────────────────────


def menu_start_stop_service():
    """Start or stop the Lighthouse."""
    running = is_service_running()
    installed = is_service_installed()

    if running:
        # Stop
        if not prompt_confirm("Stop the Lighthouse?"):
            return

        if installed:
            subprocess.run(["systemctl", "stop", SERVICE_NAME], timeout=10)
        else:
            # Try to find and kill the process
            subprocess.run(["pkill", "-f", "lighthouse.py serve"], timeout=5)

        time.sleep(1)
        if not is_service_running():
            print_success("Lighthouse stopped.")
        else:
            print_error("Failed to stop. Try: sudo systemctl stop lighthouse")
    else:
        # Start
        if installed:
            print_info("Starting via systemd...")
            subprocess.run(["systemctl", "start", SERVICE_NAME], timeout=10)
            time.sleep(2)
            if is_service_running():
                print_success("Lighthouse is running.")
                print_info("View logs: journalctl -u lighthouse -f")
            else:
                print_error("Failed to start. Check: journalctl -u lighthouse -e")
        else:
            # Start as foreground process
            print_info("Starting Lighthouse in foreground...")
            print_info("Press Ctrl+C to stop and return to menu.")
            print()
            try:
                proc = subprocess.Popen(
                    ["python3", str(LIGHTHOUSE_PY), "--config", str(CONFIG_PATH), "serve"],
                    cwd=str(LIGHTHOUSE_DIR),
                )
                proc.wait()
            except KeyboardInterrupt:
                proc.terminate()
                proc.wait(timeout=5)
                print()
                print_success("Lighthouse stopped.")
            return  # Skip wait_for_key since we're coming back from live output

    wait_for_key()


def menu_add_node():
    """Add a new node to the network."""
    clear_screen()
    print_banner("Add Node")

    name = prompt("Enter a name for this node (e.g., cobra1, laptop, phone)")
    if not name:
        print_error("Node name is required.")
        wait_for_key()
        return

    # Validate name: alphanumeric, hyphens, underscores
    if not all(c.isalnum() or c in "-_" for c in name):
        print_error("Node name can only contain letters, numbers, hyphens, and underscores.")
        wait_for_key()
        return

    print()
    print_info(f"Adding node '{name}'...")

    try:
        result = subprocess.run(
            ["python3", str(LIGHTHOUSE_PY), "--config", str(CONFIG_PATH), "add-node", name],
            capture_output=True, text=True, timeout=15,
        )
        print()
        # Print the output which includes the enrollment token and instructions
        for line in result.stdout.strip().split("\n"):
            print(f"  {line}")
        if result.stderr.strip():
            for line in result.stderr.strip().split("\n"):
                print(f"  {Colors.DIM}{line}{Colors.RESET}")
    except Exception as e:
        print_error(f"Failed to add node: {e}")

    print()
    wait_for_key()


def menu_list_nodes():
    """List all enrolled and pending nodes with online/offline status."""
    clear_screen()
    print_banner("Node List")

    if not DB_PATH.exists():
        print_error("Database not found. Start the Lighthouse first.")
        print()
        wait_for_key()
        return

    try:
        import sqlite3 as _sqlite3
        import yaml as _yaml

        # Load peer_timeout from config
        peer_timeout = 120
        if CONFIG_PATH.exists():
            try:
                cfg = _yaml.safe_load(CONFIG_PATH.read_text())
                peer_timeout = cfg.get("peer_timeout", 120)
            except Exception:
                pass

        conn = _sqlite3.connect(str(DB_PATH))
        conn.row_factory = _sqlite3.Row

        rows = conn.execute(
            "SELECT node_name, device_id, status, created_at, "
            "expires_at, used_at "
            "FROM enrollment_tokens ORDER BY created_at"
        ).fetchall()

        if not rows:
            print(f"  No nodes enrolled or pending.")
            print()
            wait_for_key()
            conn.close()
            return

        # Look up VPN and mesh addresses + last_seen from the peers table
        peer_info = {}
        for prow in conn.execute(
            "SELECT device_id, vpn_address, mesh_address, last_seen FROM peers"
        ).fetchall():
            peer_info[prow["device_id"]] = {
                "vpn": prow["vpn_address"] or "—",
                "mesh": prow["mesh_address"] or "—",
                "last_seen": prow["last_seen"] or 0,
            }

        conn.close()

        now = time.time()
        c = Colors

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
                    icon = f"{c.GREEN}●{c.RESET}"
                    ago = int(now - last_seen)
                    if ago < 60:
                        seen_str = f"{ago}s ago"
                    else:
                        seen_str = f"{ago // 60}m ago"
                    info = f"{c.GREEN}online{c.RESET} (seen {seen_str})"
                else:
                    icon = f"{c.RED}●{c.RESET}"
                    if last_seen:
                        ago = int(now - last_seen)
                        if ago < 3600:
                            seen_str = f"{ago // 60}m ago"
                        else:
                            seen_str = f"{ago // 3600}h ago"
                        info = f"{c.RED}offline{c.RESET} (last seen {seen_str})"
                    else:
                        info = f"{c.RED}offline{c.RESET} (never connected)"
            elif status == "pending":
                remaining = int(row["expires_at"] - now)
                mins = remaining // 60
                secs = remaining % 60
                icon = f"{c.YELLOW}○{c.RESET}"
                info = f"token valid for {mins}m {secs}s"
            elif status == "expired":
                icon = f"{c.RED}✗{c.RESET}"
                info = "token expired"
            else:
                icon = "?"
                info = status

            print(f"  {icon} {name:<16} {status:<12} {device_id:<18} {info_entry['vpn']:<16} {info_entry['mesh']:<16} {info}")

        print()
    except Exception as e:
        print_error(f"Failed to list nodes: {e}")
        print()

    wait_for_key()


def menu_remove_node():
    """Remove a node from the network."""
    clear_screen()
    print_banner("Remove Node")

    # Show current nodes first
    try:
        result = subprocess.run(
            ["python3", str(LIGHTHOUSE_PY), "--config", str(CONFIG_PATH), "list-nodes"],
            capture_output=True, text=True, timeout=15,
        )
        for line in result.stdout.strip().split("\n"):
            print(f"  {line}")
    except Exception:
        pass

    print()
    name = prompt("Enter the node name to remove (or leave blank to cancel)")
    if not name:
        return

    c = Colors
    print()
    print(f"  {c.RED}WARNING:{c.RESET} This will disconnect '{name}' from the network.")
    print(f"  Their device ID, VPN address, and mesh tunnels will be deleted.")
    if not prompt_confirm("Proceed?", default_yes=False):
        print_info("Cancelled.")
        wait_for_key()
        return

    try:
        result = subprocess.run(
            ["python3", str(LIGHTHOUSE_PY), "--config", str(CONFIG_PATH), "revoke-node", name],
            capture_output=True, text=True, timeout=15,
        )
        for line in result.stdout.strip().split("\n"):
            print(f"  {line}")
    except Exception as e:
        print_error(f"Failed to remove node: {e}")

    wait_for_key()


def menu_show_fingerprint():
    """Display the TLS certificate fingerprint."""
    clear_screen()
    print_banner("TLS Certificate")

    fingerprint = get_cert_fingerprint()
    cert_days = get_cert_days_remaining()
    c = Colors

    if fingerprint:
        print(f"  {c.BOLD}SHA-256 Fingerprint:{c.RESET}")
        print(f"  {c.CYAN}{fingerprint}{c.RESET}")
        print()
        print(f"  {c.BOLD}Expires in:{c.RESET} {cert_days} days")
        if cert_days < 30:
            print_warn("Certificate expires soon — regenerate with option [6].")
        print()
        print(f"  {c.BOLD}Client enrollment command:{c.RESET}")
        print()

        # Read config for URLs
        try:
            import yaml
            cfg = yaml.safe_load(CONFIG_PATH.read_text())
            public_url = cfg.get("server_url", "https://<ip>:<port>")
            local_url = cfg.get("local_server_url", "")
        except Exception:
            public_url = "https://<ip>:<port>"
            local_url = ""

        print(f"    python3 client.py enroll \\")
        print(f"      --token <TOKEN> \\")
        print(f"      --lighthouse-public {public_url}")
    else:
        print_error("No TLS certificate found.")
        print_info("Generate one with option [6] or re-run the setup wizard.")

    print()
    wait_for_key()


def menu_regen_cert():
    """Regenerate the TLS certificate."""
    c = Colors
    print()
    print(f"  {c.RED}WARNING:{c.RESET} Regenerating the certificate changes the fingerprint.")
    print(f"  All connected clients will need the new fingerprint to reconnect.")
    print()
    if not prompt_confirm("Regenerate the TLS certificate?", default_yes=False):
        return

    print_info("Regenerating TLS certificate...")
    try:
        result = subprocess.run(
            ["python3", str(LIGHTHOUSE_PY), "--config", str(CONFIG_PATH), "generate-cert"],
            capture_output=True, text=True, timeout=30,
        )
        if result.returncode == 0:
            print_success("Certificate regenerated.")
            fingerprint = get_cert_fingerprint()
            if fingerprint:
                print()
                print(f"  {c.BOLD}New fingerprint:{c.RESET}")
                print(f"  {c.CYAN}{fingerprint}{c.RESET}")
                print()
                print_warn("Update the fingerprint on all client devices.")
        else:
            print_error(f"Failed: {result.stderr.strip()}")
    except Exception as e:
        print_error(f"Failed: {e}")

    wait_for_key()


def menu_view_logs():
    """View Lighthouse logs."""
    clear_screen()
    print_banner("Logs")

    if is_service_installed():
        print_info("Showing live logs from journalctl. Press Ctrl+C to stop.")
        print()
        try:
            subprocess.run(
                ["journalctl", "-u", SERVICE_NAME, "-f", "--no-hostname", "-n", "50"],
            )
        except KeyboardInterrupt:
            pass
    else:
        # Check for log file from config
        try:
            import yaml
            cfg = yaml.safe_load(CONFIG_PATH.read_text())
            log_file = cfg.get("log", {}).get("file", "")
            if log_file and Path(log_file).exists():
                print_info(f"Tailing {log_file}. Press Ctrl+C to stop.")
                print()
                try:
                    subprocess.run(["tail", "-f", "-n", "50", log_file])
                except KeyboardInterrupt:
                    pass
                return
        except Exception:
            pass

        print_info("No logs available. Start the Lighthouse first.")
        wait_for_key()


def menu_edit_config():
    """Open the config file in an editor."""
    if not CONFIG_PATH.exists():
        print_error(f"Config not found at {CONFIG_PATH}. Run setup wizard first.")
        wait_for_key()
        return

    editor = os.environ.get("EDITOR", "nano")
    print_info(f"Opening {CONFIG_PATH} in {editor}...")

    if is_service_running():
        print_warn("Lighthouse is running. Restart required for changes to take effect.")

    try:
        subprocess.run([editor, str(CONFIG_PATH)])
    except FileNotFoundError:
        # Fallback editors
        for fallback in ["nano", "vi", "vim"]:
            try:
                subprocess.run([fallback, str(CONFIG_PATH)])
                break
            except FileNotFoundError:
                continue
        else:
            print_error(f"No text editor found. Edit manually: {CONFIG_PATH}")
            wait_for_key()
            return

    # Validate YAML after editing
    try:
        import yaml
        yaml.safe_load(CONFIG_PATH.read_text())
        print_success("Config syntax is valid.")
    except Exception as e:
        print_error(f"YAML syntax error: {e}")
        print_warn("Fix the error before starting the Lighthouse.")

    if is_service_running():
        if prompt_confirm("Restart the Lighthouse to apply changes?"):
            subprocess.run(["systemctl", "restart", SERVICE_NAME], timeout=10)
            time.sleep(2)
            if is_service_running():
                print_success("Lighthouse restarted with new config.")
            else:
                print_error("Restart failed. Check: journalctl -u lighthouse -e")

    wait_for_key()


def menu_install_service():
    """Install, manage, or remove the systemd service."""
    installed = is_service_installed()
    c = Colors

    if installed:
        # Show management submenu
        clear_screen()
        print_banner("System Service Management")

        enabled = is_service_enabled()
        running = is_service_running()

        print(f"  Service:  {c.GREEN}INSTALLED{c.RESET}")
        print(f"  Running:  {c.GREEN + 'YES' + c.RESET if running else c.RED + 'NO' + c.RESET}")
        print(f"  On boot:  {c.GREEN + 'ENABLED' + c.RESET if enabled else c.DIM + 'DISABLED' + c.RESET}")
        print()

        options = []
        if enabled:
            options.append("Disable start on boot")
        else:
            options.append("Enable start on boot")
        options.append("Remove system service")
        options.append("Back")

        idx = prompt_choice(options)

        if options[idx] == "Enable start on boot":
            subprocess.run(["systemctl", "enable", SERVICE_NAME], timeout=5)
            print_success("Lighthouse will start automatically on boot.")
        elif options[idx] == "Disable start on boot":
            subprocess.run(["systemctl", "disable", SERVICE_NAME], timeout=5)
            print_success("Lighthouse will NOT start on boot.")
        elif options[idx] == "Remove system service":
            if prompt_confirm("Remove the system service?", default_yes=False):
                if is_service_running():
                    subprocess.run(["systemctl", "stop", SERVICE_NAME], timeout=10)
                subprocess.run(["systemctl", "disable", SERVICE_NAME], timeout=5,
                               capture_output=True)
                SERVICE_PATH.unlink(missing_ok=True)
                subprocess.run(["systemctl", "daemon-reload"], timeout=5)
                print_success("System service removed.")
        # "Back" just returns

        wait_for_key()
    else:
        # Install
        clear_screen()
        print_banner("Install System Service")

        print(f"  This will install the Lighthouse as a systemd service so it")
        print(f"  starts automatically on boot and runs in the background.")
        print()
        print(f"  {c.BOLD}Service file:{c.RESET} {SERVICE_PATH}")
        print(f"  {c.BOLD}Runs:{c.RESET}         python3 {LIGHTHOUSE_PY} serve")
        print(f"  {c.BOLD}Restarts:{c.RESET}     Automatically on failure (5s delay)")
        print()

        if not prompt_confirm("Install the system service?"):
            return

        # Write the service file
        unit_content = generate_service_unit()
        SERVICE_PATH.write_text(unit_content)
        print_success(f"Service file written to {SERVICE_PATH}")

        # Reload and enable
        subprocess.run(["systemctl", "daemon-reload"], timeout=5)
        subprocess.run(["systemctl", "enable", SERVICE_NAME], timeout=5)
        print_success("Service enabled — Lighthouse will start on boot.")

        if prompt_confirm("Start the Lighthouse now?"):
            subprocess.run(["systemctl", "start", SERVICE_NAME], timeout=10)
            time.sleep(2)
            if is_service_running():
                print_success("Lighthouse is running.")
                print_info("View logs: journalctl -u lighthouse -f")
            else:
                print_error("Failed to start. Check: journalctl -u lighthouse -e")

        wait_for_key()


def menu_rerun_wizard():
    """Re-run the setup wizard."""
    c = Colors

    if CONFIG_PATH.exists():
        print()
        print(f"  {c.YELLOW}WARNING:{c.RESET} A config already exists at {CONFIG_PATH}.")
        print(f"  Re-running the wizard will back it up and create a new one.")
        print()
        if not prompt_confirm("Proceed?", default_yes=False):
            return

        # Backup existing config
        backup = CONFIG_PATH.with_suffix(f".yaml.bak.{int(time.time())}")
        shutil.copy2(CONFIG_PATH, backup)
        print_success(f"Existing config backed up to {backup}")

    if is_service_running():
        print_warn("Stopping the Lighthouse before reconfiguration...")
        if is_service_installed():
            subprocess.run(["systemctl", "stop", SERVICE_NAME], timeout=10)
        else:
            subprocess.run(["pkill", "-f", "lighthouse.py serve"], timeout=5)
        time.sleep(1)

    run_wizard()


def menu_ssh_lockdown():
    """Lock SSH down to the mesh VPN only."""
    clear_screen()
    print_banner("SSH Lockdown (mesh-only)")
    c = Colors

    state = _check_ssh_lockdown_status()
    locked = state["sshd_dropin"] and state["systemd_override"]

    def _yn(b, on="YES", off="NO"):
        return f"{c.GREEN}{on}{c.RESET}" if b else f"{c.DIM}{off}{c.RESET}"

    print(f"  {c.BOLD}Current state:{c.RESET}")
    print(f"    UFW installed:    {_yn(state['ufw_installed'])}")
    print(f"    UFW active:       {_yn(state['ufw_active'])}")
    print(f"    sshd drop-in:     {_yn(state['sshd_dropin'], 'INSTALLED', 'MISSING')}")
    print(f"    systemd override: {_yn(state['systemd_override'], 'INSTALLED', 'MISSING')}")
    print(f"    sshd bound mesh:  {_yn(state['ssh_bound_to_mesh'])}")
    print(f"    Lockdown:         "
          f"{c.GREEN + 'ENABLED' + c.RESET if locked else c.YELLOW + 'NOT ENABLED' + c.RESET}")
    print()

    # Offer revert whenever ANY piece of the lockdown is present — previously
    # it was only offered when both files existed, so a half-applied or
    # half-reverted lockdown (e.g. UFW still on) could never be undone here.
    partial = (state["sshd_dropin"] or state["systemd_override"]
               or state["ufw_active"] or state["ssh_bound_to_mesh"])

    if locked:
        options = ["Re-apply / refresh lockdown", "Revert lockdown", "Back"]
    elif partial:
        options = ["Apply lockdown", "Revert lockdown (partial lockdown detected)", "Back"]
    else:
        options = ["Apply lockdown", "Back"]

    idx = prompt_choice(options)
    selected = options[idx]

    if selected == "Back":
        return

    if selected.startswith("Revert lockdown"):
        print()
        print_warn("This removes the sshd drop-in and systemd override, removes UFW")
        print_warn(f"rules tagged '{UFW_RULE_COMMENT}', and restores SSH on port 22.")
        print_warn("Existing SSH sessions will not be killed.")
        print()
        print(f"  {c.BOLD}Firewall after revert:{c.RESET}")
        print(f"    Disable UFW  → exactly how it was before the lockdown (recommended)")
        print(f"    Keep UFW on  → allow 22/tcp + the Lighthouse ports from config.yaml")
        disable_ufw = prompt_confirm("Disable UFW?", default_yes=True)
        if not prompt_confirm("Proceed with revert?", default_yes=False):
            return
        print()
        _revert_ssh_lockdown(disable_ufw=disable_ufw)
        wait_for_key()
        return

    # Apply / re-apply
    iface, ip, primary_subnet = _detect_wg_iface_and_ip()
    print()
    print(f"  Detected WireGuard interface: {c.CYAN}{iface}{c.RESET}")
    print(f"  Detected Lighthouse IP:       {c.CYAN}{ip}{c.RESET}")
    print(f"  Inferred primary subnet:      {c.CYAN}{primary_subnet}{c.RESET}")
    print()

    if not prompt_confirm("Use these values?"):
        iface = prompt("WireGuard interface", iface)
        ip = prompt("Lighthouse mesh IP", ip)
        primary_subnet = prompt("Primary mesh subnet (CIDR)", primary_subnet)

    print()
    print(f"  {c.DIM}Additional subnets allowed to SSH (e.g. cobra mesh 10.200.0.0/24).{c.RESET}")
    print(f"  {c.DIM}Comma-separated, or blank for none.{c.RESET}")
    extra_str = prompt("Additional subnets", WG_EXTRA_SUBNETS_DEFAULT)
    extras = [s.strip() for s in extra_str.split(",") if s.strip()]
    subnets = [primary_subnet] + [s for s in extras if s != primary_subnet]

    ssh_port_str = prompt("SSH port", str(SSH_PORT_DEFAULT))
    try:
        ssh_port = int(ssh_port_str)
    except ValueError:
        print_error("SSH port must be a number.")
        wait_for_key()
        return

    print()
    print(f"  {c.BOLD}SSH hardening:{c.RESET}")
    print(f"    Defaults are tuned tight (pubkey-only, 3 auth tries, 30s grace).")
    print(f"    Pick {c.BOLD}custom{c.RESET} to walk through every setting one by one.")
    print()
    if prompt_confirm("Customize hardening settings?", default_yes=False):
        settings = _prompt_hardening_settings(DEFAULT_HARDENING)
    else:
        settings = dict(DEFAULT_HARDENING)

    if settings.get("PasswordAuthentication", "no") == "no" and \
       settings.get("PubkeyAuthentication", "yes") == "no":
        print_warn("Both password and pubkey auth are disabled — you'd be locked out.")
        if not prompt_confirm("Continue anyway?", default_yes=False):
            return

    print()
    print(f"  {c.BOLD}Summary of changes:{c.RESET}")
    print(f"    • sshd binds only to {ip} and 127.0.0.1 on port {ssh_port}")
    print(f"    • UFW allows SSH from: {', '.join(subnets)}")
    _p = _lighthouse_ports_from_config()
    print(f"    • UFW also allows {_p['wg_udp']}/udp, {_p['api_tcp']}/tcp"
          + (f", {_p['wstunnel_tcp']}/tcp" if _p['wstunnel_tcp'] else ""))
    print(f"    • UFW trusts all traffic on {iface}")
    print(f"    • systemd override added so sshd waits for {iface} on boot")
    print(f"    • SSH hardening:")
    for k in SSH_HARDENING_KEYS:
        print(f"        {k} = {settings[k]}")
    print()
    if not prompt_confirm("Apply lockdown now?"):
        return

    print()
    success = _apply_ssh_lockdown(iface, ip, subnets, ssh_port, settings)
    print()
    if success:
        new_state = _check_ssh_lockdown_status()
        if new_state["ssh_bound_to_mesh"]:
            print_success("Verified: sshd is bound to the mesh interface.")
        else:
            print_warn("Could not verify mesh binding (run `ss -tlnp | grep ssh`).")
        print()
        print_success("SSH lockdown complete.")
        print_info(f"Test from a mesh client: ssh -p {ssh_port} <user>@{ip}")
        print_info("From outside the mesh, SSH should time out.")
    else:
        print_error("Lockdown did not complete cleanly. See messages above.")
    wait_for_key()


# ─── Entry Point ─────────────────────────────────────────────────────────────


def main():
    # Check for root
    if os.geteuid() != 0:
        print(f"\n  {Colors.RED}ERROR:{Colors.RESET} The Lighthouse launcher requires root privileges.")
        print(f"  Run with: sudo python3 {sys.argv[0]}")
        sys.exit(1)

    # Check if lighthouse.py exists (or can be found)
    if not LIGHTHOUSE_PY.exists():
        _ensure_lighthouse_installed()

    # First-run detection: does config.yaml exist?
    if not CONFIG_PATH.exists():
        success = run_wizard()
        if not success:
            sys.exit(1)

    # Enter the management menu
    show_menu()


if __name__ == "__main__":
    main()