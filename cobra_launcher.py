"""
COBRATAIL — Client Launcher & Management Menu

Cross-platform interactive launcher for the CobraTail VPN client.
Provides enrollment wizard, service management, identity manager,
mesh peer display, connection details, settings, and updates.

Works on both Windows and Linux. Designed to be the single entry point
for users — the "cobra" command.

Usage:
    cobra                     → Main menu (or enrollment wizard on first run)
    cobra --enroll            → Force enrollment wizard
    cobra --start             → Start client service directly
    cobra --stop              → Stop client service
    cobra --status            → Show connection status
"""

import json
import os
import platform
import shutil
import signal
import socket
import subprocess
import sys
import time
import textwrap
from pathlib import Path
from datetime import datetime, timezone

# ─── Platform Detection ──────────────────────────────────────────────────────
IS_WINDOWS = platform.system() == "Windows"
IS_LINUX = platform.system() == "Linux"

# ─── CobraTail Directory Detection ───────────────────────────────────────────
def _detect_cobratail_dir() -> Path:
    """Detect the CobraTail install directory."""
    if IS_WINDOWS:
        installed = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "CobraTail"
    else:
        installed = Path("/opt/cobratail")

    if (installed / ".cobratail").exists():
        return installed

    # Dev mode
    script_dir = Path(__file__).parent.resolve()
    if (script_dir / "enrollment.json").exists() or (script_dir / "config" / "enrollment.json").exists():
        return script_dir

    # Legacy
    legacy = Path.home() / ".quantum_vpn"
    if legacy.exists():
        return legacy

    return installed

COBRATAIL_DIR = _detect_cobratail_dir()

# Subdirectory layout (new install) vs flat layout (legacy/dev)
if (COBRATAIL_DIR / "config").is_dir() or (COBRATAIL_DIR / ".cobratail").exists():
    BIN_DIR = COBRATAIL_DIR / "bin"
    CONFIG_DIR = COBRATAIL_DIR / "config"
    DATA_DIR = COBRATAIL_DIR / "data"
    LOG_DIR = COBRATAIL_DIR / "logs"
else:
    BIN_DIR = COBRATAIL_DIR
    CONFIG_DIR = COBRATAIL_DIR
    DATA_DIR = COBRATAIL_DIR
    LOG_DIR = COBRATAIL_DIR

# ─── File Paths ──────────────────────────────────────────────────────────────
ENROLLMENT_PATH = CONFIG_DIR / "enrollment.json"
STATE_PATH = DATA_DIR / "client_state.json"
IDENTITY_PATH = DATA_DIR / "node_identity.json"
IDENTITY_BACKUP_PATH = DATA_DIR / "identity_backup.json"
MESH_PEERS_PATH = DATA_DIR / "mesh_peers.json"
CERT_FINGERPRINT_PATH = CONFIG_DIR / "cert_fingerprint"
DEVICE_SECRET_PATH = CONFIG_DIR / "device_secret"

# ─── Script Paths ────────────────────────────────────────────────────────────
CLIENT_SCRIPT = BIN_DIR / "client.py"
IDENTITY_SCRIPT = BIN_DIR / "identity_manager.py"

_SCRIPT_DIR = Path(__file__).parent.resolve()
if not CLIENT_SCRIPT.exists():
    CLIENT_SCRIPT = _SCRIPT_DIR / "client.py"
if not IDENTITY_SCRIPT.exists():
    IDENTITY_SCRIPT = _SCRIPT_DIR / "identity_manager.py"

def _load_version() -> str:
    """Load version from local version.txt; fall back to default if missing.
    Checks Windows install dir, Linux install dir, then alongside this script."""
    try:
        # Windows install location
        if platform.system() == "Windows":
            installed_vf = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "CobraTail" / "version.txt"
            if installed_vf.exists():
                v = installed_vf.read_text().strip()
                if v:
                    return v
        else:
            # Linux install location
            installed_vf = Path("/opt/cobratail/version.txt")
            if installed_vf.exists():
                v = installed_vf.read_text().strip()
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

SERVICE_NAME = "cobratail"              # systemd service name (Linux)
TASK_NAME = "CobraTailClient"           # Scheduled Task name (Windows)
IDENTITY_TASK_NAME = "CobraTailIdentity"  # Identity scheduled task (Windows)

# ─── GitHub Auto-Update ──────────────────────────────────────────────────────
GITHUB_REPO = "CobraTechLLC/Cobra_Tail"
GITHUB_BRANCH = "main"
GITHUB_RAW_BASE = f"https://raw.githubusercontent.com/{GITHUB_REPO}/{GITHUB_BRANCH}"

# Files the updater pulls from GitHub. Keys are filenames in the repo,
# values are absolute install paths on this machine.
UPDATABLE_FILES = {
    "client.py":            BIN_DIR / "client.py",
    "cobra_launcher.py":    BIN_DIR / "cobra_launcher.py",
    "identity_manager.py":  BIN_DIR / "identity_manager.py",
    "version.txt":          COBRATAIL_DIR / "version.txt",
}

VERSION_FILE = COBRATAIL_DIR / "version.txt"


# ─── Colors ──────────────────────────────────────────────────────────────────
# ANSI codes — Windows Terminal and modern terminals support these
BOLD = "\033[1m"
DIM = "\033[2m"
GREEN = "\033[32m"
RED = "\033[31m"
YELLOW = "\033[33m"
CYAN = "\033[36m"
RESET = "\033[0m"

# Disable colors if not a real terminal
if not sys.stdout.isatty():
    BOLD = DIM = GREEN = RED = YELLOW = CYAN = RESET = ""


# =============================================================================
# UTILITIES
# =============================================================================

def clear_screen():
    os.system("cls" if IS_WINDOWS else "clear")


def pause(msg="Press Enter to continue..."):
    try:
        input(f"\n  {DIM}{msg}{RESET}")
    except (EOFError, KeyboardInterrupt):
        pass


def print_header(title: str):
    clear_screen()
    print()
    print(f"  {BOLD}COBRATAIL — {title}{RESET}")
    print(f"  {'=' * 50}")
    print()


def print_banner():
    clear_screen()
    print()
    print(f"  {BOLD}╔══════════════════════════════════════════╗{RESET}")
    print(f"  {BOLD}║         COBRATAIL VPN  v{VERSION}           ║{RESET}")
    print(f"  {BOLD}║    Quantum-Resistant Mesh Network        ║{RESET}")
    print(f"  {BOLD}╚══════════════════════════════════════════╝{RESET}")
    print()


def run_cmd(cmd: list[str], timeout: int = 60, capture: bool = True,
            shell: bool = False) -> subprocess.CompletedProcess:
    """Run a command and return the result."""
    try:
        return subprocess.run(
            cmd, capture_output=capture, text=True,
            timeout=timeout, shell=shell,
        )
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(cmd, 1, "", "Timed out")
    except FileNotFoundError:
        return subprocess.CompletedProcess(cmd, 1, "", f"Not found: {cmd[0]}")


def get_python() -> str:
    """Get the correct Python executable for the platform."""
    if IS_WINDOWS:
        return sys.executable
    # Linux: prefer python3
    for p in ["python3", "python"]:
        if shutil.which(p):
            return p
    return sys.executable


def is_admin() -> bool:
    """Check if running with elevated privileges."""
    if IS_WINDOWS:
        try:
            import ctypes
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        except Exception:
            return False
    else:
        return os.geteuid() == 0


def request_admin(reason: str) -> bool:
    """Warn the user if not running as admin. Returns True if admin."""
    if is_admin():
        return True
    print(f"  {YELLOW}This action requires {'Administrator' if IS_WINDOWS else 'root'} privileges.{RESET}")
    print(f"  {DIM}Reason: {reason}{RESET}")
    if IS_WINDOWS:
        print(f"  {DIM}Right-click the terminal and 'Run as Administrator'{RESET}")
    else:
        print(f"  {DIM}Re-run with: sudo cobra{RESET}")
    return False


# =============================================================================
# ENROLLMENT STATE
# =============================================================================

def load_enrollment() -> dict:
    """Load enrollment data from disk."""
    if ENROLLMENT_PATH.exists():
        try:
            return json.loads(ENROLLMENT_PATH.read_text())
        except (json.JSONDecodeError, IOError):
            pass
    return {}


def is_enrolled() -> bool:
    """Check if this device has been enrolled."""
    enrollment = load_enrollment()
    return bool(enrollment.get("device_id"))


def load_state() -> dict:
    """Load client state from disk."""
    if STATE_PATH.exists():
        try:
            return json.loads(STATE_PATH.read_text())
        except (json.JSONDecodeError, IOError):
            pass
    return {}


def load_identity() -> dict:
    """Load identity config from disk."""
    if IDENTITY_PATH.exists():
        try:
            return json.loads(IDENTITY_PATH.read_text())
        except (json.JSONDecodeError, IOError):
            pass
    return {}


# =============================================================================
# SERVICE MANAGEMENT
# =============================================================================

def get_service_status() -> str:
    """
    Get the current client service status.
    Returns: 'running', 'stopped', or 'unknown'
    """
    if IS_LINUX:
        result = run_cmd(["systemctl", "is-active", SERVICE_NAME])
        status = result.stdout.strip()
        if status == "active":
            return "running"
        elif status in ("inactive", "dead", "failed"):
            return "stopped"
        return "unknown"
    else:
        # Windows: check PID file first — fastest and works regardless of process name
        pid_path = DATA_DIR / "client.pid"
        if pid_path.exists():
            try:
                pid = int(pid_path.read_text().strip())
                # Verify the PID is actually still alive
                result = run_cmd([
                    "powershell", "-NoProfile", "-Command",
                    f"Get-Process -Id {pid} -ErrorAction SilentlyContinue | Select-Object -First 1 Id"
                ])
                if result.returncode == 0 and str(pid) in result.stdout:
                    return "running"
                else:
                    # PID file is stale — clean it up
                    pid_path.unlink(missing_ok=True)
            except (ValueError, OSError):
                pass

        # Fallback: check scheduled task state
        result = run_cmd([
            "powershell", "-NoProfile", "-Command",
            f"(Get-ScheduledTask -TaskName '{TASK_NAME}' -ErrorAction SilentlyContinue).State"
        ])
        if result.stdout.strip() == "Running":
            return "running"

        return "stopped"

def get_client_pid() -> int | None:
    """Get the PID of the running client process."""
    if IS_LINUX:
        result = run_cmd(["systemctl", "show", SERVICE_NAME, "--property=MainPID"])
        if result.returncode == 0:
            try:
                pid = int(result.stdout.strip().split("=")[1])
                return pid if pid > 0 else None
            except (ValueError, IndexError):
                pass
    else:
        # Read from PID file — works for both python and exe launches
        pid_path = DATA_DIR / "client.pid"
        if pid_path.exists():
            try:
                pid = int(pid_path.read_text().strip())
                result = run_cmd([
                    "powershell", "-NoProfile", "-Command",
                    f"Get-Process -Id {pid} -ErrorAction SilentlyContinue | Select-Object -First 1 Id"
                ])
                if result.returncode == 0 and str(pid) in result.stdout:
                    return pid
                pid_path.unlink(missing_ok=True)
            except (ValueError, OSError):
                pass
    return None

def start_service() -> bool:
    """Start the client service."""
    enrollment = load_enrollment()
    public_url = enrollment.get("lighthouse_public", "")
    local_url = enrollment.get("lighthouse_local", "")

    if not public_url:
        print(f"  {RED}No Lighthouse URL configured. Enroll first.{RESET}")
        return False

    if IS_LINUX:
        # Check if systemd service exists
        service_file = Path(f"/etc/systemd/system/{SERVICE_NAME}.service")
        if service_file.exists():
            result = run_cmd(["sudo", "systemctl", "start", SERVICE_NAME])
            if result.returncode == 0:
                print(f"  {GREEN}Service started{RESET}")
                return True
            else:
                print(f"  {RED}Failed to start service: {result.stderr.strip()}{RESET}")
                return False
        else:
            # Run directly in background
            python = get_python()
            cmd = [python, str(CLIENT_SCRIPT), "service",
                   "--lighthouse-public", public_url]
            if local_url:
                cmd.extend(["--lighthouse-local", local_url])

            log_path = LOG_DIR / "client.log"
            log_file = open(log_path, "a")
            proc = subprocess.Popen(
                cmd, stdout=log_file, stderr=log_file,
                start_new_session=True,
            )
            # Save PID for later
            pid_path = DATA_DIR / "client.pid"
            pid_path.write_text(str(proc.pid))
            print(f"  {GREEN}Client started (PID {proc.pid}){RESET}")
            print(f"  {DIM}Log: {log_path}{RESET}")
            return True
    else:
        # Windows: start as background process
        python = get_python()
        cmd = [python, str(CLIENT_SCRIPT), "service",
               "--lighthouse-public", public_url]
        if local_url:
            cmd.extend(["--lighthouse-local", local_url])

        log_path = LOG_DIR / "client.log"
        log_file = open(log_path, "a")

        # Use CREATE_NEW_PROCESS_GROUP so it survives terminal close
        CREATE_NEW_PROCESS_GROUP = 0x00000200
        DETACHED_PROCESS = 0x00000008
        proc = subprocess.Popen(
            cmd, stdout=log_file, stderr=log_file,
            creationflags=CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS,
        )
        pid_path = DATA_DIR / "client.pid"
        pid_path.write_text(str(proc.pid))
        print(f"  {GREEN}Client started (PID {proc.pid}){RESET}")
        print(f"  {DIM}Log: {log_path}{RESET}")
        return True


def stop_service() -> bool:
    """Stop the client service — tears down WireGuard tunnels first, then kills ALL client processes."""

    # ── Step 0: stop the start-at-logon task's running instance ──
    # The task restarts the client when it dies (RestartCount 3, 1 min apart).
    # Killing the process counts as a failure, so Windows started the client
    # again a minute after "Stop" — and after "Reset all data" that was a
    # client with no key, which got this PC locked out by the Lighthouse.
    # Ending the task first makes Windows treat it as a deliberate stop.
    if IS_WINDOWS:
        run_cmd(["powershell", "-NoProfile", "-Command",
                 f"Stop-ScheduledTask -TaskName '{TASK_NAME}' -ErrorAction SilentlyContinue"])

    # ── Step 1: Tear down WireGuard tunnel services BEFORE killing the process ──
    if IS_WINDOWS:
        wireguard_exe = None
        for candidate in [
            Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "WireGuard" / "wireguard.exe",
            Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "WireGuard" / "wireguard.exe",
        ]:
            if candidate.exists():
                wireguard_exe = str(candidate)
                break

        if wireguard_exe:
            for iface in ["wg_quantum", "wg_mesh"]:
                try:
                    result = run_cmd([wireguard_exe, "/uninstalltunnelservice", iface])
                    if result.returncode == 0:
                        print(f"  {GREEN}Stopped tunnel: {iface}{RESET}")
                    else:
                        stderr = (result.stderr or "").lower()
                        if ("not found" in stderr or "not installed" in stderr
                                or "does not exist" in stderr):
                            pass        # tunnel was already down
                        else:
                            print(f"  {YELLOW}Could not stop tunnel {iface}: {result.stderr.strip()}{RESET}")
                except Exception as e:
                    print(f"  {YELLOW}Error stopping tunnel {iface}: {e}{RESET}")
                time.sleep(1)

            # /uninstalltunnelservice returns before Windows has finished
            # removing the adapter. If the client starts again while wg_quantum
            # still answers, it sees "config unchanged, tunnel up", skips the
            # rebuild and sits on a tunnel that disappears a moment later —
            # which is why Restart didn't work but Stop, wait, Start did.
            wg_exe = Path(wireguard_exe).parent / "wg.exe"
            if wg_exe.exists():
                deadline = time.time() + 15
                while time.time() < deadline:
                    still_up = [i for i in ("wg_quantum", "wg_mesh")
                                if run_cmd([str(wg_exe), "show", i], timeout=5).returncode == 0]
                    if not still_up:
                        break
                    time.sleep(0.5)
                else:
                    print(f"  {YELLOW}Tunnel adapters still present after 15s: {', '.join(still_up)}{RESET}")
        else:
            print(f"  {YELLOW}WireGuard not found — tunnels may still be running{RESET}")

    # ── Step 2: systemd path (Linux only) ──
    if IS_LINUX:
        service_file = Path(f"/etc/systemd/system/{SERVICE_NAME}.service")
        if service_file.exists():
            result = run_cmd(["sudo", "systemctl", "stop", SERVICE_NAME])
            if result.returncode == 0:
                print(f"  {GREEN}Service stopped{RESET}")
                return True
            else:
                print(f"  {RED}Failed to stop service: {result.stderr.strip()}{RESET}")
                return False

    # ── Step 3: Find and kill ALL client.py service processes ──
    # The PID file only tracks the instance this launcher started. Orphans
    # from prior runs, scheduled tasks, or manual launches must also be
    # killed, otherwise they race the new instance over wg_quantum.
    pids: list[int] = []
    if IS_WINDOWS:
        try:
            result = run_cmd([
                "powershell", "-NoProfile", "-Command",
                "Get-CimInstance Win32_Process -Filter \"Name='python.exe' OR Name='pythonw.exe'\" | "
                "Where-Object { $_.CommandLine -like '*client.py*service*' } | "
                "Select-Object -ExpandProperty ProcessId"
            ])
            if result.returncode == 0:
                pids = [int(x.strip()) for x in result.stdout.splitlines() if x.strip().isdigit()]
        except Exception as e:
            print(f"  {YELLOW}Failed to enumerate client processes: {e}{RESET}")
    else:
        try:
            result = run_cmd(["pgrep", "-f", "client.py.*service"])
            if result.returncode == 0:
                pids = [int(x.strip()) for x in result.stdout.splitlines() if x.strip().isdigit()]
        except Exception as e:
            print(f"  {YELLOW}Failed to enumerate client processes: {e}{RESET}")

    # Include the saved PID in case enumeration missed it
    pid_path = DATA_DIR / "client.pid"
    if pid_path.exists():
        try:
            saved = int(pid_path.read_text().strip())
            if saved not in pids:
                pids.append(saved)
        except (ValueError, IOError):
            pass

    if not pids:
        print(f"  {YELLOW}No running client found{RESET}")
        return False

    killed = 0
    for pid in pids:
        try:
            if IS_WINDOWS:
                r = run_cmd(["taskkill", "/F", "/PID", str(pid)])
                if r.returncode == 0:
                    killed += 1
            else:
                os.kill(pid, signal.SIGTERM)
                killed += 1
        except (ProcessLookupError, PermissionError) as e:
            print(f"  {YELLOW}PID {pid} already gone or access denied: {e}{RESET}")
        except Exception as e:
            print(f"  {YELLOW}Failed to kill PID {pid}: {e}{RESET}")

    if killed:
        print(f"  {GREEN}Stopped {killed} client process(es){RESET}")

    if pid_path.exists():
        try:
            pid_path.unlink()
        except PermissionError:
            if IS_WINDOWS:
                run_cmd(["cmd", "/c", "del", "/f", str(pid_path)])
            else:
                run_cmd(["sudo", "rm", "-f", str(pid_path)])

    return killed > 0

def restart_service() -> bool:
    """Restart the client service."""
    stop_service()
    time.sleep(1)
    return start_service()


# =============================================================================
# STARTUP ON BOOT
# =============================================================================

def is_startup_enabled() -> bool:
    """Check if the client is configured to start on boot."""
    if IS_LINUX:
        result = run_cmd(["systemctl", "is-enabled", SERVICE_NAME])
        return result.stdout.strip() == "enabled"
    else:
        result = run_cmd([
            "powershell", "-Command",
            f"(Get-ScheduledTask -TaskName '{TASK_NAME}' -ErrorAction SilentlyContinue).State"
        ])
        return result.returncode == 0 and result.stdout.strip() != ""


def enable_startup() -> bool:
    """Enable client to start on boot."""
    enrollment = load_enrollment()
    public_url = enrollment.get("lighthouse_public", "")
    local_url = enrollment.get("lighthouse_local", "")

    if not public_url:
        print(f"  {RED}Enroll first before enabling startup.{RESET}")
        return False

    if IS_LINUX:
        service_file = Path(f"/etc/systemd/system/{SERVICE_NAME}.service")
        if not service_file.exists():
            if not is_admin():
                print(f"  {YELLOW}Need root to install systemd service.{RESET}")
                return False
            _install_systemd_service(public_url, local_url)

        result = run_cmd(["sudo", "systemctl", "enable", SERVICE_NAME])
        if result.returncode == 0:
            print(f"  {GREEN}Startup enabled (systemd){RESET}")
            return True
        else:
            print(f"  {RED}Failed: {result.stderr.strip()}{RESET}")
            return False
    else:
        # Windows: create Scheduled Task with admin elevation
        # Use pythonw.exe for windowless background execution
        python = get_python()
        if IS_WINDOWS:
            pythonw = Path(python).parent / "pythonw.exe"
            if pythonw.exists():
                python = str(pythonw)

        args = f'"{CLIENT_SCRIPT}" service --lighthouse-public {public_url}'
        if local_url:
            args += f" --lighthouse-local {local_url}"

        # Get current username for the task principal
        username = os.environ.get("USERNAME", "")
        userdomain = os.environ.get("USERDOMAIN", "")
        if userdomain and username:
            principal_user = f"{userdomain}\\{username}"
        else:
            principal_user = username

        ps_commands = [
            f'$action = New-ScheduledTaskAction -Execute "{python}" '
            f'-Argument \'{args}\' '
            f'-WorkingDirectory "{CLIENT_SCRIPT.parent}"',
            '$trigger = New-ScheduledTaskTrigger -AtLogon',
            f'$principal = New-ScheduledTaskPrincipal -UserId "{principal_user}" '
            f'-RunLevel Highest',
            '$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries '
            '-DontStopIfGoingOnBatteries -StartWhenAvailable '
            '-ExecutionTimeLimit (New-TimeSpan -Hours 0) '
            '-RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)',
            f'Register-ScheduledTask -TaskName "{TASK_NAME}" '
            f'-Action $action -Trigger $trigger -Principal $principal '
            f'-Settings $settings '
            f'-Description "CobraTail VPN Client" -Force',
        ]
        result = run_cmd([
            "powershell", "-Command", "; ".join(ps_commands)
        ])
        if result.returncode == 0:
            print(f"  {GREEN}Startup enabled (Scheduled Task at logon, elevated){RESET}")
            return True
        else:
            print(f"  {RED}Failed: {result.stderr.strip()}{RESET}")
            return False

def disable_startup() -> bool:
    """Disable client from starting on boot."""
    if IS_LINUX:
        result = run_cmd(["sudo", "systemctl", "disable", SERVICE_NAME])
        if result.returncode == 0:
            print(f"  {GREEN}Startup disabled{RESET}")
            return True
        print(f"  {RED}Failed: {result.stderr.strip()}{RESET}")
        return False
    else:
        result = run_cmd([
            "powershell", "-Command",
            f"Unregister-ScheduledTask -TaskName '{TASK_NAME}' -Confirm:$false"
        ])
        if result.returncode == 0:
            print(f"  {GREEN}Startup disabled{RESET}")
            return True
        print(f"  {RED}Failed: {result.stderr.strip()}{RESET}")
        return False


def _install_systemd_service(public_url: str, local_url: str):
    """Install systemd service file for the client."""
    python = get_python()
    cmd_line = f"{python} {CLIENT_SCRIPT} service --lighthouse-public {public_url}"
    if local_url:
        cmd_line += f" --lighthouse-local {local_url}"

    service_content = textwrap.dedent(f"""\
        [Unit]
        Description=CobraTail VPN Client
        After=network-online.target
        Wants=network-online.target

        [Service]
        Type=simple
        ExecStart={cmd_line}
        Restart=on-failure
        RestartSec=10
        WorkingDirectory={CLIENT_SCRIPT.parent}

        [Install]
        WantedBy=multi-user.target
    """)

    service_path = Path(f"/etc/systemd/system/{SERVICE_NAME}.service")
    service_path.write_text(service_content)
    run_cmd(["sudo", "systemctl", "daemon-reload"])


# =============================================================================
# ENROLLMENT WIZARD
# =============================================================================

_last_probe_reason = ""


def probe_lighthouse(url: str) -> bool:
    """Check if a Lighthouse is reachable (no cert pinning — pre-enrollment).
    On failure the reason is left in _last_probe_reason."""
    global _last_probe_reason
    _last_probe_reason = ""
    try:
        import requests
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        resp = requests.get(f"{url}/api/v1/health", verify=False, timeout=8)
        if resp.status_code == 429:
            _last_probe_reason = ("reachable, but this computer is locked out after too many "
                                  "rejected logins - wait 10 min or restart the Lighthouse, "
                                  "and make sure no other CobraTail client is running here")
        elif resp.status_code != 200:
            _last_probe_reason = f"reachable, but answered HTTP {resp.status_code}"
        return resp.status_code == 200
    except Exception as e:
        msg = str(e)
        if "10061" in msg or "refused" in msg.lower():
            _last_probe_reason = "connection refused"
        elif "timed out" in msg.lower() or "timeout" in msg.lower():
            _last_probe_reason = "timed out"
        else:
            _last_probe_reason = msg[:120]
        return False


def decode_enrollment_key(key_input: str) -> dict | None:
    """
    Decode a smart enrollment key (ct_...) into its components.
    Returns {"token": ..., "public_url": ..., "local_url": ...} or None if not a smart key.
    """
    import base64
    key_input = key_input.strip()
    if not key_input.startswith("ct_"):
        return None

    try:
        b64_part = key_input[3:]  # Strip ct_ prefix
        # Add back padding
        padding = 4 - (len(b64_part) % 4)
        if padding != 4:
            b64_part += "=" * padding
        decoded = base64.urlsafe_b64decode(b64_part).decode("utf-8")
        data = json.loads(decoded)
        return {
            "token": data.get("t", ""),
            "public_url": data.get("p", ""),
            "local_url": data.get("l", ""),
            "fingerprint": data.get("f", ""),
        }
    except Exception:
        return None


def enrollment_wizard():
    """Interactive enrollment wizard — guides the user through first-time setup."""
    print_header("Enrollment Wizard")

    print(f"  Welcome to CobraTail! Let's get your device connected.\n")
    print(f"  You'll need an enrollment key from the network admin.")
    print(f"  It looks like:  ct_eyJ0Ijoi...")
    print()

    # Get enrollment key or manual token
    while True:
        key_input = input(f"  Enrollment key: ").strip()
        if key_input:
            break
        print(f"  {RED}Cannot be empty{RESET}")

    # Try to decode as smart enrollment key
    decoded = decode_enrollment_key(key_input)

    if decoded and decoded["token"] and decoded["public_url"]:
        # Smart key — everything we need is in the key
        token = decoded["token"]
        public_url = decoded["public_url"]
        local_url = decoded["local_url"]
        fingerprint = decoded.get("fingerprint", "")

        print()
        print(f"  {GREEN}Enrollment key decoded:{RESET}")
        print(f"    Public URL: {public_url}")
        if local_url:
            print(f"    LAN URL:    {local_url}")
        if fingerprint:
            print(f"    Cert pin:   {fingerprint[:16]}...")
        else:
            print(f"    {YELLOW}No certificate fingerprint in this key — the first certificate")
            print(f"    seen will be trusted. Only enroll on a network you trust.{RESET}")
        print()
    else:
        # Not a smart key — treat as a raw token and ask for URLs manually
        token = key_input
        fingerprint = ""
        print()
        print(f"  {DIM}That looks like a raw token. Enter the Lighthouse URLs:{RESET}")
        print()

        # Get public URL
        print(f"  {DIM}Public URL is the internet-reachable address.{RESET}")
        print(f"  {DIM}Example: https://YOUR_PUBLIC_IP:9443{RESET}")
        while True:
            public_url = input(f"  Lighthouse public URL: ").strip()
            if public_url and public_url.startswith("https://"):
                break
            if public_url and not public_url.startswith("https://"):
                print(f"  {RED}URL must start with https://{RESET}")
            else:
                print(f"  {RED}URL cannot be empty{RESET}")

        # Get local URL (optional)
        print()
        print(f"  {DIM}LAN URL is the local network address (skip if remote only).{RESET}")
        print(f"  {DIM}Example: https://YOUR_LIGHTHOUSE_IP:8443{RESET}")
        local_url = input(f"  Lighthouse LAN URL (Enter to skip): ").strip()
        if local_url and not local_url.startswith("https://"):
            print(f"  {YELLOW}Adding https:// prefix{RESET}")
            local_url = f"https://{local_url}"

        print()
        print(f"  {DIM}Certificate fingerprint (on the Lighthouse: lighthouse show-fingerprint).{RESET}")
        fingerprint = input(f"  Fingerprint (Enter to trust on first use): ").strip()

    # Try to reach the Lighthouse — smart URL selection
    print(f"  Connecting to Lighthouse...")

    enroll_url = None
    if local_url:
        print(f"  {DIM}Trying LAN: {local_url}...{RESET}", end=" ", flush=True)
        if probe_lighthouse(local_url):
            print(f"{GREEN}reachable{RESET}")
            enroll_url = local_url
        else:
            print(f"{YELLOW}not reachable{RESET} {DIM}({_last_probe_reason}){RESET}")

    if not enroll_url:
        print(f"  {DIM}Trying public: {public_url}...{RESET}", end=" ", flush=True)
        if probe_lighthouse(public_url):
            print(f"{GREEN}reachable{RESET}")
            enroll_url = public_url
        else:
            print(f"{RED}not reachable{RESET} {DIM}({_last_probe_reason}){RESET}")
            print()
            print(f"  {RED}Cannot reach Lighthouse at either URL.{RESET}")
            print(f"  Check that the Lighthouse is running and the URLs are correct.")
            pause()
            return False

    # Perform enrollment via client.py
    print()
    print(f"  Enrolling via {enroll_url}...")
    print()

    python = get_python()
    pin_args = ["--cert-fingerprint", fingerprint] if fingerprint else []
    cmd = [python, str(CLIENT_SCRIPT), "enroll",
           "--token", token,
           "--lighthouse-public", public_url] + pin_args

    # If we're enrolling via LAN URL, we need to pass it as the reachable URL
    # but still save the public URL for remote access
    if enroll_url != public_url:
        # Enrolling via LAN — pass the LAN URL as the --lighthouse-public
        # for the enrollment HTTP call, but the Lighthouse response will
        # contain both URLs from its config
        cmd = [python, str(CLIENT_SCRIPT), "enroll",
               "--token", token,
               "--lighthouse-public", enroll_url] + pin_args

    result = subprocess.run(cmd, text=True)

    if result.returncode != 0:
        print(f"\n  {RED}Enrollment failed.{RESET}")
        pause()
        return False

    # Post-enrollment: ensure both URLs are saved
    # The Lighthouse returns its configured URLs, but if the user provided
    # a local URL that differs, update the enrollment file
    enrollment = load_enrollment()
    updated = False
    if public_url and enrollment.get("lighthouse_public") != public_url:
        enrollment["lighthouse_public"] = public_url
        updated = True
    if local_url and enrollment.get("lighthouse_local") != local_url:
        enrollment["lighthouse_local"] = local_url
        updated = True
    if updated:
        ENROLLMENT_PATH.write_text(json.dumps(enrollment, indent=2))

    print(f"\n  {GREEN}Enrollment complete!{RESET}")
    print()

    # Offer to start the service
    start_now = input(f"  Start the VPN client now? [Y/n]: ").strip().lower()
    if start_now in ("", "y", "yes"):
        start_service()

    # Offer to generate identity
    if not IDENTITY_PATH.exists():
        print()
        gen_id = input(f"  Generate IPv6 identity for deterministic addressing? [Y/n]: ").strip().lower()
        if gen_id in ("", "y", "yes"):
            _generate_identity()

    pause()
    return True


# =============================================================================
# IDENTITY MANAGER
# =============================================================================

def _run_identity_cmd(args: list[str], need_admin: bool = False) -> bool:
    """Run an identity_manager.py command."""
    if need_admin and not is_admin():
        request_admin("Identity changes require elevated privileges")
        return False

    python = get_python()
    cmd = [python, str(IDENTITY_SCRIPT)] + args
    if IS_LINUX and need_admin and not is_admin():
        cmd = ["sudo"] + cmd

    result = subprocess.run(cmd, text=True)
    return result.returncode == 0


def _generate_identity():
    """Generate a new identity config."""
    enrollment = load_enrollment()
    device_id = enrollment.get("device_id", "")

    python = get_python()
    cmd = [python, str(IDENTITY_SCRIPT), "--generate"]
    if device_id:
        cmd.extend(["--device-id", enrollment.get("node_name", device_id)])

    subprocess.run(cmd, text=True)


def identity_menu():
    """Identity manager submenu."""
    while True:
        print_header("Identity Manager")

        identity = load_identity()
        has_identity = bool(identity)
        has_backup = IDENTITY_BACKUP_PATH.exists()

        # Show current state summary
        if has_identity:
            print(f"  Config:     {GREEN}found{RESET} ({IDENTITY_PATH})")
            print(f"  IPv6 Token: {identity.get('ipv6_token', 'not set')}")
            print(f"  MAC:        {identity.get('mac_address', 'not set')}")
            print(f"  Hostname:   {identity.get('hostname', 'not set')}")
        else:
            print(f"  Config:     {YELLOW}not generated{RESET}")
        print()

        # Two-tier menu
        print(f"  {BOLD}Quick Actions:{RESET}")
        print(f"  [1] Show identity status")
        print(f"  [2] Generate identity config")
        print(f"  [3] Apply IPv6 token only {DIM}(recommended for Cobra){RESET}")
        print()
        print(f"  {BOLD}Full Network Identity:{RESET}")
        print(f"  [4] Apply full identity {DIM}(MAC + hostname + IPv6 + DHCP + TTL){RESET}")
        print(f"  [5] Restore original identity")
        print()
        print(f"  {BOLD}Startup:{RESET}")
        print(f"  [6] Enable identity on boot")
        print(f"  [7] Disable identity on boot")
        print()
        print(f"  [0] Back to main menu")
        print()

        choice = input(f"  Select: ").strip()

        if choice == "1":
            print()
            _run_identity_cmd(["--status"])
            pause()

        elif choice == "2":
            _generate_identity()
            pause()

        elif choice == "3":
            # Apply IPv6 token only — lighter touch
            if not has_identity:
                print(f"\n  {YELLOW}No identity config found. Generating...{RESET}")
                _generate_identity()
                identity = load_identity()
                if not identity:
                    print(f"  {RED}Failed to generate identity config{RESET}")
                    pause()
                    continue

            token = identity.get("ipv6_token", "")
            interface = identity.get("interface", "")
            if not token:
                print(f"  {RED}No IPv6 token in config{RESET}")
                pause()
                continue

            print(f"\n  Applying IPv6 token: {token}")
            print(f"  Interface: {interface}")

            if IS_WINDOWS:
                # Windows: use netsh to set token
                result = run_cmd([
                    "netsh", "interface", "ipv6", "set", "global",
                    f"randomizeidentifiers=disabled"
                ])
                result = run_cmd([
                    "powershell", "-Command",
                    f"Set-NetIPv6Protocol -RandomizeIdentifiers Disabled; "
                    f"Set-NetIPv6Protocol -UseTemporaryAddresses Disabled"
                ])
                result = run_cmd([
                    "netsh", "interface", "ipv6", "set", "privacy",
                    "state=disabled"
                ])
                # Set the token via identity manager (it handles platform details)
                _run_identity_cmd(["--apply"], need_admin=True)
                print(f"\n  {GREEN}IPv6 token applied{RESET}")
                print(f"  {DIM}Run 'identity status' to verify{RESET}")
            else:
                _run_identity_cmd(["--apply"], need_admin=True)
                print(f"\n  {GREEN}IPv6 token applied{RESET}")
            pause()

        elif choice == "4":
            if not has_identity:
                print(f"\n  {YELLOW}No identity config found. Generating...{RESET}")
                _generate_identity()
            print(f"\n  {BOLD}Applying full network identity...{RESET}")
            print(f"  {DIM}This changes: MAC, hostname, IPv6 token, MTU, DHCP, TTL{RESET}")
            confirm = input(f"  Continue? [y/N]: ").strip().lower()
            if confirm in ("y", "yes"):
                _run_identity_cmd(["--apply"], need_admin=True)
            pause()

        elif choice == "5":
            if not has_backup:
                print(f"\n  {YELLOW}No backup found — nothing to restore{RESET}")
            else:
                confirm = input(f"\n  Restore original identity? [y/N]: ").strip().lower()
                if confirm in ("y", "yes"):
                    _run_identity_cmd(["--restore"], need_admin=True)
            pause()

        elif choice == "6":
            _enable_identity_startup()
            pause()

        elif choice == "7":
            _disable_identity_startup()
            pause()

        elif choice == "0":
            break


def _enable_identity_startup():
    """Enable identity apply on boot."""
    if IS_LINUX:
        # Create a systemd service that runs before cobratail
        if not is_admin():
            request_admin("Installing systemd service")
            return

        python = get_python()
        service_content = textwrap.dedent(f"""\
            [Unit]
            Description=Cobra Identity Manager
            Before={SERVICE_NAME}.service
            After=network-online.target

            [Service]
            Type=oneshot
            ExecStart={python} {IDENTITY_SCRIPT} --apply
            RemainAfterExit=yes
            WorkingDirectory={IDENTITY_SCRIPT.parent}

            [Install]
            WantedBy=multi-user.target
        """)
        service_path = Path("/etc/systemd/system/cobra-identity.service")
        service_path.write_text(service_content)
        run_cmd(["sudo", "systemctl", "daemon-reload"])
        run_cmd(["sudo", "systemctl", "enable", "cobra-identity.service"])
        print(f"  {GREEN}Identity will apply on boot (before client starts){RESET}")
    else:
        # Windows: Scheduled Task as SYSTEM at startup
        python = get_python()
        ps_commands = [
            f'$action = New-ScheduledTaskAction -Execute "{python}" '
            f'-Argument "{IDENTITY_SCRIPT} --apply" '
            f'-WorkingDirectory "{IDENTITY_SCRIPT.parent}"',
            '$trigger = New-ScheduledTaskTrigger -AtStartup',
            '$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries '
            '-DontStopIfGoingOnBatteries -StartWhenAvailable '
            '-ExecutionTimeLimit (New-TimeSpan -Minutes 5)',
            '$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" '
            '-LogonType ServiceAccount -RunLevel Highest',
            f'Register-ScheduledTask -TaskName "{IDENTITY_TASK_NAME}" '
            f'-Action $action -Trigger $trigger -Settings $settings '
            f'-Principal $principal '
            f'-Description "Applies Cobra network identity at startup" -Force',
        ]
        result = run_cmd(["powershell", "-Command", "; ".join(ps_commands)])
        if result.returncode == 0:
            print(f"  {GREEN}Identity will apply on boot (as SYSTEM, before login){RESET}")
        else:
            print(f"  {RED}Failed: {result.stderr.strip()}{RESET}")


def _disable_identity_startup():
    """Disable identity apply on boot."""
    if IS_LINUX:
        run_cmd(["sudo", "systemctl", "disable", "cobra-identity.service"])
        service_path = Path("/etc/systemd/system/cobra-identity.service")
        if service_path.exists() and is_admin():
            service_path.unlink()
            run_cmd(["sudo", "systemctl", "daemon-reload"])
        print(f"  {GREEN}Identity startup disabled{RESET}")
    else:
        result = run_cmd([
            "powershell", "-Command",
            f"Unregister-ScheduledTask -TaskName '{IDENTITY_TASK_NAME}' -Confirm:$false"
        ])
        if result.returncode == 0:
            print(f"  {GREEN}Identity startup disabled{RESET}")
        else:
            print(f"  {RED}Failed or task not found: {result.stderr.strip()}{RESET}")


# =============================================================================
# CONNECTION STATUS & INFO
# =============================================================================

def show_connection_details():
    """Display detailed connection information."""
    print_header("Connection Details")

    enrollment = load_enrollment()
    state = load_state()
    status = get_service_status()

    # Service status
    if status == "running":
        status_str = f"{GREEN}● running{RESET}"
    elif status == "stopped":
        status_str = f"{RED}● stopped{RESET}"
    else:
        status_str = f"{YELLOW}● {status}{RESET}"

    print(f"  Service:        {status_str}")
    pid = get_client_pid()
    if pid:
        print(f"  PID:            {pid}")
    print()

    # Enrollment info
    print(f"  {BOLD}Enrollment{RESET}")
    print(f"  Node name:      {enrollment.get('node_name', 'not enrolled')}")
    print(f"  Device ID:      {enrollment.get('device_id', 'not enrolled')}")
    print(f"  Enrolled at:    {enrollment.get('enrolled_at', 'never')}")
    print()

    # Connection info
    print(f"  {BOLD}Connection{RESET}")
    print(f"  VPN address:    {state.get('vpn_address', 'not connected')}")
    print(f"  Lighthouse:     {state.get('lighthouse_url', 'n/a')}")
    print(f"  Local network:  {state.get('is_local', 'unknown')}")
    print(f"  WG endpoint:    {state.get('wg_endpoint', 'n/a')}")
    using_wstunnel = state.get('using_wstunnel', False)
    if using_wstunnel:
        print(f"  Transport:      {YELLOW}wstunnel TCP fallback{RESET} (UDP blocked on this network)")
    else:
        transport = "direct UDP" if state.get('wg_endpoint') else "n/a"
        print(f"  Transport:      {transport}")
    print(f"  Connected at:   {state.get('connected_at', 'never')}")
    print()

    # URLs
    print(f"  {BOLD}Lighthouse URLs{RESET}")
    print(f"  Public:         {enrollment.get('lighthouse_public', 'not set')}")
    print(f"  LAN:            {enrollment.get('lighthouse_local', 'not set')}")
    print()

    # Cert fingerprint
    fp = enrollment.get("cert_fingerprint", "")
    if fp:
        print(f"  {BOLD}TLS{RESET}")
        print(f"  Cert pin:       {fp[:32]}...")
    print()

    # Mesh peers
    if MESH_PEERS_PATH.exists():
        try:
            peers = json.loads(MESH_PEERS_PATH.read_text())
            if peers:
                print(f"  {BOLD}Mesh Peers ({len(peers)}){RESET}")
                for pubkey, info in peers.items():
                    mesh_ip = info.get("mesh_ip", info.get("vpn_address", "?"))
                    endpoint = info.get("endpoint", "?")
                    print(f"  {mesh_ip:18s} → {endpoint}")
                print()
        except Exception:
            pass

    pause()


def show_logs():
    """Show recent client logs."""
    print_header("Client Logs")

    if IS_LINUX:
        service_file = Path(f"/etc/systemd/system/{SERVICE_NAME}.service")
        if service_file.exists():
            print(f"  {DIM}Showing last 50 lines from journalctl...{RESET}\n")
            subprocess.run(
                ["journalctl", "-u", SERVICE_NAME, "-n", "50", "--no-pager"],
                text=True,
            )
        else:
            log_path = LOG_DIR / "client.log"
            if log_path.exists():
                print(f"  {DIM}Showing last 50 lines from {log_path}...{RESET}\n")
                subprocess.run(["tail", "-50", str(log_path)], text=True)
            else:
                print(f"  {YELLOW}No log file found{RESET}")
    else:
        log_path = LOG_DIR / "client.log"
        if log_path.exists():
            print(f"  {DIM}Showing last 50 lines from {log_path}...{RESET}\n")
            # Read last 50 lines
            lines = log_path.read_text(errors="replace").splitlines()
            for line in lines[-50:]:
                print(f"  {line}")
        else:
            print(f"  {YELLOW}No log file found{RESET}")

    pause()


# =============================================================================
# SETTINGS
# =============================================================================

def settings_menu():
    """Settings submenu."""
    while True:
        print_header("Settings")

        enrollment = load_enrollment()

        print(f"  {BOLD}Lighthouse URLs{RESET}")
        print(f"  [1] Change public URL  {DIM}(current: {enrollment.get('lighthouse_public', 'not set')}){RESET}")
        print(f"  [2] Change LAN URL     {DIM}(current: {enrollment.get('lighthouse_local', 'not set')}){RESET}")
        print()
        print(f"  {BOLD}Service{RESET}")
        startup = f"{GREEN}enabled{RESET}" if is_startup_enabled() else f"{DIM}disabled{RESET}"
        print(f"  [3] Toggle run on startup  {DIM}(current: {startup}){RESET}")
        print()
        print(f"  {BOLD}Advanced{RESET}")
        print(f"  [4] Re-enroll this device")
        print(f"  [5] Reset all data {DIM}(removes enrollment, state, keys){RESET}")
        print()

        # wstunnel status
        wstunnel_path = BIN_DIR / ("wstunnel.exe" if IS_WINDOWS else "wstunnel")
        if wstunnel_path.is_file() and (IS_WINDOWS or os.access(wstunnel_path, os.X_OK)):
            ws_status = f"{GREEN}installed{RESET}"
        elif shutil.which("wstunnel"):
            ws_status = f"{GREEN}installed (PATH){RESET}"
        else:
            ws_status = f"{YELLOW}not installed{RESET} {DIM}(public wifi fallback unavailable){RESET}"
        print(f"  {DIM}wstunnel:  {ws_status}{RESET}")
        ws_installer = BIN_DIR / "install_wstunnel.sh"
        if not IS_WINDOWS and ws_installer.exists():
            print(f"  [6] Install / repair wstunnel")
        print()
        print(f"  [0] Back to main menu")
        print()

        choice = input(f"  Select: ").strip()

        if choice == "1":
            new_url = input(f"\n  New public URL: ").strip()
            if new_url and new_url.startswith("https://"):
                enrollment["lighthouse_public"] = new_url
                ENROLLMENT_PATH.write_text(json.dumps(enrollment, indent=2))
                print(f"  {GREEN}Updated. Restart service to apply.{RESET}")
            elif new_url:
                print(f"  {RED}URL must start with https://{RESET}")
            pause()

        elif choice == "2":
            new_url = input(f"\n  New LAN URL (empty to clear): ").strip()
            if new_url and not new_url.startswith("https://"):
                new_url = f"https://{new_url}"
            enrollment["lighthouse_local"] = new_url
            ENROLLMENT_PATH.write_text(json.dumps(enrollment, indent=2))
            print(f"  {GREEN}Updated. Restart service to apply.{RESET}")
            pause()

        elif choice == "3":
            if is_startup_enabled():
                disable_startup()
            else:
                enable_startup()
            pause()

        elif choice == "4":
            print(f"\n  {YELLOW}This will re-enroll your device with a new token.{RESET}")
            confirm = input(f"  Continue? [y/N]: ").strip().lower()
            if confirm in ("y", "yes"):
                # Stop service first
                if get_service_status() == "running":
                    stop_service()
                enrollment_wizard()

        elif choice == "6" and not IS_WINDOWS and (BIN_DIR / "install_wstunnel.sh").exists():
            print()
            cmd = [str(BIN_DIR / "install_wstunnel.sh"), "--force"]
            if os.geteuid() != 0:
                cmd = ["sudo"] + cmd
            subprocess.run(cmd)
            print(f"\n  {DIM}Restart the service so the client picks it up.{RESET}")
            pause()

        elif choice == "5":
            print(f"\n  {RED}WARNING: This will delete ALL Cobra user data:{RESET}")
            print(f"    - Enrollment credentials")
            print(f"    - WireGuard keys and configs")
            print(f"    - Client state and mesh peers")
            print(f"    - Identity config and backup")
            print(f"    - Log files")
            print(f"\n  {DIM}(Program files in bin/ will not be removed){RESET}")
            confirm = input(f"\n  Type 'DELETE' to confirm: ").strip()
            if confirm == "DELETE":
                # Stop service
                if get_service_status() == "running":
                    stop_service()
                # Start-at-logon would launch a client with no enrollment and no
                # key. Remove it; turn it back on after enrolling again.
                try:
                    if is_startup_enabled():
                        disable_startup()
                        print(f"    {DIM}Start-at-logon removed - turn it back on in Settings "
                              f"after you enroll again.{RESET}")
                except Exception:
                    pass
                # Remove only user data directories, NOT bin/ or install markers
                # This preserves the launcher, client scripts, and .deb package state
                for data_subdir in [CONFIG_DIR, DATA_DIR, LOG_DIR]:
                    if data_subdir.exists() and data_subdir != COBRATAIL_DIR and data_subdir != BIN_DIR:
                        shutil.rmtree(data_subdir, ignore_errors=True)
                        print(f"    Removed {data_subdir}")
                # If using flat layout (all dirs are COBRATAIL_DIR), selectively
                # delete known data files instead of the whole directory
                if CONFIG_DIR == COBRATAIL_DIR:
                    for data_file in [
                        ENROLLMENT_PATH, STATE_PATH, IDENTITY_PATH,
                        IDENTITY_BACKUP_PATH, MESH_PEERS_PATH,
                        CERT_FINGERPRINT_PATH,
                        DEVICE_SECRET_PATH,
                        COBRATAIL_DIR / "client_id",
                        COBRATAIL_DIR / "wg_quantum.conf",
                        COBRATAIL_DIR / "wg_mesh.conf",
                        COBRATAIL_DIR / "client_state.json",
                    ]:
                        if data_file.exists():
                            data_file.unlink(missing_ok=True)
                            print(f"    Removed {data_file.name}")
                # Also clean up legacy dir
                legacy = Path.home() / ".quantum_vpn"
                if legacy.exists():
                    shutil.rmtree(legacy, ignore_errors=True)
                    print(f"    Removed legacy dir {legacy}")
                print(f"\n  {GREEN}All user data removed. Run 'cobra' to re-enroll.{RESET}")
            else:
                print(f"  {DIM}Cancelled{RESET}")
            pause()

        elif choice == "0":
            break

# =============================================================================
# UPDATE FROM GITHUB
# =============================================================================

def get_local_version() -> str:
    """Read the locally installed version from disk, fall back to the
    hardcoded VERSION constant if no version.txt exists."""
    if VERSION_FILE.exists():
        try:
            return VERSION_FILE.read_text().strip()
        except Exception:
            pass
    return VERSION


def get_remote_version() -> str | None:
    """Fetch the latest version string from GitHub. Returns None on failure."""
    url = f"{GITHUB_RAW_BASE}/version.txt"
    try:
        import urllib.request
        resp = urllib.request.urlopen(url, timeout=10)
        return resp.read().decode().strip()
    except Exception:
        return None


def fetch_github_file(filename: str) -> bytes | None:
    """Download one repo file into memory. None on failure."""
    try:
        import urllib.request
        req = urllib.request.Request(f"{GITHUB_RAW_BASE}/{filename}",
                                     headers={"Cache-Control": "no-cache"})
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.read()
    except Exception as e:
        print(f"    {RED}Failed to download {filename}: {e}{RESET}")
        return None


def _same_file(data: bytes, dest: Path) -> bool:
    """True if dest already holds data (ignoring Windows vs Linux line endings)."""
    try:
        have = dest.read_bytes()
    except OSError:
        return False
    return have.replace(b"\r\n", b"\n") == data.replace(b"\r\n", b"\n")


def install_file_bytes(filename: str, data: bytes, dest: Path) -> bool:
    """Validate, back up the old file, and put data in place."""
    tmp_path = dest.with_suffix(dest.suffix + ".tmp")
    try:
        dest.parent.mkdir(parents=True, exist_ok=True)
        if filename.endswith(".py"):
            import ast
            try:
                ast.parse(data.decode("utf-8"))
            except (SyntaxError, UnicodeDecodeError) as e:
                print(f"    {RED}Downloaded {filename} is broken: {e}{RESET}")
                return False
        tmp_path.write_bytes(data)
        if dest.exists():
            try:
                shutil.copy2(dest, dest.with_suffix(dest.suffix + f".bak.{int(time.time())}"))
            except Exception:
                pass
        shutil.move(str(tmp_path), str(dest))
        try:
            os.chmod(dest, 0o755)
        except Exception:
            pass
        return True
    except Exception as e:
        print(f"    {RED}Failed to install {filename}: {e}{RESET}")
        try:
            tmp_path.unlink()
        except Exception:
            pass
        return False


def download_github_file(filename: str, dest: Path) -> bool:
    """Download a single file from the GitHub repo to the destination path.
    Atomic-ish: downloads to .tmp, validates Python syntax, backs up the old
    file with a timestamped suffix, then moves into place. Returns True on
    success, False on any failure (including syntax errors in downloaded code).
    """
    url = f"{GITHUB_RAW_BASE}/{filename}"
    tmp_path = dest.with_suffix(dest.suffix + ".tmp")
    try:
        import urllib.request
        # Make sure parent directory exists (handles fresh installs)
        dest.parent.mkdir(parents=True, exist_ok=True)

        urllib.request.urlretrieve(url, str(tmp_path))

        # Validate Python files by parsing them — never install broken code
        if filename.endswith(".py"):
            import ast
            try:
                ast.parse(tmp_path.read_text(encoding="utf-8"))
            except SyntaxError as e:
                print(f"    {RED}Downloaded {filename} has syntax errors: {e}{RESET}")
                tmp_path.unlink(missing_ok=True)
                return False

        # Backup existing file with a timestamp so we can roll back manually
        if dest.exists():
            backup = dest.with_suffix(dest.suffix + f".bak.{int(time.time())}")
            try:
                shutil.copy2(dest, backup)
            except Exception:
                pass  # Best effort; not fatal if backup fails

        # Atomic-ish replace
        shutil.move(str(tmp_path), str(dest))
        try:
            os.chmod(dest, 0o755)
        except Exception:
            pass  # chmod is a no-op on Windows
        return True

    except Exception as e:
        print(f"    {RED}Failed to download {filename}: {e}{RESET}")
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except Exception:
                pass
        return False

def check_for_updates():
    """Check GitHub for newer files and pull them in place.

    Works for any install layout (.deb, .exe, manual install) by pulling
    raw files directly from the GitHub repo instead of relying on `git pull`.
    Each Python file is validated by parsing before it replaces the installed
    copy, and the old file is backed up with a timestamped suffix.

    Note: only updates Python source files. liboqs, WireGuard, and other
    system dependencies still require a full reinstall via the .deb / .exe.
    """
    print_header("Check for Updates")

    local_version = get_local_version()
    print(f"  Current version: {local_version}")
    print(f"  {DIM}Checking GitHub ({GITHUB_REPO}, {GITHUB_BRANCH} branch)...{RESET}")

    remote_version = get_remote_version()
    if remote_version is None:
        print(f"\n  {RED}Could not reach GitHub. Check your internet connection.{RESET}")
        pause()
        return

    print(f"  Latest version:  {remote_version}")
    print(f"  {DIM}Comparing installed files with GitHub...{RESET}")

    # Compare the real files too: a pushed change without a version bump used
    # to be reported as "Already up to date" and never installed.
    fetched = {}
    for filename, dest_path in UPDATABLE_FILES.items():
        if dest_path == VERSION_FILE:
            continue
        data = fetch_github_file(filename)
        if data is None:
            print(f"\n  {RED}Could not download {filename} from GitHub - nothing changed.{RESET}")
            pause()
            return
        if not _same_file(data, dest_path):
            fetched[filename] = data
    print()

    if remote_version == local_version and not fetched:
        print(f"  {GREEN}Already up to date.{RESET}")
        pause()
        return

    if remote_version == local_version:
        print(f"  {YELLOW}Same version number ({local_version}), but these files differ "
              f"from GitHub:{RESET}")
    else:
        print(f"  {GREEN}Update available: {local_version} → {remote_version}{RESET}")
        print()
        print(f"  {DIM}Files that changed:{RESET}")
    for filename in fetched:
        print(f"    • {filename}")
    if not fetched:
        print(f"    {DIM}(none - only the version number){RESET}")
    print()
    print(f"  {DIM}Note: only Python source files are updated. System packages")
    print(f"  (liboqs, wireguard-tools, etc.) still require a full .deb / .exe")
    print(f"  reinstall when they change.{RESET}")
    print()

    # Permission check — writing to /opt/cobratail/bin or Program Files
    # requires elevation. Bail early with a helpful message rather than
    # half-updating and failing partway through.
    if not is_admin():
        if IS_WINDOWS:
            print(f"  {YELLOW}Updates require Administrator privileges.{RESET}")
            print(f"  {DIM}Right-click the terminal and 'Run as Administrator', then re-run.{RESET}")
        else:
            print(f"  {YELLOW}Updates require root privileges.{RESET}")
            print(f"  {DIM}Re-run with: sudo cobra{RESET}")
        pause()
        return

    confirm = input(f"  Download and install? [Y/n]: ").strip().lower()
    if confirm not in ("", "y", "yes"):
        print(f"  {DIM}Update cancelled.{RESET}")
        pause()
        return

    print()
    updated = 0
    failed = 0
    for filename, dest_path in UPDATABLE_FILES.items():
        if dest_path == VERSION_FILE or filename not in fetched:
            continue        # version.txt is written once, below; unchanged files are skipped
        print(f"  Updating {filename}...", end=" ", flush=True)
        if install_file_bytes(filename, fetched[filename], dest_path):
            print(f"{GREEN}OK{RESET} {DIM}-> {dest_path}{RESET}")
            updated += 1
        else:
            print(f"{RED}FAILED{RESET}")
            failed += 1

    # Update version.txt last so it only bumps if everything else succeeded
    if failed == 0:
        try:
            VERSION_FILE.parent.mkdir(parents=True, exist_ok=True)
            VERSION_FILE.write_text(remote_version)
            print(f"  Updating version.txt... {GREEN}OK{RESET} (v{remote_version}) {DIM}-> {VERSION_FILE}{RESET}")
        except Exception as e:
            print(f"  {YELLOW}Could not write version.txt: {e}{RESET}")

    print()
    if failed == 0:
        print(f"  {GREEN}Updated {updated} file(s) successfully.{RESET}")
        print(f"  {YELLOW}This menu is still running the old code - close it and run "
              f"'cobra' again after this.{RESET}")
        print()

        # Offer to restart the service so changes take effect immediately
        if get_service_status() == "running":
            print(f"  {DIM}The client service is currently running.{RESET}")
            print(f"  {DIM}Updated code won't take effect until the service is restarted.{RESET}")
            if IS_LINUX:
                print(f"  {YELLOW}Note: if you're SSH'd in over the VPN, restarting may disconnect you.{RESET}")
            print()
            confirm = input(f"  Restart the client service now? [Y/n]: ").strip().lower()
            if confirm in ("", "y", "yes"):
                restart_service()
            else:
                print(f"  {DIM}Service not restarted. Restart manually when ready:{RESET}")
                if IS_WINDOWS:
                    print(f"    {DIM}cobra --restart{RESET}")
                else:
                    print(f"    {DIM}sudo systemctl restart cobratail   # (or 'cobra --restart'){RESET}")
        else:
            print(f"  {DIM}Service is currently stopped — start it normally to use the new code.{RESET}")
    else:
        print(f"  {YELLOW}Updated {updated}, {failed} failed.{RESET}")
        print(f"  {DIM}Old files are backed up with .bak.<timestamp> suffix in {BIN_DIR}.{RESET}")

    pause()

# =============================================================================
# MAIN MENU
# =============================================================================

def main_menu():
    """Main interactive menu loop."""
    while True:
        print_banner()

        enrollment = load_enrollment()
        status = get_service_status()

        # Status bar
        node_name = enrollment.get("node_name", "not enrolled")
        vpn_addr = load_state().get("vpn_address", "—")

        if status == "running":
            status_str = f"{GREEN}● Connected{RESET}"
        elif status == "stopped":
            status_str = f"{RED}● Disconnected{RESET}"
        else:
            status_str = f"{YELLOW}● {status}{RESET}"

        print(f"  Node: {BOLD}{node_name}{RESET}    VPN: {BOLD}{vpn_addr}{RESET}    {status_str}")
        print()

        # Menu options
        if status == "running":
            print(f"  [1] {RED}Stop{RESET} client")
            print(f"  [2] Restart client")
        else:
            print(f"  [1] {GREEN}Start{RESET} client")
            print(f"  [2] —")

        print(f"  [3] Connection details")
        print(f"  [4] Mesh peers")
        print(f"  [5] Identity manager")
        print(f"  [6] View logs")
        print(f"  [7] Settings")
        print(f"  [8] Check for updates")
        print()
        print(f"  [0] Exit")
        print()

        choice = input(f"  Select: ").strip()

        if choice == "1":
            if status == "running":
                stop_service()
                pause()
            else:
                start_service()
                pause()

        elif choice == "2":
            if status == "running":
                restart_service()
                pause()

        elif choice == "3":
            show_connection_details()

        elif choice == "4":
            show_mesh_peers()

        elif choice == "5":
            identity_menu()

        elif choice == "6":
            show_logs()

        elif choice == "7":
            settings_menu()

        elif choice == "8":
            check_for_updates()

        elif choice == "0":
            print(f"\n  {DIM}Goodbye!{RESET}\n")
            break


def _lighthouse_session(enrollment: dict):
    """A requests session pinned to the Lighthouse certificate and carrying this
    device's credentials — the same rules client.py follows. None (with a
    message) if that can't be done safely."""
    import requests
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    fp = (enrollment.get("cert_fingerprint", "") or "").lower().replace(":", "")
    if not fp:
        print(f"  {RED}No pinned certificate on file — not contacting the Lighthouse.{RESET}")
        print(f"  {DIM}Re-enroll with a current enrollment key.{RESET}")
        return None
    try:
        secret = DEVICE_SECRET_PATH.read_text().strip()
    except PermissionError:
        print(f"  {YELLOW}The device credentials are readable by root only.{RESET}")
        print(f"  {DIM}Re-run with: sudo cobra{RESET}")
        return None
    except OSError:
        secret = ""
    if not secret:
        # A request without a key counts as a failed login on the Lighthouse;
        # ten of them lock this computer out for everyone, the client included.
        print(f"  {RED}This device has no key on file - not contacting the Lighthouse.{RESET}")
        print(f"  {DIM}Enroll it (Settings -> Re-enroll), with a key from: "
              f"lighthouse add-node <name> --reissue{RESET}")
        return None

    class _Pinned(requests.adapters.HTTPAdapter):
        def init_poolmanager(self, *a, **kw):
            kw["assert_fingerprint"] = fp
            return super().init_poolmanager(*a, **kw)

        def send(self, request, **kw):
            kw["verify"] = False
            return super().send(request, **kw)

    s = requests.Session()
    s.mount("https://", _Pinned())
    if secret:
        s.headers["Authorization"] = f"Bearer {secret}"
    return s


def show_mesh_peers():
    """Display all known peers from the Lighthouse with online/offline state.
    Annotates peers that have an active mesh tunnel with handshake health."""
    print_header("Peers")

    enrollment = load_enrollment()
    public_url = enrollment.get("lighthouse_public", "")
    local_url = enrollment.get("lighthouse_local", "")
    my_device_id = enrollment.get("device_id", "")

    if not (public_url or local_url):
        print(f"  {RED}Not enrolled — no Lighthouse to query.{RESET}")
        pause()
        return

    try:
        import requests
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    except ImportError:
        print(f"  {RED}requests not installed.{RESET}")
        pause()
        return

    session = _lighthouse_session(enrollment)
    if session is None:
        pause()
        return

    # Prefer LAN URL, fall back to public
    peers = None
    errors = []          # one line per URL tried, so a LAN failure isn't hidden
    for url in [local_url, public_url]:
        if not url:
            continue
        try:
            resp = session.get(f"{url}/api/v1/peers", timeout=8)
            if resp.status_code == 200:
                peers = resp.json().get("peers", [])
                break
            if resp.status_code == 401:
                errors.append((url, "credentials refused - re-enroll this device"))
            elif resp.status_code == 429:
                errors.append((url, "locked out after too many failed logins - "
                                    "wait 10 min or restart the Lighthouse"))
            else:
                errors.append((url, f"HTTP {resp.status_code}"))
        except requests.exceptions.SSLError:
            errors.append((url, "certificate does not match the pinned one"))
        except requests.exceptions.ConnectionError as e:
            msg = str(e)
            if "10061" in msg or "refused" in msg.lower():
                errors.append((url, "connection refused"))
            elif "timed out" in msg.lower():
                errors.append((url, "timed out"))
            else:
                errors.append((url, msg[:120]))
        except Exception as e:
            errors.append((url, f"{type(e).__name__}: {str(e)[:120]}"))

    if peers is None:
        print(f"  {RED}Could not reach Lighthouse{RESET}")
        for url, err in errors:
            print(f"    {url}  {DIM}{err}{RESET}")
        if len(errors) > 1:
            print(f"  {DIM}(The public address is usually refused from inside your own "
                  f"network - the LAN line is the one that matters at home.){RESET}")
        pause()
        return

    if not peers:
        print(f"  {DIM}No peers registered yet.{RESET}")
        pause()
        return

    # Map vpn_address → pubkey from local mesh state
    pubkey_by_vpn = {}
    if MESH_PEERS_PATH.exists():
        try:
            for pubkey, info in json.loads(MESH_PEERS_PATH.read_text()).items():
                vpn = info.get("vpn_address")
                if vpn:
                    pubkey_by_vpn[vpn] = pubkey
        except Exception:
            pass

    # Map pubkey → last-handshake timestamp via `wg show wg_mesh latest-handshakes`
    handshake_by_pubkey = {}
    if pubkey_by_vpn:
        if IS_WINDOWS:
            wg_path = r"C:\Program Files\WireGuard\wg.exe"
            if not Path(wg_path).exists():
                wg_path = "wg"
        else:
            wg_path = "wg"
        wg_cmd = [wg_path, "show", "wg_mesh", "latest-handshakes"]
        if not IS_WINDOWS:
            wg_cmd = ["sudo"] + wg_cmd
        result = run_cmd(wg_cmd)
        if result.returncode == 0 and result.stdout.strip():
            for line in result.stdout.strip().splitlines():
                parts = line.split("\t")
                if len(parts) == 2 and parts[1].isdigit():
                    handshake_by_pubkey[parts[0]] = int(parts[1])

    online_count = sum(1 for p in peers if p.get("status") == "online")
    print(f"  {BOLD}Network: {len(peers)} node(s), {online_count} online{RESET}")
    print()
    print(f"      {'Hostname':<24s} {'VPN IP':<18s} {'Status':<8s} Mesh")
    print(f"      {'─'*24} {'─'*18} {'─'*8} {'─'*24}")

    # Sort: online first, then alphabetical by hostname
    peers.sort(key=lambda p: (p.get("status") != "online", p.get("hostname", "")))

    now = int(time.time())
    for p in peers:
        hostname = p.get("hostname", "") or "—"
        vpn = p.get("vpn_address", "") or "—"
        status = p.get("status", "unknown")
        is_self = (p.get("device_id", "") == my_device_id)

        dot = f"{GREEN}●{RESET}" if status == "online" else f"{RED}●{RESET}"

        # Per-peer mesh column: handshake health if a tunnel exists, else self/none
        if is_self:
            mesh_str = f"{DIM}(this device){RESET}"
        elif vpn in pubkey_by_vpn:
            pubkey = pubkey_by_vpn[vpn]
            ts = handshake_by_pubkey.get(pubkey, 0)
            if ts > 0:
                age = now - ts
                if age < 120:
                    mesh_str = f"{GREEN}healthy{RESET} ({age}s)"
                elif age < 300:
                    mesh_str = f"{YELLOW}stale{RESET} ({age}s)"
                else:
                    mesh_str = f"{RED}dead{RESET} ({age}s)"
            else:
                mesh_str = f"{DIM}no handshake{RESET}"
        else:
            mesh_str = f"{DIM}—{RESET}"

        host_display = (hostname[:23] + "…") if len(hostname) > 24 else hostname

        print(f"   {dot}  {host_display:<24s} {vpn:<18s} {status:<8s} {mesh_str}")

    print()
    pause()

# =============================================================================
# CLI ENTRY POINT
# =============================================================================

def main():
    """CLI entry point — handles both direct commands and interactive menu."""
    import argparse

    parser = argparse.ArgumentParser(
        description="CobraTail VPN — Client Launcher",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""\
            Examples:
              cobra                  Interactive menu
              cobra --start          Start the VPN client
              cobra --stop           Stop the VPN client
              cobra --status         Show connection status
              cobra --enroll         Run enrollment wizard
        """),
    )
    parser.add_argument("--start", action="store_true", help="Start client service")
    parser.add_argument("--stop", action="store_true", help="Stop client service")
    parser.add_argument("--restart", action="store_true", help="Restart client service")
    parser.add_argument("--status", action="store_true", help="Show connection status")
    parser.add_argument("--enroll", action="store_true", help="Run enrollment wizard")
    parser.add_argument("--version", action="store_true", help="Show version")

    args = parser.parse_args()

    # Direct commands (non-interactive)
    if args.version:
        print(f"CobraTail VPN Client v{VERSION}")
        return

    if args.start:
        if not is_enrolled():
            print(f"  {RED}Not enrolled. Run 'cobra --enroll' first.{RESET}")
            sys.exit(1)
        start_service()
        return

    if args.stop:
        stop_service()
        return

    if args.restart:
        if not is_enrolled():
            print(f"  {RED}Not enrolled. Run 'cobra --enroll' first.{RESET}")
            sys.exit(1)
        restart_service()
        return

    if args.status:
        enrollment = load_enrollment()
        state = load_state()
        status = get_service_status()

        if status == "running":
            print(f"  {GREEN}● Connected{RESET}")
        else:
            print(f"  {RED}● Disconnected{RESET}")

        print(f"  Node:       {enrollment.get('node_name', 'not enrolled')}")
        print(f"  VPN IP:     {state.get('vpn_address', '—')}")
        print(f"  Lighthouse: {state.get('lighthouse_url', '—')}")
        print(f"  Local:      {state.get('is_local', '—')}")
        pid = get_client_pid()
        if pid:
            print(f"  PID:        {pid}")
        return

    if args.enroll:
        enrollment_wizard()
        return

    # Interactive mode — enrollment wizard on first run, otherwise main menu
    try:
        if not is_enrolled():
            print_banner()
            print(f"  {YELLOW}This device is not enrolled yet.{RESET}")
            print()
            if enrollment_wizard():
                main_menu()
        else:
            main_menu()
    except KeyboardInterrupt:
        print(f"\n\n  {DIM}Goodbye!{RESET}\n")


if __name__ == "__main__":
    main()
