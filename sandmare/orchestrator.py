"""
Orchestrateur VMware pour SandMare :
- Validation statique des en-têtes PE (architecture, DLL vs EXE, exports, dépendances).
- Adaptation automatique des arguments de lancement (Sysinternals -accepteula, CLI < NUL).
- Gestion du cycle de vie VMware via vmrun (snapshot, démarrage nogui, copie, collecte).
- Surveillance dynamique adaptative (min_duration -> max_duration) ignorant WerFault/Sysmon.
- Export binaire rapide wevtutil.exe (.evtx) + conversion JSON côté hôte.
- Capture automatique des codes de crash Windows (EventID 1000) en cas d'échec.
"""

from __future__ import annotations

import json
import os
import re
import struct
import subprocess
import tempfile
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

try:
    from evtx import PyEvtxParser
except ImportError:  # pragma: no cover
    PyEvtxParser = None  # type: ignore[assignment]

load_dotenv()

VMRUN_PATH = os.getenv(
    "VMRUN_PATH",
    r"C:\Program Files (x86)\VMware\VMware Workstation\vmrun.exe",
)
VMX_PATH = os.getenv("VMX_PATH", r"C:\VMs\Sandbox1.vmx")
VM_SNAPSHOT = os.getenv("VM_SNAPSHOT", os.getenv("SNAPSHOT_NAME", "Clean_State_Sysmon"))
VM_PASSWORD = os.getenv("VM_PASSWORD", "")
GUEST_USER = os.getenv("GUEST_USER", "alexandre")
GUEST_PASS = os.getenv("GUEST_PASS", os.getenv("GUEST_PASSWORD", "invalide"))

GUEST_DESKTOP = rf"C:\Users\{GUEST_USER}\Desktop"
GUEST_LOG_EVTX = rf"C:\Users\{GUEST_USER}\Desktop\sysmon_trace.evtx"
GUEST_CRASH_TXT = rf"C:\Users\{GUEST_USER}\Desktop\crash_info.txt"
GUEST_RUNDLL32 = r"C:\Windows\System32\rundll32.exe"
GUEST_CMD = r"C:\Windows\System32\cmd.exe"
GUEST_POWERSHELL = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"

PREFERRED_DLL_EXPORTS = (
    "DllRegisterServer",
    "DllInstall",
    "DllUnregisterServer",
    "ServiceMain",
    "Start",
    "Run",
    "RunDLL",
    "Main",
    "Install",
    "Init",
    "Entry",
    "EntryPoint",
)

CRASH_CODES: dict[str, str] = {
    "0xc0000135": "DLL dépendante introuvable (VC++ Redist ou DLL locale manquante)",
    "0xc000007b": "Format d'image invalide (conflit x86/x64 ou PE altéré)",
    "0xe0434352": "Exception .NET non gérée (runtime .NET ou .config manquant)",
    "0xc0000005": "Violation d'accès mémoire (binaire corrompu ou Anti-VM)",
    "0xc0000409": "Stack buffer overrun / échec de protection interne",
    "0xc0000142": "Échec d'initialisation d'une DLL (DllMain a renvoyé FALSE)",
}

WINDOWS_CORE_DLLS = {
    "kernel32.dll",
    "kernelbase.dll",
    "ntdll.dll",
    "user32.dll",
    "gdi32.dll",
    "advapi32.dll",
    "shell32.dll",
    "ole32.dll",
    "oleaut32.dll",
    "ws2_32.dll",
    "wininet.dll",
    "winhttp.dll",
    "crypt32.dll",
    "bcrypt.dll",
    "shlwapi.dll",
    "comctl32.dll",
    "comdlg32.dll",
    "msvcrt.dll",
    "ucrtbase.dll",
    "secur32.dll",
    "rpcrt4.dll",
    "version.dll",
    "winmm.dll",
    "iphlpapi.dll",
    "psapi.dll",
    "userenv.dll",
    "wtsapi32.dll",
    "netapi32.dll",
    "urlmon.dll",
    "gdiplus.dll",
    "imm32.dll",
    "setupapi.dll",
    "dbghelp.dll",
    "wintrust.dll",
    "ncrypt.dll",
    "dnsapi.dll",
    "mpr.dll",
    "uxtheme.dll",
    "dwmapi.dll",
}

# Arguments sûrs en lecture seule pour les outils CLI et Sysinternals console
CLI_TOOL_ARGS: dict[str, list[str]] = {
    "fd.exe": ["win.ini", r"C:\Windows"],
    "strings.exe": ["-accepteula", r"C:\Windows\win.ini"],
    "strings64.exe": ["-accepteula", r"C:\Windows\win.ini"],
    "whois.exe": ["-accepteula", "localhost"],
    "whois64.exe": ["-accepteula", "localhost"],
    "psping.exe": ["-accepteula", "-n", "1", "127.0.0.1"],
    "psping64.exe": ["-accepteula", "-n", "1", "127.0.0.1"],
    "sigcheck.exe": ["-accepteula", r"C:\Windows\win.ini"],
    "sigcheck64.exe": ["-accepteula", r"C:\Windows\win.ini"],
    "handle.exe": ["-accepteula", "explorer.exe"],
    "handle64.exe": ["-accepteula", "explorer.exe"],
    "listdlls.exe": ["-accepteula", "explorer.exe"],
    "listdlls64.exe": ["-accepteula", "explorer.exe"],
    "pslist.exe": ["-accepteula"],
    "pslist64.exe": ["-accepteula"],
    "psinfo.exe": ["-accepteula"],
    "psinfo64.exe": ["-accepteula"],
    "tcpvcon.exe": ["-accepteula", "-a"],
    "tcpvcon64.exe": ["-accepteula", "-a"],
    "accesschk.exe": ["-accepteula", r"C:\Windows\win.ini"],
    "accesschk64.exe": ["-accepteula", r"C:\Windows\win.ini"],
    "autorunsc.exe": ["-accepteula"],
    "autorunsc64.exe": ["-accepteula"],
    "coreinfo.exe": ["-accepteula"],
    "coreinfo64.exe": ["-accepteula"],
    "clockres.exe": ["-accepteula"],
    "clockres64.exe": ["-accepteula"],
    "pipelist.exe": ["-accepteula"],
    "pipelist64.exe": ["-accepteula"],
    "logonsessions.exe": ["-accepteula"],
    "logonsessions64.exe": ["-accepteula"],
    "ntfsinfo.exe": ["-accepteula", "C:"],
    "ntfsinfo64.exe": ["-accepteula", "C:"],
    "pendmoves.exe": ["-accepteula"],
    "pendmoves64.exe": ["-accepteula"],
    "ldmdump.exe": ["-accepteula"],
    "volumeid.exe": ["-accepteula", "C:"],
    "volumeid64.exe": ["-accepteula", "C:"],
    "hex2dec.exe": ["-accepteula", "0x100"],
    "hex2dec64.exe": ["-accepteula", "0x100"],
    "regdelnull.exe": ["-accepteula", r"HKCU\Software"],
    "regdelnull64.exe": ["-accepteula", r"HKCU\Software"],
    "streams.exe": ["-accepteula", r"C:\Windows\win.ini"],
    "streams64.exe": ["-accepteula", r"C:\Windows\win.ini"],
    "xxd.exe": [r"C:\Windows\win.ini"],
    "neovim_cli_xxd.exe": [r"C:\Windows\win.ini"],
    "fzf.exe": ["--version"],
    "id.exe": [],
    "arch.exe": [],
}

# Outils Sysinternals sensibles (BSOD, arrêt système ou suppression) lancés avec -?
SYSINTERNALS_SAFE_ONLY = {
    "psshutdown.exe",
    "psshutdown64.exe",
    "pskill.exe",
    "pskill64.exe",
    "pssuspend.exe",
    "pssuspend64.exe",
    "sdelete.exe",
    "sdelete64.exe",
    "movefile.exe",
    "movefile64.exe",
    "notmyfault.exe",
    "notmyfault64.exe",
    "notmyfaultc.exe",
    "notmyfaultc64.exe",
    "ctrl2cap.exe",
    "sysmon.exe",
    "sysmon64.exe",
    "livekd.exe",
    "livekd64.exe",
}


def vmrun(
    args: list[str],
    guest: bool = False,
    check: bool = True,
    retries: int = 3,
    retry_delay: float = 2.0,
) -> subprocess.CompletedProcess[str]:
    """Exécute une commande vmrun avec gestion des verrous transitoires VMware."""
    cmd = [VMRUN_PATH, "-T", "ws"]
    if VM_PASSWORD:
        cmd.extend(["-vp", VM_PASSWORD])
    if guest:
        cmd.extend(["-gu", GUEST_USER, "-gp", GUEST_PASS])
    cmd.extend(args)

    last_exc: Exception | None = None
    for attempt in range(1, retries + 1):
        try:
            return subprocess.run(
                cmd,
                check=check,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
        except subprocess.CalledProcessError as exc:
            last_exc = exc
            if attempt < retries:
                time.sleep(retry_delay)
            else:
                raise
    raise RuntimeError(f"Échec vmrun : {last_exc}")


def wait_for_tools(timeout: int = 60, poll_interval: float = 1.5) -> None:
    """Attend que VMware Tools soit opérationnel dans l'OS invité."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        res = vmrun(["checkToolsState", VMX_PATH], check=False)
        state = (res.stdout or "").strip().lower()
        if state in {"running", "installed"}:
            return
        time.sleep(poll_interval)
    raise TimeoutError(f"VMware Tools indisponible après {timeout}s sur {VMX_PATH}.")


def _simulate_user_activity() -> None:
    """Simule un mouvement de souris dans la VM pour réveiller les binaires Anti-VM."""
    ps_cmd = (
        "Add-Type -AssemblyName System.Windows.Forms; "
        "[System.Windows.Forms.Cursor]::Position = "
        "New-Object System.Drawing.Point(520, 410)"
    )
    vmrun(
        [
            "runProgramInGuest",
            VMX_PATH,
            "-noWait",
            GUEST_POWERSHELL,
            "-NoProfile",
            "-WindowStyle",
            "Hidden",
            "-Command",
            ps_cmd,
        ],
        guest=True,
        check=False,
        retries=1,
    )


def _rva_to_offset(
    rva: int, sections: list[tuple[str, int, int, int, int]]
) -> int | None:
    """Convertit une adresse virtuelle relative (RVA) en offset fichier."""
    for _, v_addr, v_size, raw_ptr, raw_size in sections:
        span = max(v_size, raw_size)
        if v_addr <= rva < v_addr + span:
            return raw_ptr + (rva - v_addr)
    return None


def _read_cstring(data: bytes, offset: int | None, max_len: int = 256) -> str:
    """Lit une chaîne ASCII terminée par zéro."""
    if offset is None or offset < 0 or offset >= len(data):
        return ""
    end = data.find(b"\x00", offset, min(len(data), offset + max_len))
    if end == -1:
        end = min(len(data), offset + max_len)
    return data[offset:end].decode("ascii", errors="replace")


def _extract_original_filename(data: bytes) -> str | None:
    """Extrait OriginalFileName depuis les ressources UTF-16LE du binaire PE."""
    marker = "OriginalFileName".encode("utf-16le") + b"\x00\x00"
    idx = data.find(marker)
    if idx == -1:
        return None
    start = idx + len(marker)
    if start % 4 != 0:
        start += 4 - (start % 4)
    end = data.find(b"\x00\x00", start, min(len(data), start + 260))
    if end == -1 or end <= start:
        return None
    val = data[start:end].decode("utf-16le", errors="ignore").strip()
    return val if val and val.isprintable() else None


def _extract_dll_export(
    data: bytes,
    export_rva: int,
    sections: list[tuple[str, int, int, int, int]],
) -> str:
    """Extrait le point d'entrée le plus pertinent d'une DLL (ou DllMain)."""
    if export_rva == 0:
        return "DllMain"
    exp_offset = _rva_to_offset(export_rva, sections)
    if exp_offset is None or exp_offset + 40 > len(data):
        return "DllMain"

    num_names = struct.unpack_from("<I", data, exp_offset + 24)[0]
    names_rva = struct.unpack_from("<I", data, exp_offset + 32)[0]
    if num_names == 0 or names_rva == 0:
        return "DllMain"

    names_offset = _rva_to_offset(names_rva, sections)
    if names_offset is None or names_offset + 4 > len(data):
        return "DllMain"

    exported_names: list[str] = []
    for i in range(min(num_names, 128)):
        entry_pos = names_offset + i * 4
        if entry_pos + 4 > len(data):
            break
        name_rva = struct.unpack_from("<I", data, entry_pos)[0]
        name_offset = _rva_to_offset(name_rva, sections)
        func_name = _read_cstring(data, name_offset).strip()
        if func_name:
            exported_names.append(func_name)

    if not exported_names:
        return "DllMain"

    lower_map = {name.lower(): name for name in exported_names}
    for candidate in PREFERRED_DLL_EXPORTS:
        if candidate.lower() in lower_map:
            return lower_map[candidate.lower()]

    return exported_names[0]


def _extract_third_party_imports(
    data: bytes,
    import_rva: int,
    sections: list[tuple[str, int, int, int, int]],
) -> list[str]:
    """Liste les DLL externes non-Windows requises au chargement."""
    if import_rva == 0:
        return []
    imp_offset = _rva_to_offset(import_rva, sections)
    if imp_offset is None:
        return []

    missing_candidates: list[str] = []
    seen: set[str] = set()
    for i in range(256):
        desc_off = imp_offset + i * 20
        if desc_off + 20 > len(data):
            break
        orig_first, _, _, name_rva, first_thunk = struct.unpack_from(
            "<IIIII", data, desc_off
        )
        if orig_first == 0 and name_rva == 0 and first_thunk == 0:
            break
        name_off = _rva_to_offset(name_rva, sections)
        dll_name = _read_cstring(data, name_off).strip()
        if not dll_name:
            continue
        low = dll_name.lower()
        if low in seen:
            continue
        seen.add(low)
        if not low.startswith("api-ms-win-") and low not in WINDOWS_CORE_DLLS:
            missing_candidates.append(dll_name)
    return missing_candidates


def inspect_pe_binary(file_path: str | Path) -> dict[str, Any]:
    """Vérifie la validité structurelle d'un binaire PE et détecte DLL/dépendances."""
    path = Path(file_path)
    if not path.exists() or not path.is_file():
        return {
            "valid": False,
            "reason": f"Fichier introuvable : {path}",
            "is_dll": False,
            "export_func": None,
        }

    data = path.read_bytes()
    size = len(data)
    if size < 64 or data[:2] != b"MZ":
        return {
            "valid": False,
            "reason": "En-tête MZ absent ou fichier trop court (non-PE)",
            "is_dll": False,
            "export_func": None,
        }

    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 > size or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        return {
            "valid": False,
            "reason": "Signature PE\\0\\0 absente (exécutable 16-bit ou corrompu)",
            "is_dll": False,
            "export_func": None,
        }

    machine, num_sections, _, _, _, opt_size, characteristics = struct.unpack_from(
        "<HHIIIHH", data, e_lfanew + 4
    )
    if machine not in (0x014C, 0x8664):
        return {
            "valid": False,
            "reason": f"Architecture CPU non supportée (0x{machine:04X})",
            "is_dll": False,
            "export_func": None,
        }

    arch = "x64" if machine == 0x8664 else "x86"
    opt_offset = e_lfanew + 24
    if opt_offset + opt_size > size or opt_size < 96:
        return {
            "valid": False,
            "reason": "En-tête optionnel PE tronqué",
            "is_dll": False,
            "export_func": None,
        }

    sec_table_offset = opt_offset + opt_size
    if sec_table_offset + num_sections * 40 > size:
        return {
            "valid": False,
            "reason": "Table des sections PE tronquée",
            "is_dll": False,
            "export_func": None,
        }

    sections: list[tuple[str, int, int, int, int]] = []
    max_raw_end = 0
    for i in range(num_sections):
        s_off = sec_table_offset + i * 40
        s_name = (
            data[s_off : s_off + 8]
            .split(b"\x00", 1)[0]
            .decode("ascii", errors="replace")
        )
        v_size, v_addr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, s_off + 8)
        sections.append((s_name, v_addr, v_size, raw_ptr, raw_size))
        if raw_ptr > 0 and raw_size > 0:
            max_raw_end = max(max_raw_end, raw_ptr + raw_size)

    if max_raw_end > size:
        return {
            "valid": False,
            "reason": (
                f"Binaire PE corrompu/tronqué (manque {max_raw_end - size} octets)"
            ),
            "is_dll": False,
            "export_func": None,
        }

    magic = struct.unpack_from("<H", data, opt_offset)[0]
    subsystem = struct.unpack_from("<H", data, opt_offset + 68)[0]
    if subsystem == 1:
        return {
            "valid": False,
            "reason": "Driver noyau natif (Subsystem=1), non exécutable en user-mode",
            "is_dll": False,
            "export_func": None,
        }

    is_dll = bool(characteristics & 0x2000)
    export_rva = 0
    import_rva = 0
    if magic == 0x010B and opt_size >= 112:
        export_rva = struct.unpack_from("<I", data, opt_offset + 96)[0]
        import_rva = struct.unpack_from("<I", data, opt_offset + 104)[0]
    elif magic == 0x020B and opt_size >= 128:
        export_rva = struct.unpack_from("<I", data, opt_offset + 112)[0]
        import_rva = struct.unpack_from("<I", data, opt_offset + 120)[0]

    export_func = _extract_dll_export(data, export_rva, sections) if is_dll else None
    orig_name = _extract_original_filename(data)
    third_party_dlls = _extract_third_party_imports(data, import_rva, sections)

    kind = "DLL" if is_dll else "EXE"
    return {
        "valid": True,
        "reason": f"PE {arch} ({kind})",
        "arch": arch,
        "subsystem": subsystem,
        "is_dll": is_dll,
        "export_func": export_func,
        "original_filename": orig_name,
        "third_party_dlls": third_party_dlls,
    }


def is_sysinternals_binary(file_path: Path) -> bool:
    """Détecte si un binaire appartient à la suite Microsoft Sysinternals."""
    if "sysinternals" in str(file_path).lower():
        return True
    try:
        raw = file_path.read_bytes()
        return (
            b"Sysinternals - www.sysinternals.com" in raw
            or "Sysinternals".encode("utf-16le") in raw
        )
    except OSError:
        return False


def build_launch_args(
    host_sample: Path,
    guest_target: str,
    pe_info: dict[str, Any],
) -> list[str]:
    """
    Construit la commande d'exécution adaptée dans la VM :
    - DLL -> rundll32.exe <chemin>,<export>
    - Outils Sysinternals -> ajoute -accepteula (+ argument non bloquant)
    - Outils CLI (CUI) -> lance via cmd.exe /c "... < NUL" pour fermer stdin
    """
    if pe_info.get("is_dll"):
        export_func = pe_info.get("export_func") or "DllMain"
        return [GUEST_RUNDLL32, f"{guest_target},{export_func}"]

    name_low = host_sample.name.lower()

    if name_low in CLI_TOOL_ARGS:
        cli_args = " ".join(CLI_TOOL_ARGS[name_low])
        cmd_line = f'"{guest_target}" {cli_args} < NUL'.strip()
        return [GUEST_CMD, "/c", cmd_line]

    if name_low in SYSINTERNALS_SAFE_ONLY:
        return [GUEST_CMD, "/c", f'"{guest_target}" -accepteula -? < NUL']

    if is_sysinternals_binary(host_sample):
        if pe_info.get("subsystem") == 3:
            return [GUEST_CMD, "/c", f'"{guest_target}" -accepteula < NUL']
        return [guest_target, "-accepteula"]

    if pe_info.get("subsystem") == 3:
        return [GUEST_CMD, "/c", f'"{guest_target}" --help < NUL']

    return [guest_target]


def wait_for_completion(
    sample_filename: str,
    min_duration: int = 8,
    max_duration: int = 75,
    poll_interval: float = 2.0,
) -> tuple[float, bool]:
    """
    Surveille dynamiquement la fin d'exécution du binaire dans la VM.
    Ignore WerFault.exe, wermgr.exe et l'agent Sysmon installé sur le Bureau.
    Retourne (durée_réelle_secondes, crash_werfault_détecté).
    """
    start_time = time.monotonic()
    time.sleep(min_duration)

    exact_pattern = re.compile(
        rf'(?:^|[\\/"\s]){re.escape(sample_filename.lower())}(?:$|[\\/"\s])'
    )
    werfault_seen = False

    while True:
        elapsed = time.monotonic() - start_time
        if elapsed >= max_duration:
            return elapsed, werfault_seen

        res = vmrun(["listProcessesInGuest", VMX_PATH], guest=True, check=False)
        processes_output = (res.stdout or "").lower()

        if "werfault.exe" in processes_output or "wermgr.exe" in processes_output:
            werfault_seen = True

        active_lines = [
            line
            for line in processes_output.splitlines()
            if "werfault.exe" not in line
            and "wermgr.exe" not in line
            and "\\desktop\\sysmon\\" not in line
        ]
        clean_output = "\n".join(active_lines)

        is_still_running = (
            bool(exact_pattern.search(clean_output)) or "\\desktop\\" in clean_output
        )
        if not is_still_running:
            return time.monotonic() - start_time, werfault_seen

        time.sleep(poll_interval)


def _check_guest_crash_reason(guest_filename: str) -> dict[str, str] | None:
    """Interroge le journal Application Windows (EventID 1000) en cas de crash."""
    ps_script = (
        "$e = Get-WinEvent -FilterHashtable @{LogName='Application'; Id=1000} "
        "-MaxEvents 5 -ErrorAction SilentlyContinue | "
        f"Where-Object {{ $_.Message -like '*{guest_filename}*' }} | "
        "Select-Object -First 1 -ExpandProperty Message; "
        f"if ($e) {{ $e | Out-File '{GUEST_CRASH_TXT}' -Encoding utf8 }}"
    )
    res = vmrun(
        [
            "runProgramInGuest",
            VMX_PATH,
            GUEST_POWERSHELL,
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            ps_script,
        ],
        guest=True,
        check=False,
    )
    if res.returncode != 0:
        return None

    with tempfile.TemporaryDirectory() as tmp_dir:
        local_crash = Path(tmp_dir) / "crash_info.txt"
        copy_res = vmrun(
            ["copyFileFromGuestToHost", VMX_PATH, GUEST_CRASH_TXT, str(local_crash)],
            guest=True,
            check=False,
        )
        if copy_res.returncode != 0 or not local_crash.exists():
            return None

        msg = local_crash.read_text(encoding="utf-8-sig", errors="replace")
        if not msg.strip():
            return None

        code_match = re.search(r"0x[0-9a-fA-F]{8}", msg)
        code = code_match.group(0).lower() if code_match else "inconnu"
        desc = CRASH_CODES.get(code, "Crash applicatif Windows (EventID 1000)")
        return {
            "exception_code": code,
            "description": desc,
            "raw_excerpt": " | ".join(msg.splitlines()[:6]),
        }


def _flatten_event_data(event_data: Any) -> list[str]:
    """
    Extrait les paires Clé: Valeur depuis EventData (supporte le format liste
    {'Data': [{'#attributes': {'Name': ...}, '#text': ...}]} de PyEvtxParser
    ainsi que les dictionnaires plats).
    """
    lines: list[str] = []
    if not isinstance(event_data, dict):
        return lines

    data_field = event_data.get("Data")
    if isinstance(data_field, list):
        for item in data_field:
            if isinstance(item, dict):
                name = item.get("#attributes", {}).get("Name", "")
                val = item.get("#text", "")
                if name:
                    lines.append(f"{name}: {val if val is not None else ''}")
        return lines

    if isinstance(data_field, dict):
        name = data_field.get("#attributes", {}).get("Name", "")
        val = data_field.get("#text", "")
        if name:
            lines.append(f"{name}: {val if val is not None else ''}")
        return lines

    for k, v in event_data.items():
        if not k.startswith("#") and v is not None:
            lines.append(f"{k}: {v}")
    return lines


def _parse_evtx_to_json(evtx_path: Path, lookback_seconds: int) -> list[dict[str, Any]]:
    """Convertit un fichier .evtx Sysmon en liste d'événements filtrés."""
    if PyEvtxParser is None:
        return []

    parser = PyEvtxParser(str(evtx_path))
    raw_records: list[tuple[datetime | None, dict[str, Any]]] = []

    for record in parser.records_json():
        try:
            payload = json.loads(record["data"])
        except Exception:
            continue

        event_node = payload.get("Event", {})
        sys_node = event_node.get("System", {})
        event_data = event_node.get("EventData", {})

        event_id = sys_node.get("EventID")
        if isinstance(event_id, dict):
            event_id = event_id.get("#text")
        try:
            event_id_int = int(event_id)
        except (TypeError, ValueError):
            continue

        time_str = (
            sys_node.get("TimeCreated", {}).get("#attributes", {}).get("SystemTime", "")
        )
        parsed_dt: datetime | None = None
        if time_str:
            try:
                norm_ts = time_str.replace("Z", "+00:00")
                parsed_dt = datetime.fromisoformat(norm_ts)
            except ValueError:
                parsed_dt = None

        lines = _flatten_event_data(event_data)

        raw_records.append(
            (
                parsed_dt,
                {
                    "Id": event_id_int,
                    "TimeCreated": time_str,
                    "Message": "\n".join(lines),
                },
            )
        )

    if not raw_records:
        return []

    valid_dts = [dt for dt, _ in raw_records if dt is not None]
    if valid_dts:
        latest_dt = max(valid_dts)
        cutoff = latest_dt - timedelta(seconds=lookback_seconds)
        return [evt for dt, evt in raw_records if dt is None or dt >= cutoff]
    return [evt for _, evt in raw_records]


def _collect_sysmon_logs(
    output_path: Path, lookback_seconds: int
) -> list[dict[str, Any]]:
    """Exporte le journal Sysmon via wevtutil.exe et convertit en JSON côté hôte."""
    export_res = vmrun(
        [
            "runProgramInGuest",
            VMX_PATH,
            r"C:\Windows\System32\wevtutil.exe",
            "epl",
            "Microsoft-Windows-Sysmon/Operational",
            GUEST_LOG_EVTX,
            "/ow:true",
        ],
        guest=True,
        check=False,
    )

    events: list[dict[str, Any]] = []
    if export_res.returncode == 0:
        with tempfile.TemporaryDirectory() as tmp_dir:
            local_evtx = Path(tmp_dir) / "sysmon_trace.evtx"
            copy_res = vmrun(
                [
                    "copyFileFromGuestToHost",
                    VMX_PATH,
                    GUEST_LOG_EVTX,
                    str(local_evtx),
                ],
                guest=True,
                check=False,
            )
            if copy_res.returncode == 0 and local_evtx.exists():
                events = _parse_evtx_to_json(local_evtx, lookback_seconds)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(events, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    return events


def detonate(
    sample_path: str | Path,
    duration: int = 75,
    min_duration: int = 8,
    output_json: str | Path | None = None,
    companion_files: list[Path] | None = None,
) -> str:
    """
    Détonne un échantillon (.exe ou .dll) dans la sandbox VMware et extrait les logs.
    Enregistre un fichier compagnon .diag.json si un crash ou blocage est détecté.
    """
    host_sample = Path(sample_path).resolve()
    pe_info = inspect_pe_binary(host_sample)
    if not pe_info["valid"]:
        raise ValueError(pe_info["reason"])

    is_dll = bool(pe_info["is_dll"])
    guest_filename = f"{host_sample.stem}.dll" if is_dll else host_sample.name
    guest_target = rf"{GUEST_DESKTOP}\{guest_filename}"

    out_path = (
        Path(output_json).resolve()
        if output_json is not None
        else Path("logs") / f"{host_sample.stem}.json"
    )
    diag_path = out_path.with_suffix(".diag.json")

    print(f"[1/5] Restauration du snapshot ({pe_info['reason']})...")
    vmrun(["revertToSnapshot", VMX_PATH, VM_SNAPSHOT])
    time.sleep(2)
    vmrun(["start", VMX_PATH, "nogui"])
    wait_for_tools()

    try:
        vmrun(
            ["copyFileFromHostToGuest", VMX_PATH, str(host_sample), guest_target],
            guest=True,
        )
        if companion_files:
            for extra_file in companion_files:
                if extra_file.resolve() != host_sample and extra_file.is_file():
                    vmrun(
                        [
                            "copyFileFromHostToGuest",
                            VMX_PATH,
                            str(extra_file),
                            rf"{GUEST_DESKTOP}\{extra_file.name}",
                        ],
                        guest=True,
                        check=False,
                    )

        print("[2/5] Détonation de l'échantillon...")
        launch_cmd = build_launch_args(host_sample, guest_target, pe_info)
        if len(launch_cmd) > 1:
            if is_dll:
                export_func = pe_info.get("export_func") or "DllMain"
                print(f"    -> Exécution DLL via rundll32.exe ({export_func})")
            else:
                print(f"    -> Arguments d'appel : {' '.join(launch_cmd[1:])}")

        vmrun(
            ["runProgramInGuest", VMX_PATH, "-noWait", *launch_cmd],
            guest=True,
            check=False,
        )
        _simulate_user_activity()

        effective_max = max(duration, min_duration)
        print(
            f"[3/5] Surveillance dynamique "
            f"(min {min_duration}s / max {effective_max}s)..."
        )
        elapsed, werfault_seen = wait_for_completion(
            sample_filename=guest_filename,
            min_duration=min_duration,
            max_duration=effective_max,
        )
        print(f"    -> Fin d'observation après {elapsed:.1f}s")
        time.sleep(2)

        print("[4/5] Rapatriement des logs...")
        lookback_seconds = int(elapsed) + 30
        events = _collect_sysmon_logs(out_path, lookback_seconds=lookback_seconds)

        crash_details = None
        if werfault_seen or len(events) == 0:
            crash_details = _check_guest_crash_reason(guest_filename)

        diag_payload = {
            "sample_filename": host_sample.name,
            "guest_filename": guest_filename,
            "pe_info": pe_info,
            "elapsed_seconds": round(elapsed, 2),
            "werfault_detected": werfault_seen,
            "guest_crash": crash_details,
            "sysmon_events_count": len(events),
        }
        if werfault_seen or crash_details or pe_info.get("third_party_dlls"):
            diag_path.write_text(
                json.dumps(diag_payload, indent=2, ensure_ascii=False),
                encoding="utf-8",
            )
        elif diag_path.exists():
            diag_path.unlink(missing_ok=True)

        if crash_details:
            print(
                f"    [!] Crash Windows détecté ({crash_details['exception_code']}) : "
                f"{crash_details['description']}"
            )
    finally:
        print("[5/5] Remise à zéro...")
        vmrun(["revertToSnapshot", VMX_PATH, VM_SNAPSHOT], check=False)
        print("[✓] Terminé.")

    return str(out_path)
