import json
import os
import struct
from datetime import datetime
from pathlib import Path
from typing import Any

import pyzipper
from dotenv import load_dotenv

load_dotenv()

CURRENT_DIR = Path(__file__).resolve().parent
BASE_DIR = CURRENT_DIR.parent if CURRENT_DIR.name == "scripts" else CURRENT_DIR

SAMPLES_BENIGN_DIR = BASE_DIR / "samples" / "samples_benign"
SAMPLES_MALWARE_ZIP_DIR = BASE_DIR / "samples" / "samples_malware_zip"

LOGS_BENIGN_DIR = BASE_DIR / "logs" / "logs_benign"
LOGS_MALWARE_DIR = BASE_DIR / "logs" / "logs_malware"
SEQ_BENIGN_DIR = BASE_DIR / "sequence" / "sequence_benign"
SEQ_MALWARE_DIR = BASE_DIR / "sequence" / "sequence_malware"

REPORT_TXT_PATH = BASE_DIR / "diagnostic_report.txt"
REPORT_JSON_PATH = BASE_DIR / "diagnostic_report.json"

ZIP_PASSWORD = os.getenv("ZIP_PASSWORD", "infected").encode("utf-8")

MACHINES = {
    0x014C: "x86 (32-bit)",
    0x8664: "x64 (64-bit)",
    0xAA64: "ARM64 (incompatible x86/x64)",
    0x01C0: "ARM (incompatible x86/x64)",
    0x01C4: "ARMv7 (incompatible x86/x64)",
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


def rva_to_offset(
    rva: int, sections: list[tuple[str, int, int, int, int]]
) -> int | None:
    """Convertit une RVA en offset physique dans le fichier."""
    for _, v_addr, v_size, raw_ptr, raw_size in sections:
        span = max(v_size, raw_size)
        if v_addr <= rva < v_addr + span:
            return raw_ptr + (rva - v_addr)
    return None


def read_cstring(data: bytes, offset: int | None, max_len: int = 256) -> str:
    """Lit une chaîne ASCII terminée par zéro."""
    if offset is None or offset < 0 or offset >= len(data):
        return ""
    end = data.find(b"\x00", offset, min(len(data), offset + max_len))
    if end == -1:
        end = min(len(data), offset + max_len)
    return data[offset:end].decode("ascii", errors="replace")


def extract_original_filename(data: bytes) -> str | None:
    """Extrait OriginalFileName depuis les ressources UTF-16LE du PE."""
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


def parse_imports(
    data: bytes,
    import_rva: int,
    sections: list[tuple[str, int, int, int, int]],
) -> tuple[list[str], list[str], bool]:
    """Liste les DLL externes et runtimes requis dans la table d'importation."""
    if import_rva == 0:
        return [], [], False

    imp_offset = rva_to_offset(import_rva, sections)
    if imp_offset is None:
        return [], [], True

    third_party: list[str] = []
    runtimes: list[str] = []
    seen: set[str] = set()

    for i in range(256):
        desc_off = imp_offset + i * 20
        if desc_off + 20 > len(data):
            return third_party, runtimes, True
        orig_first, _, _, name_rva, first_thunk = struct.unpack_from(
            "<IIIII", data, desc_off
        )
        if orig_first == 0 and name_rva == 0 and first_thunk == 0:
            break

        name_off = rva_to_offset(name_rva, sections)
        if name_off is None:
            return third_party, runtimes, True

        dll_name = read_cstring(data, name_off).strip()
        if not dll_name:
            continue
        low = dll_name.lower()
        if low in seen:
            continue
        seen.add(low)

        if low == "mscoree.dll":
            runtimes.append(".NET Framework (mscoree.dll)")
        elif low.startswith(("vcruntime", "msvcp", "mfc")):
            runtimes.append(f"Visual C++ Redist ({dll_name})")
        elif low.startswith("python"):
            runtimes.append(f"Runtime Python ({dll_name})")
        elif not low.startswith("api-ms-win-") and low not in WINDOWS_CORE_DLLS:
            third_party.append(dll_name)

    return third_party, runtimes, False


def analyze_pe_bytes(data: bytes, current_filename: str = "") -> str:
    """Analyse complète : corruption, nommage, architecture et dépendances."""
    size = len(data)
    if size == 0:
        return "CORROMPU : Fichier vide (0 octet - bloqué par AV ou mal extrait)"
    if size < 64:
        return f"CORROMPU : Fichier trop court ({size} octets)"

    if data[:4] == b"\x00\x05\x16\x07":
        return "INCOMPATIBLE : Métadonnées macOS (AppleDouble ._*) - pas un binaire"
    if data[:4] == b"\x7fELF":
        return "INCOMPATIBLE : Binaire Linux (ELF)"
    if data[:4] in {
        b"\xfe\xed\xfa\xce",
        b"\xfe\xed\xfa\xcf",
        b"\xce\xfa\xed\xfe",
        b"\xcf\xfa\xed\xfe",
        b"\xca\xfe\xba\xbe",
    }:
        return "INCOMPATIBLE : Binaire macOS (Mach-O)"
    if data[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return "MAUVAIS FORMAT : Fichier MSI / OLE2 renommé en .exe"
    if data[:2] == b"PK":
        return "MAUVAIS FORMAT : Archive ZIP renommée en .exe"

    if data[:2] != b"MZ":
        preview = (
            data[:30]
            .decode("utf-8", errors="replace")
            .replace("\n", " ")
            .replace("\r", "")
        )
        return f"MAUVAIS FORMAT : Pas d'en-tête MZ (script/texte : '{preview}...')"

    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 > size or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        return "INCOMPATIBLE : Exécutable 16-bit MS-DOS/Win16 (bloqué sur Win64)"

    machine, num_sections, _, _, _, opt_size, characteristics = struct.unpack_from(
        "<HHIIIHH", data, e_lfanew + 4
    )
    arch = MACHINES.get(machine, f"Arch inconnue (0x{machine:04X})")
    if machine not in (0x014C, 0x8664):
        return f"INCOMPATIBLE : Architecture {arch}"

    opt_offset = e_lfanew + 24
    if opt_offset + opt_size > size or opt_size < 96:
        return f"CORROMPU : En-tête optionnel PE tronqué [{arch}]"
    if num_sections == 0 or num_sections > 96:
        return f"CORROMPU : Nombre de sections invalide ({num_sections}) [{arch}]"

    sec_table_offset = opt_offset + opt_size
    if sec_table_offset + num_sections * 40 > size:
        return f"CORROMPU : Table des sections tronquée [{arch}]"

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
        return (
            f"CORROMPU / TRONQUÉ : Manque {max_raw_end - size} octets "
            f"(attendu >= {max_raw_end}, taille={size}) [{arch}]"
        )

    is_dll = bool(characteristics & 0x2000)
    magic = struct.unpack_from("<H", data, opt_offset)[0]
    entry_rva = struct.unpack_from("<I", data, opt_offset + 16)[0]
    subsystem = struct.unpack_from("<H", data, opt_offset + 68)[0]

    if subsystem == 1:
        return f"INCOMPATIBLE : Driver noyau (.sys renommé en .exe) [{arch}]"
    if not is_dll and entry_rva == 0:
        return f"CORROMPU : AddressOfEntryPoint = 0 sur un .exe [{arch}]"

    import_rva = 0
    if magic == 0x010B and opt_size >= 112:
        import_rva = struct.unpack_from("<I", data, opt_offset + 96 + 8)[0]
    elif magic == 0x020B and opt_size >= 128:
        import_rva = struct.unpack_from("<I", data, opt_offset + 112 + 8)[0]

    third_party, runtimes, bad_iat = parse_imports(data, import_rva, sections)
    if bad_iat:
        return f"CORROMPU / OBFUSQUÉ : Import Directory invalide [{arch}]"

    orig_name = extract_original_filename(data)
    sec_names = [s[0] for s in sections]
    tags: list[str] = []

    if is_dll:
        tags.append("DLL renommée en .exe (nécessite rundll32.exe)")
    if orig_name and current_filename and orig_name.lower() != current_filename.lower():
        tags.append(f"Nom d'origine='{orig_name}' (exécuté sous '{current_filename}')")
    if third_party:
        tags.append(f"Dépendances externes : {', '.join(third_party[:5])}")
    if runtimes:
        tags.append(f"Runtimes : {', '.join(runtimes)}")
    if any(s.startswith("UPX") for s in sec_names):
        tags.append("Packé UPX")
    if b"NullsoftInst" in data or b"Nullsoft.NSIS" in data:
        tags.append("Installeur NSIS")
    if b"Inno Setup" in data or b"InnoSetup" in data:
        tags.append("Installeur InnoSetup")

    sub_str = "CUI" if subsystem == 3 else f"GUI/Sub={subsystem}"
    details = (
        " | ".join(tags)
        if tags
        else "Aucune anomalie statique (fenêtre coupée trop tôt ou Anti-VM)"
    )
    return f"PE [{arch}, {sub_str}] -> {details}"


def inspect_sample(sample_path: Path) -> str:
    """Inspecte un binaire direct (.exe/.dll) ou une archive .zip."""
    if not sample_path.exists():
        return "FICHIER INTROUVABLE SUR LE DISQUE"

    if sample_path.suffix.lower() != ".zip":
        return analyze_pe_bytes(
            sample_path.read_bytes(), current_filename=sample_path.name
        )

    try:
        with pyzipper.AESZipFile(sample_path, "r") as zf:
            zf.setpassword(ZIP_PASSWORD)
            names = [
                n
                for n in zf.namelist()
                if not n.endswith("/")
                and not n.startswith("__MACOSX")
                and not Path(n).name.startswith(".")
            ]
            if not names:
                return "ZIP VIDE ou uniquement des fichiers cachés"

            pe_files = [
                n for n in names if n.lower().endswith((".exe", ".dll", ".scr", ".cpl"))
            ]
            dll_files = [n for n in names if n.lower().endswith(".dll")]
            target = pe_files[0] if pe_files else names[0]

            try:
                content = zf.read(target)
            except RuntimeError as err:
                return f"ERREUR MOT DE PASSE ZIP ({err})"

            if not pe_files:
                exts = ", ".join(
                    sorted({Path(n).suffix.lower() or "<sans_ext>" for n in names})
                )
                return f"AUCUN EXÉCUTABLE PE DANS LE ZIP ({exts}) -> cible : {target}"

            diag = analyze_pe_bytes(content, current_filename=Path(target).name)
            if dll_files and not target.lower().endswith(".dll"):
                diag += (
                    f" [!] ZIP contient {len(dll_files)} DLL compagnon(s) : "
                    f"{', '.join(Path(d).name for d in dll_files[:4])}"
                )
            return f"({target}) -> {diag}"
    except Exception as err:
        return f"ARCHIVE ZIP CORROMPUE ({err})"


def inspect_dataset_progress(
    samples_dir: Path,
    logs_dir: Path,
    seq_dir: Path,
    allowed_exts: set[str],
) -> dict[str, Any]:
    """
    Analyse uniquement les échantillons déjà atteints par la pipeline (jusqu'au
    dernier échantillon disposant d'un log) et sépare ceux non encore atteints.
    """
    if not samples_dir.exists():
        return {
            "total_samples": 0,
            "reached_count": 0,
            "pending_count": 0,
            "ok_with_actions": 0,
            "failed_before_stop": [],
            "zero_action_samples": [],
            "incomplete_sequences": [],
        }

    all_samples = sorted(
        f
        for f in samples_dir.rglob("*")
        if f.is_file()
        and not f.name.startswith(".")
        and f.suffix.lower() in allowed_exts
    )

    # Repérer l'index du dernier échantillon effectivement traité (log présent)
    last_reached_idx = -1
    records: list[dict[str, Any]] = []

    for idx, sample_path in enumerate(all_samples):
        rel_subpath = sample_path.relative_to(samples_dir).parent
        stem = sample_path.stem

        log_file = logs_dir / rel_subpath / f"{stem}.json"
        seq_file = seq_dir / rel_subpath / f"{stem}_sequence.json"
        diag_file = logs_dir / rel_subpath / f"{stem}.diag.json"

        log_ok = log_file.exists() and log_file.stat().st_size > 0
        seq_ok = seq_file.exists() and seq_file.stat().st_size > 0

        if log_ok or seq_ok:
            last_reached_idx = idx

        records.append(
            {
                "idx": idx,
                "sample_path": sample_path,
                "rel_path": str(sample_path.relative_to(BASE_DIR)),
                "log_file": log_file,
                "seq_file": seq_file,
                "diag_file": diag_file,
                "log_ok": log_ok,
                "seq_ok": seq_ok,
            }
        )

    reached = records[: last_reached_idx + 1] if last_reached_idx >= 0 else []
    pending_count = len(records) - len(reached)

    ok_with_actions = 0
    failed_before_stop: list[dict[str, str]] = []
    zero_action_samples: list[dict[str, Any]] = []
    incomplete_sequences: list[dict[str, str]] = []

    for item in reached:
        sample_path: Path = item["sample_path"]
        if not item["log_ok"]:
            failed_before_stop.append(
                {
                    "sample": item["rel_path"],
                    "diagnostic": inspect_sample(sample_path),
                }
            )
            continue

        if not item["seq_ok"]:
            incomplete_sequences.append(
                {
                    "sample": item["rel_path"],
                    "diagnostic": "Log brut présent mais _sequence.json manquant/vide",
                }
            )
            continue

        try:
            seq_data = json.loads(item["seq_file"].read_text(encoding="utf-8"))
            action_count = int(seq_data.get("action_count", 0))
        except Exception as err:
            incomplete_sequences.append(
                {
                    "sample": item["rel_path"],
                    "diagnostic": f"Erreur lecture _sequence.json ({err})",
                }
            )
            continue

        if action_count > 0:
            ok_with_actions += 1
        else:
            log_events = 0
            try:
                raw_log = json.loads(item["log_file"].read_text(encoding="utf-8-sig"))
                log_events = len(raw_log) if isinstance(raw_log, list) else 1
            except Exception:
                pass

            guest_diag = ""
            if item["diag_file"].exists():
                try:
                    d_json = json.loads(item["diag_file"].read_text(encoding="utf-8"))
                    crash = d_json.get("guest_crash")
                    if crash:
                        guest_diag = (
                            f" | Crash VM ({crash.get('exception_code')}) : "
                            f"{crash.get('description')}"
                        )
                except Exception:
                    pass

            zero_action_samples.append(
                {
                    "sample": item["rel_path"],
                    "sysmon_events": log_events,
                    "diagnostic": inspect_sample(sample_path) + guest_diag,
                }
            )

    return {
        "total_samples": len(all_samples),
        "reached_count": len(reached),
        "pending_count": pending_count,
        "ok_with_actions": ok_with_actions,
        "failed_before_stop": failed_before_stop,
        "zero_action_samples": zero_action_samples,
        "incomplete_sequences": incomplete_sequences,
    }


def main() -> None:
    benign_stats = inspect_dataset_progress(
        SAMPLES_BENIGN_DIR,
        LOGS_BENIGN_DIR,
        SEQ_BENIGN_DIR,
        {".exe", ".dll", ".scr", ".cpl"},
    )
    malware_stats = inspect_dataset_progress(
        SAMPLES_MALWARE_ZIP_DIR,
        LOGS_MALWARE_DIR,
        SEQ_MALWARE_DIR,
        {".zip", ".exe", ".dll"},
    )

    full_report = {
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "benign": benign_stats,
        "malware": malware_stats,
    }
    REPORT_JSON_PATH.write_text(
        json.dumps(full_report, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    lines: list[str] = [
        "=" * 80,
        f"RAPPORT DE DIAGNOSTIC SANDMARE — {datetime.now():%Y-%m-%d %H:%M:%S}",
        "=" * 80,
    ]

    for label, stats in [
        ("ÉCHANTILLONS BÉNINS", benign_stats),
        ("ÉCHANTILLONS MALWARES", malware_stats),
    ]:
        lines.extend(
            [
                "",
                f"### {label} ###",
                f"  • Total sur disque                 : {stats['total_samples']}",
                f"  • Atteints par la pipeline         : {stats['reached_count']}",
                f"  • Non encore atteints (en attente) : {stats['pending_count']}",
                f"  • Succès exploitables (> 0 action) : {stats['ok_with_actions']}",
                (
                    f"  • Échecs avant point d'arrêt       : "
                    f"{len(stats['failed_before_stop'])}"
                ),
                (
                    f"  • Séquences vides (0 action)       : "
                    f"{len(stats['zero_action_samples'])}"
                ),
            ]
        )

        if stats["failed_before_stop"]:
            lines.append("\n  [A] Échecs avant le point d'arrêt (sans logs) :")
            for entry in stats["failed_before_stop"]:
                lines.append(f"    - {entry['sample']}")
                lines.append(f"        => {entry['diagnostic']}")

        if stats["zero_action_samples"]:
            lines.append("\n  [B] Échantillons traités avec 0 action extraite :")
            for entry in stats["zero_action_samples"]:
                lines.append(
                    f"    - {entry['sample']} "
                    f"({entry['sysmon_events']} événements Sysmon bruts)"
                )
                lines.append(f"        => {entry['diagnostic']}")

        if stats["incomplete_sequences"]:
            lines.append("\n  [C] Logs bruts sans fichier _sequence.json valide :")
            for entry in stats["incomplete_sequences"]:
                lines.append(f"    - {entry['sample']}")
                lines.append(f"        => {entry['diagnostic']}")

    REPORT_TXT_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"[✓] Rapport texte exporté : {REPORT_TXT_PATH}")
    print(f"[✓] Rapport JSON exporté  : {REPORT_JSON_PATH}")


if __name__ == "__main__":
    main()
