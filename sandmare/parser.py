"""Extraction et séquençage chronologique des journaux Sysmon pour SandMare."""

from __future__ import annotations

import json
from pathlib import Path

# Dictionnaire complet aligné sur sysmon_sandmare.xml (schema 4.90)
SYSMON_VOCAB: dict[int, str] = {
    1: "ProcessCreate",
    2: "FileCreateTime",
    3: "NetworkConnect",
    5: "ProcessTerminate",
    6: "DriverLoad",
    7: "ImageLoad",
    8: "CreateRemoteThread",
    9: "RawAccessRead",
    10: "ProcessAccess",
    11: "FileCreate",
    12: "RegKeyCreate",
    13: "RegValueSet",
    14: "RegKeyRename",
    15: "FileCreateStreamHash",
    17: "PipeCreated",
    18: "PipeConnected",
    19: "WmiFilter",
    20: "WmiConsumer",
    21: "WmiBinding",
    22: "DnsQuery",
    23: "FileDelete",
    24: "ClipboardChange",
    25: "ProcessTampering",
    26: "FileDeleteDetected",
    27: "FileBlockExecutable",
    28: "FileBlockShredding",
    29: "FileExecutableDetected",
}

WRAPPER_BINARIES = {"rundll32.exe", "regsvr32.exe", "msiexec.exe"}


def parse_message(msg_str: str) -> dict[str, str]:
    """Transforme le texte brut du champ Message de Sysmon en dictionnaire."""
    data: dict[str, str] = {}
    if not msg_str:
        return data

    for line in msg_str.splitlines():
        if ":" in line:
            key, val = line.split(":", 1)
            data[key.strip()] = val.strip()
    return data


def _extract_raw_message(event: dict) -> str:
    """Récupère le texte brut d'un événement Sysmon (champ Message ou Lines)."""
    msg = event.get("Message")
    if isinstance(msg, str) and msg.strip():
        return msg
    lines = event.get("Lines")
    if isinstance(lines, list):
        return "\n".join(str(line) for line in lines)
    return ""


def _parse_int(value: str | int | None) -> int | None:
    """Convertit un PID décimal ou hexadécimal (ex. '0x1A2B') en entier."""
    if value is None:
        return None
    if isinstance(value, int):
        return value
    raw = str(value).strip()
    if not raw:
        return None
    try:
        return int(raw, 16) if raw.lower().startswith("0x") else int(raw)
    except ValueError:
        return None


def _extract_target(parsed: dict[str, str]) -> str:
    """Extrait la cible principale de l'action Sysmon pour inspection."""
    for field in (
        "TargetFilename",
        "QueryName",
        "DestinationIp",
        "DestinationHostname",
        "TargetObject",
        "ImageLoaded",
        "PipeName",
        "Image",
    ):
        val = parsed.get(field, "").strip()
        if val:
            return val
    return ""


def _is_collector_noise(cmd_line: str) -> bool:
    """Détecte la commande PowerShell interne d'exportation des logs Sysmon."""
    cmd_lower = cmd_line.lower()
    return (
        "microsoft-windows-sysmon/operational" in cmd_lower
        or "sysmon_logs.json" in cmd_lower
    )


def _is_root_process(event: dict, candidate_stems: set[str]) -> bool:
    """Détermine si un événement ProcessCreate (ID 1) lance l'échantillon cible."""
    if event["id"] != 1:
        return False

    img = event["image"].lower().strip('"')
    parent = event["parent_image"].lower().strip('"')
    cmd = event["command_line"].lower()

    if _is_collector_noise(cmd):
        return False

    img_name = Path(img).name if img else ""
    img_stem = Path(img).stem.lower() if img else ""

    # 1. Correspondance directe par nom de fichier ou via un lanceur (rundll32, etc.)
    for stem in candidate_stems:
        if not stem:
            continue
        if stem == img_stem or stem in img_name:
            return True
        if img_name in WRAPPER_BINARIES and stem in cmd:
            return True

    # 2. Correspondance par contexte sandbox VMware (vmtoolsd.exe -> Bureau invité)
    if parent.endswith("vmtoolsd.exe") and (
        "\\desktop\\" in img or "\\desktop\\" in cmd
    ):
        return True

    return False


def extract_sequence(
    json_path: str | Path,
    compress_loops: bool = True,
    include_details: bool = False,
    target_name: str | None = None,
) -> list[str]:
    """Extrait la séquence chronologique d'actions Sysmon liée à l'échantillon.

    Parameters
    ----------
    json_path : str | Path
        Chemin vers le fichier JSON Sysmon brut.
    compress_loops : bool, default=True
        Fusionne les actions identiques consécutives.
    include_details : bool, default=False
        Ajoute le nom de la cible (fichier, domaine, clé) au token.
    target_name : str | None, default=None
        Nom réel du binaire exécuté dans la VM (utile si le JSON est nommé par hash).

    Returns
    -------
    list[str]
        Séquence ordonnée des événements comportementaux de l'arbre de processus.
    """
    path = Path(json_path)
    if not path.exists():
        return []

    raw_data = json.loads(path.read_text(encoding="utf-8-sig"))
    if isinstance(raw_data, dict):
        raw_events = raw_data.get("events", [raw_data])
    elif isinstance(raw_data, list):
        raw_events = raw_data
    else:
        return []

    candidate_stems = {path.stem.lower()}
    if target_name:
        candidate_stems.add(Path(target_name).stem.lower())

    normalized: list[dict] = []
    for idx, ev in enumerate(raw_events):
        if not isinstance(ev, dict):
            continue

        event_id = _parse_int(ev.get("Id") if "Id" in ev else ev.get("EventID"))
        if event_id is None:
            continue

        parsed = parse_message(_extract_raw_message(ev))
        utc_time = parsed.get("UtcTime") or str(ev.get("TimeCreated", ""))

        normalized.append(
            {
                "idx": idx,
                "id": event_id,
                "utc_time": utc_time,
                "pid": _parse_int(parsed.get("ProcessId") or ev.get("ProcessId")),
                "ppid": _parse_int(
                    parsed.get("ParentProcessId") or ev.get("ParentProcessId")
                ),
                "guid": (
                    parsed.get("ProcessGuid") or str(ev.get("ProcessGuid", ""))
                ).strip(),
                "pguid": (
                    parsed.get("ParentProcessGuid")
                    or str(ev.get("ParentProcessGuid", ""))
                ).strip(),
                "image": parsed.get("Image") or str(ev.get("Image", "")),
                "parent_image": parsed.get("ParentImage")
                or str(ev.get("ParentImage", "")),
                "command_line": parsed.get("CommandLine")
                or str(ev.get("CommandLine", "")),
                "target": _extract_target(parsed),
            }
        )

    # Tri chronologique (UtcTime ISO-8601 puis ordre d'apparition dans le journal)
    normalized.sort(key=lambda item: (item["utc_time"], item["idx"]))

    tracked_guids: set[str] = set()
    tracked_pids: set[int] = set()
    sample_events: list[dict] = []

    for ev in normalized:
        if _is_collector_noise(ev["command_line"]):
            continue

        is_root = _is_root_process(ev, candidate_stems)
        is_child = (
            (ev["guid"] and ev["guid"] in tracked_guids)
            or (ev["pguid"] and ev["pguid"] in tracked_guids)
            or (ev["pid"] is not None and ev["pid"] in tracked_pids)
            or (ev["ppid"] is not None and ev["ppid"] in tracked_pids)
        )

        if is_root or is_child:
            if ev["guid"]:
                tracked_guids.add(ev["guid"])
            if ev["pid"] is not None:
                tracked_pids.add(ev["pid"])
            sample_events.append(ev)

    sequence: list[str] = []
    for ev in sample_events:
        word = SYSMON_VOCAB.get(ev["id"], f"UnknownEvent_{ev['id']}")
        if include_details and ev["target"]:
            word = f"{word}:{Path(ev['target']).name}"

        if compress_loops and sequence and sequence[-1] == word:
            continue
        sequence.append(word)

    return sequence


def extract_features(json_path: str | Path) -> dict[str, int]:
    """Extrait des attributs statistiques tabulaires depuis un journal Sysmon."""
    seq = extract_sequence(json_path, compress_loops=False)
    counts = {
        "proc_created": seq.count("ProcessCreate"),
        "proc_killed": seq.count("ProcessTerminate"),
        "net_conn": seq.count("NetworkConnect") + seq.count("DnsQuery"),
        "file_created": seq.count("FileCreate"),
        "file_deleted": seq.count("FileDelete") + seq.count("FileDeleteDetected"),
        "reg_modified": seq.count("RegKeyCreate") + seq.count("RegValueSet"),
    }
    counts["has_net"] = 1 if counts["net_conn"] > 0 else 0
    counts["has_persistence"] = 1 if counts["reg_modified"] > 0 else 0
    return counts
