import json
import zipfile
from pathlib import Path

# Détection automatique de la racine du projet (racine ou dossier scripts/)
CURRENT_DIR = Path(__file__).resolve().parent
BASE_DIR = CURRENT_DIR.parent if CURRENT_DIR.name == "scripts" else CURRENT_DIR

# Dossiers d'entrée (échantillons)
SAMPLES_BENIGN_DIR = BASE_DIR / "samples" / "samples_benign"
SAMPLES_MALWARE_ZIP_DIR = BASE_DIR / "samples" / "samples_malware_zip"

# Dossiers de sortie (logs bruts Sysmon et séquences parsées)
LOGS_BENIGN_DIR = BASE_DIR / "logs" / "logs_benign"
LOGS_MALWARE_DIR = BASE_DIR / "logs" / "logs_malware"
SEQ_BENIGN_DIR = BASE_DIR / "sequence" / "sequence_benign"
SEQ_MALWARE_DIR = BASE_DIR / "sequence" / "sequence_malware"


def zip_contains_exe(zip_path: Path) -> bool:
    """Vérifie sans extraction ni mot de passe si le ZIP contient au moins un .exe."""
    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            return any(
                name.lower().endswith(".exe") and not name.endswith("/")
                for name in zf.namelist()
            )
    except Exception:
        return False


def find_unexecuted_samples():
    missing_benign = []
    incomplete_benign = []

    missing_malware_exe = []
    missing_malware_non_exe = []
    incomplete_malware = []

    # 1. Vérification des échantillons BÉNINS (.exe)
    if SAMPLES_BENIGN_DIR.exists():
        benign_files = [
            f
            for f in SAMPLES_BENIGN_DIR.rglob("*")
            if f.is_file() and f.suffix.lower() == ".exe"
        ]
        for exe_path in sorted(benign_files):
            rel_subpath = exe_path.relative_to(SAMPLES_BENIGN_DIR).parent
            stem = exe_path.stem

            log_file = LOGS_BENIGN_DIR / rel_subpath / f"{stem}.json"
            seq_file = SEQ_BENIGN_DIR / rel_subpath / f"{stem}_sequence.json"

            log_ok = log_file.exists() and log_file.stat().st_size > 0
            seq_ok = seq_file.exists() and seq_file.stat().st_size > 0

            if not log_ok:
                missing_benign.append(str(exe_path.relative_to(BASE_DIR)))
            elif not seq_ok:
                incomplete_benign.append(str(exe_path.relative_to(BASE_DIR)))

    # 2. Vérification des échantillons MALWARES (.zip et éventuels .exe directs)
    if SAMPLES_MALWARE_ZIP_DIR.exists():
        malware_files = [
            f
            for f in SAMPLES_MALWARE_ZIP_DIR.rglob("*")
            if f.is_file() and f.suffix.lower() in {".zip", ".exe"}
        ]
        for sample_path in sorted(malware_files):
            rel_subpath = sample_path.relative_to(SAMPLES_MALWARE_ZIP_DIR).parent
            stem = sample_path.stem

            log_file = LOGS_MALWARE_DIR / rel_subpath / f"{stem}.json"
            seq_file = SEQ_MALWARE_DIR / rel_subpath / f"{stem}_sequence.json"

            log_ok = log_file.exists() and log_file.stat().st_size > 0
            seq_ok = seq_file.exists() and seq_file.stat().st_size > 0

            if not log_ok:
                rel_str = str(sample_path.relative_to(BASE_DIR))
                if sample_path.suffix.lower() == ".exe" or zip_contains_exe(
                    sample_path
                ):
                    missing_malware_exe.append(rel_str)
                else:
                    missing_malware_non_exe.append(rel_str)
            elif not seq_ok:
                incomplete_malware.append(str(sample_path.relative_to(BASE_DIR)))

    # --- Affichage du bilan dans le terminal ---
    print("=" * 65)
    print("ÉCHANTILLONS NON EXÉCUTÉS / SANS LOGS SYSMON")
    print("=" * 65)

    print(f"\n[BÉNINS] .exe sans logs : {len(missing_benign)}")
    for path in missing_benign:
        print(f"  - {path}")

    print(
        f"\n[MALWARES] .exe (ou ZIP avec .exe) sans logs : {len(missing_malware_exe)}"
    )
    for path in missing_malware_exe:
        print(f"  - {path}")

    if missing_malware_non_exe:
        print(
            f"\n[MALWARES] ZIP sans logs ne contenant PAS de .exe : {len(missing_malware_non_exe)}"
        )
        for path in missing_malware_non_exe:
            print(f"  - {path}")

    if incomplete_benign or incomplete_malware:
        print(
            f"\n[INCOMPLETS] Log brut présent mais fichier _sequence.json manquant : {len(incomplete_benign) + len(incomplete_malware)}"
        )
        for path in incomplete_benign + incomplete_malware:
            print(f"  - {path}")

    # Export JSON à la racine pour exploitation ultérieure
    report = {
        "benign_sans_logs": missing_benign,
        "malware_avec_exe_sans_logs": missing_malware_exe,
        "malware_sans_exe_sans_logs": missing_malware_non_exe,
        "benign_sequence_manquante": incomplete_benign,
        "malware_sequence_manquante": incomplete_malware,
    }
    report_path = BASE_DIR / "missing_logs_report.json"
    report_path.write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    print(f"\n[✓] Liste complète exportée dans : {report_path}")


if __name__ == "__main__":
    find_unexecuted_samples()
