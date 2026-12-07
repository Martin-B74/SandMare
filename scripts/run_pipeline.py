"""
Pipeline complète d'automatisation SandMare :
1. Parcours des échantillons bénins et malveillants (archives ZIP ou binaires).
2. Détection automatique EXE vs DLL et extraction des DLL compagnons du ZIP.
3. Collecte des logs Sysmon et extraction des séquences d'actions JSON.
4. Génération d'un rapport détaillé des erreurs et causes de crash en fin de run.
"""

import json
import os
import shutil
import traceback
from datetime import datetime
from pathlib import Path
from typing import Any

import pyzipper
from dotenv import load_dotenv

from sandmare import detonate
from sandmare.orchestrator import inspect_pe_binary
from sandmare.parser import extract_sequence

load_dotenv()

CURRENT_DIR = Path(__file__).resolve().parent
BASE_DIR = CURRENT_DIR.parent if CURRENT_DIR.name == "scripts" else CURRENT_DIR

SAMPLES_BENIGN_DIR = BASE_DIR / "samples" / "samples_benign"
SAMPLES_MALWARE_ZIP_DIR = BASE_DIR / "samples" / "samples_malware_zip"

LOGS_BENIGN_DIR = BASE_DIR / "logs" / "logs_benign"
LOGS_MALWARE_DIR = BASE_DIR / "logs" / "logs_malware"

SEQ_BENIGN_DIR = BASE_DIR / "sequence" / "sequence_benign"
SEQ_MALWARE_DIR = BASE_DIR / "sequence" / "sequence_malware"

TEMP_EXTRACT_DIR = BASE_DIR / "temp_extracted"
STOP_SENTINEL_FILE = BASE_DIR / "STOP_PIPELINE"

ERROR_REPORT_TXT = BASE_DIR / "pipeline_errors_report.txt"
ERROR_REPORT_JSON = BASE_DIR / "pipeline_errors_report.json"

ZIP_PASSWORD = os.getenv("ZIP_PASSWORD", "infected").encode("utf-8")
MAX_DETONATION_DURATION = int(os.getenv("DETONATION_DURATION", "75"))
MIN_DETONATION_DURATION = int(os.getenv("MIN_DETONATION_DURATION", "8"))

EXECUTABLE_EXTENSIONS = {".exe", ".dll", ".scr", ".cpl"}


def is_valid_output(file_path: Path) -> bool:
    """Vérifie qu'un fichier de sortie existe et n'est pas vide."""
    return file_path.exists() and file_path.stat().st_size > 0


def cleanup_incomplete_outputs(log_output: Path, seq_output: Path) -> None:
    """Supprime les fichiers partiels d'un échantillon interrompu pour le rejouer."""
    for target in (log_output, seq_output, log_output.with_suffix(".diag.json")):
        if target.exists():
            try:
                target.unlink()
                rel = target.relative_to(BASE_DIR)
                print(f"    [-] Fichier partiel supprimé (rollback) : {rel}")
            except OSError as err:
                print(f"    [!] Impossible de supprimer {target.name} : {err}")


def diagnose_zero_action_cause(
    log_path: Path,
    extracted_filename: str = "",
    zip_members: list[str] | None = None,
) -> str:
    """Détermine la cause probable lorsqu'un échantillon produit 0 action Sysmon."""
    reasons: list[str] = []
    diag_path = log_path.with_suffix(".diag.json")

    if diag_path.exists():
        try:
            diag = json.loads(diag_path.read_text(encoding="utf-8"))
            guest_crash = diag.get("guest_crash")
            if guest_crash:
                reasons.append(
                    f"CRASH WINDOWS ({guest_crash.get('exception_code')}) : "
                    f"{guest_crash.get('description')}"
                )
            elif diag.get("werfault_detected"):
                reasons.append("CRASH WINDOWS : WerFault.exe déclenché au démarrage")

            pe_info = diag.get("pe_info", {})
            orig_name = pe_info.get("original_filename")
            if (
                orig_name
                and extracted_filename
                and orig_name.lower() != extracted_filename.lower()
            ):
                reasons.append(
                    f"NOM D'ORIGINE DIFFÉRENT : '{orig_name}' "
                    f"exécuté sous '{extracted_filename}' (setup/installeur)"
                )

            third_party = pe_info.get("third_party_dlls") or []
            if third_party:
                reasons.append(
                    f"DÉPENDANCES EXTERNES PE : {', '.join(third_party[:5])}"
                )

            elapsed = diag.get("elapsed_seconds", 0)
            if elapsed >= MAX_DETONATION_DURATION - 1:
                reasons.append(
                    f"TIMEOUT ({elapsed}s) : processus bloqué/en attente "
                    "(fenêtre GUI ou Anti-VM)"
                )
        except Exception:
            pass

    if zip_members:
        other_files = [
            Path(m).name for m in zip_members if Path(m).name != extracted_filename
        ]
        if other_files:
            reasons.append(
                f"FICHIERS ANNEXES DANS LE ZIP : {', '.join(other_files[:5])}"
            )

    if not reasons:
        reasons.append(
            "Aucune activité capturée (sortie immédiate, Anti-VM ou binaire inactif)"
        )
    return " | ".join(reasons)


def save_sequence_json(sample_name: str, log_path: Path, seq_output_path: Path) -> int:
    """Parse le log brut Sysmon et enregistre la séquence d'actions en JSON."""
    seq_output_path.parent.mkdir(parents=True, exist_ok=True)
    sequence = extract_sequence(str(log_path))
    payload = {
        "sample": sample_name,
        "action_count": len(sequence),
        "sequence": sequence,
    }
    seq_output_path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    return len(sequence)


def extract_target_from_zip(
    zip_path: Path, extract_dir: Path
) -> tuple[Path | None, list[Path], list[str], str | None]:
    """
    Extrait l'archive malware et retourne :
    (cible_principale, fichiers_compagnons, noms_membres, message_erreur_éventuel).
    """
    extract_dir.mkdir(parents=True, exist_ok=True)
    try:
        with pyzipper.AESZipFile(zip_path, "r") as zf:
            zf.setpassword(ZIP_PASSWORD)
            valid_members = [
                member
                for member in zf.namelist()
                if not member.endswith("/")
                and not member.startswith("__MACOSX")
                and not Path(member).name.startswith(".")
            ]
            if not valid_members:
                return None, [], [], "Archive ZIP vide ou uniquement fichiers cachés"

            zf.extractall(path=extract_dir, members=valid_members)
    except RuntimeError as err:
        return None, [], [], f"Erreur mot de passe ZIP : {err}"
    except Exception as err:
        return None, [], [], f"Archive ZIP corrompue : {err}"

    extracted_files = [
        extract_dir / member
        for member in valid_members
        if (extract_dir / member).is_file()
    ]
    if not extracted_files:
        return None, [], valid_members, "Aucun fichier extrait depuis le ZIP"

    pe_candidates = [
        f for f in extracted_files if f.suffix.lower() in EXECUTABLE_EXTENSIONS
    ]
    if pe_candidates:
        pe_candidates.sort(
            key=lambda p: (0 if p.suffix.lower() == ".exe" else 1, p.name)
        )
        target = pe_candidates[0]
        companions = [f for f in extracted_files if f != target]
        return target, companions, valid_members, None

    exts = ", ".join(
        sorted({f.suffix.lower() or "<sans_ext>" for f in extracted_files})
    )
    return (
        None,
        [],
        valid_members,
        f"Aucun exécutable PE (.exe/.dll) dans le ZIP (trouvé : {exts})",
    )


def write_error_report(error_records: list[dict[str, Any]]) -> None:
    """Enregistre la synthèse complète des erreurs et causes à la fin du run."""
    ERROR_REPORT_JSON.write_text(
        json.dumps(error_records, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    lines: list[str] = [
        "=" * 80,
        f"RAPPORT DES ERREURS ET CAUSES DE CRASH — {datetime.now():%Y-%m-%d %H:%M:%S}",
        f"Total anomalies répertoriées : {len(error_records)}",
        "=" * 80,
    ]

    if not error_records:
        lines.append("\n[✓] Aucune erreur ni séquence vide détectée sur ce run.")
    else:
        by_category: dict[str, list[dict[str, Any]]] = {}
        for rec in error_records:
            cat = rec.get("category", "AUTRE")
            by_category.setdefault(cat, []).append(rec)

        for cat, items in by_category.items():
            lines.append(f"\n--- {cat} ({len(items)}) ---")
            for item in items:
                lines.append(
                    f"• [{item.get('dataset', '?')}] {item.get('sample', '?')}"
                )
                if item.get("extracted_target"):
                    lines.append(f"    Binaire interne : {item['extracted_target']}")
                lines.append(f"    Cause           : {item.get('cause', 'Inconnue')}")

    ERROR_REPORT_TXT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"\n[i] Rapport d'erreurs généré : {ERROR_REPORT_TXT.name}")


def process_benign_samples(
    error_records: list[dict[str, Any]],
) -> tuple[int, int, int]:
    """Traite l'ensemble des échantillons bénins."""
    if not SAMPLES_BENIGN_DIR.exists():
        print(f"[!] Dossier bénin introuvable : {SAMPLES_BENIGN_DIR}")
        return 0, 0, 0

    benign_files = sorted(
        f
        for f in SAMPLES_BENIGN_DIR.rglob("*")
        if f.is_file()
        and not f.name.startswith(".")
        and f.suffix.lower() in EXECUTABLE_EXTENSIONS
    )

    processed = skipped = failed = 0
    total = len(benign_files)
    print(f"\n=== TRAITEMENT DES ÉCHANTILLONS BÉNINS ({total} fichiers) ===")

    for idx, sample_path in enumerate(benign_files, start=1):
        if STOP_SENTINEL_FILE.exists():
            print(
                f"\n[!] '{STOP_SENTINEL_FILE.name}' détecté : "
                "arrêt avant le prochain échantillon."
            )
            break

        rel_sample = str(sample_path.relative_to(BASE_DIR))
        rel_subpath = sample_path.relative_to(SAMPLES_BENIGN_DIR).parent
        stem = sample_path.stem

        log_output = LOGS_BENIGN_DIR / rel_subpath / f"{stem}.json"
        seq_output = SEQ_BENIGN_DIR / rel_subpath / f"{stem}_sequence.json"

        if is_valid_output(log_output) and is_valid_output(seq_output):
            skipped += 1
            continue

        print(f"\n[BÉNIN {idx}/{total}] {rel_sample}")
        try:
            if not is_valid_output(log_output):
                detonate(
                    sample_path,
                    duration=MAX_DETONATION_DURATION,
                    min_duration=MIN_DETONATION_DURATION,
                    output_json=log_output,
                )

            if is_valid_output(log_output) and not is_valid_output(seq_output):
                count = save_sequence_json(sample_path.name, log_output, seq_output)
                print(f"    [+] Séquence extraite ({count} actions)")
                if count == 0:
                    cause = diagnose_zero_action_cause(
                        log_output, extracted_filename=sample_path.name
                    )
                    error_records.append(
                        {
                            "dataset": "BENIGN",
                            "category": "ZERO_ACTION / CRASH",
                            "sample": rel_sample,
                            "extracted_target": sample_path.name,
                            "cause": cause,
                        }
                    )

            processed += 1
        except KeyboardInterrupt:
            print(
                f"\n[!] Interruption (Ctrl+C) pendant '{sample_path.name}' : "
                "nettoyage en cours..."
            )
            cleanup_incomplete_outputs(log_output, seq_output)
            raise
        except ValueError as ve:
            print(f"[-] Binaire incompatible ignoré : {ve}")
            error_records.append(
                {
                    "dataset": "BENIGN",
                    "category": "BINAIRE_INCOMPATIBLE_OU_CORROMPU",
                    "sample": rel_sample,
                    "extracted_target": sample_path.name,
                    "cause": str(ve),
                }
            )
            failed += 1
        except Exception as exc:
            print(f"[!] Erreur sur {sample_path.name} : {exc}")
            traceback.print_exc()
            cleanup_incomplete_outputs(log_output, seq_output)
            error_records.append(
                {
                    "dataset": "BENIGN",
                    "category": "ERREUR_EXECUTION_PIPELINE",
                    "sample": rel_sample,
                    "extracted_target": sample_path.name,
                    "cause": f"{type(exc).__name__}: {exc}",
                }
            )
            failed += 1

    return processed, skipped, failed


def process_malware_samples(
    error_records: list[dict[str, Any]],
) -> tuple[int, int, int]:
    """Traite l'ensemble des archives et exécutables malveillants."""
    if STOP_SENTINEL_FILE.exists():
        return 0, 0, 0

    if not SAMPLES_MALWARE_ZIP_DIR.exists():
        print(f"[!] Dossier malware introuvable : {SAMPLES_MALWARE_ZIP_DIR}")
        return 0, 0, 0

    malware_files = sorted(
        f
        for f in SAMPLES_MALWARE_ZIP_DIR.rglob("*")
        if f.is_file()
        and not f.name.startswith(".")
        and f.suffix.lower() in {".zip", ".exe", ".dll"}
    )

    processed = skipped = failed = 0
    total = len(malware_files)
    print(f"\n=== TRAITEMENT DES ÉCHANTILLONS MALWARES ({total} fichiers) ===")

    for idx, archive_path in enumerate(malware_files, start=1):
        if STOP_SENTINEL_FILE.exists():
            print(
                f"\n[!] '{STOP_SENTINEL_FILE.name}' détecté : "
                "arrêt avant le prochain échantillon."
            )
            break

        rel_sample = str(archive_path.relative_to(BASE_DIR))
        rel_subpath = archive_path.relative_to(SAMPLES_MALWARE_ZIP_DIR).parent
        stem = archive_path.stem

        log_output = LOGS_MALWARE_DIR / rel_subpath / f"{stem}.json"
        seq_output = SEQ_MALWARE_DIR / rel_subpath / f"{stem}_sequence.json"

        if is_valid_output(log_output) and is_valid_output(seq_output):
            skipped += 1
            continue

        print(f"\n[MALWARE {idx}/{total}] {rel_sample}")
        sample_temp_dir = TEMP_EXTRACT_DIR / stem
        extracted_name = ""
        zip_members: list[str] = []

        try:
            if not is_valid_output(log_output):
                companions: list[Path] = []
                if archive_path.suffix.lower() == ".zip":
                    target_binary, companions, zip_members, zip_err = (
                        extract_target_from_zip(archive_path, sample_temp_dir)
                    )
                    if target_binary is None:
                        reason = zip_err or "Archive vide ou sans binaire PE"
                        print(f"[-] {reason} : {archive_path.name}")
                        error_records.append(
                            {
                                "dataset": "MALWARE",
                                "category": "ARCHIVE_INVALIDE_OU_SANS_PE",
                                "sample": rel_sample,
                                "extracted_target": "",
                                "cause": reason,
                            }
                        )
                        failed += 1
                        continue
                else:
                    target_binary = archive_path

                extracted_name = target_binary.name
                pe_diag = inspect_pe_binary(target_binary)
                orig_name = pe_diag.get("original_filename")
                if orig_name and orig_name.lower() != extracted_name.lower():
                    print(
                        f"    [i] Nom interne PE : '{orig_name}' "
                        f"(fichier : '{extracted_name}')"
                    )

                detonate(
                    target_binary,
                    duration=MAX_DETONATION_DURATION,
                    min_duration=MIN_DETONATION_DURATION,
                    output_json=log_output,
                    companion_files=companions,
                )

            if is_valid_output(log_output) and not is_valid_output(seq_output):
                count = save_sequence_json(archive_path.name, log_output, seq_output)
                print(f"    [+] Séquence extraite ({count} actions)")
                if count == 0:
                    cause = diagnose_zero_action_cause(
                        log_output,
                        extracted_filename=extracted_name,
                        zip_members=zip_members,
                    )
                    error_records.append(
                        {
                            "dataset": "MALWARE",
                            "category": "ZERO_ACTION / CRASH",
                            "sample": rel_sample,
                            "extracted_target": extracted_name,
                            "cause": cause,
                        }
                    )

            processed += 1
        except KeyboardInterrupt:
            print(
                f"\n[!] Interruption (Ctrl+C) pendant '{archive_path.name}' : "
                "nettoyage en cours..."
            )
            cleanup_incomplete_outputs(log_output, seq_output)
            raise
        except ValueError as ve:
            print(f"[-] Binaire incompatible ignoré : {ve}")
            error_records.append(
                {
                    "dataset": "MALWARE",
                    "category": "BINAIRE_INCOMPATIBLE_OU_CORROMPU",
                    "sample": rel_sample,
                    "extracted_target": extracted_name,
                    "cause": str(ve),
                }
            )
            failed += 1
        except Exception as exc:
            print(f"[!] Erreur sur {archive_path.name} : {exc}")
            traceback.print_exc()
            cleanup_incomplete_outputs(log_output, seq_output)
            error_records.append(
                {
                    "dataset": "MALWARE",
                    "category": "ERREUR_EXECUTION_PIPELINE",
                    "sample": rel_sample,
                    "extracted_target": extracted_name,
                    "cause": f"{type(exc).__name__}: {exc}",
                }
            )
            failed += 1
        finally:
            if sample_temp_dir.exists():
                shutil.rmtree(sample_temp_dir, ignore_errors=True)

    return processed, skipped, failed


def main() -> None:
    if STOP_SENTINEL_FILE.exists():
        STOP_SENTINEL_FILE.unlink(missing_ok=True)

    LOGS_BENIGN_DIR.mkdir(parents=True, exist_ok=True)
    LOGS_MALWARE_DIR.mkdir(parents=True, exist_ok=True)
    SEQ_BENIGN_DIR.mkdir(parents=True, exist_ok=True)
    SEQ_MALWARE_DIR.mkdir(parents=True, exist_ok=True)

    interrupted = False
    b_stats = (0, 0, 0)
    m_stats = (0, 0, 0)
    error_records: list[dict[str, Any]] = []

    try:
        b_stats = process_benign_samples(error_records)
        m_stats = process_malware_samples(error_records)
    except KeyboardInterrupt:
        interrupted = True
    finally:
        if TEMP_EXTRACT_DIR.exists():
            shutil.rmtree(TEMP_EXTRACT_DIR, ignore_errors=True)
        if STOP_SENTINEL_FILE.exists():
            STOP_SENTINEL_FILE.unlink(missing_ok=True)
        write_error_report(error_records)

    print("\n" + "=" * 65)
    if interrupted:
        print("PIPELINE INTERROMPUE (Échantillon en cours annulé et nettoyé)")
        print("Vous pourrez relancer python scripts/run_pipeline.py pour reprendre.")
    else:
        print("EXÉCUTION DE LA PIPELINE SANDMARE TERMINÉE")
    print("=" * 65)
    print(
        f"Bénins   -> Traités : {b_stats[0]} | Sautés : {b_stats[1]} "
        f"| Erreurs : {b_stats[2]}"
    )
    print(
        f"Malwares -> Traités : {m_stats[0]} | Sautés : {m_stats[1]} "
        f"| Erreurs : {m_stats[2]}"
    )


if __name__ == "__main__":
    main()
