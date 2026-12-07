"""
Exporte le code source du projet en 3 fichiers compacts (< 45 Ko) pour le notebook,
synchronise automatiquement vers Google Drive et affiche l'inventaire du dépôt.
"""

from __future__ import annotations

import shutil
from pathlib import Path

CURRENT_DIR = Path(__file__).resolve().parent
BASE_DIR = CURRENT_DIR.parent if CURRENT_DIR.name == "scripts" else CURRENT_DIR

DEFAULT_DRIVE_DIR = r"G:\Mon Drive\Cours\2026-2027\Projet 3A"

# Dossiers ignorés lors de l'inventaire et de l'export
EXCLUDED_DIRS = {
    ".venv",
    "venv",
    ".git",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    "htmlcov",
    "build",
    "dist",
    "sandmare.egg-info",
    "samples",
    "samples_benign",
    "samples_malware",
    "logs",
    "logs_benign",
    "logs_malware",
    "sequence",
    "temp_extracted",
    "Sysmon",
    "Autre",
}

# Extensions binaires ou générées à exclure
EXCLUDED_EXT = {
    ".pyc",
    ".pyo",
    ".exe",
    ".dll",
    ".zip",
    ".pdf",
    ".jpg",
    ".png",
    ".iso",
    ".vmdk",
    ".vmem",
    ".ova",
}

# Fichiers générés ou sensibles à exclure de l'inventaire
EXCLUDED_FILES = {
    ".coverage",
    ".env",
    "diagnostic_5x5.txt",
    "missing_logs_report.json",
}


def list_project_files(root: Path = BASE_DIR) -> list[Path]:
    """Retourne la liste triée de tous les fichiers pertinents du projet."""
    files: list[Path] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if any(part in EXCLUDED_DIRS for part in path.parts):
            continue
        if path.suffix.lower() in EXCLUDED_EXT:
            continue
        if (
            path.name in EXCLUDED_FILES
            or path.name.endswith("_digest.txt")
            or path.name.startswith("code_")
        ):
            continue
        files.append(path)
    return files


def print_inventory(files: list[Path], root: Path = BASE_DIR) -> None:
    """Affiche l'arborescence complète avec la taille de chaque fichier."""
    print("=" * 70)
    print(f"INVENTAIRE COMPLET DU PROJET ({len(files)} fichiers)")
    print("=" * 70)
    total_bytes = 0
    for f in files:
        size = f.stat().st_size
        total_bytes += size
        rel = f.relative_to(root)
        print(f"  {str(rel):<52} {size / 1024:>6.1f} Ko")
    print("-" * 70)
    print(f"  TOTAL CODE & CONFIG : {total_bytes / 1024:.1f} Ko\n")


def export_bundle(files: list[Path], output_path: Path, root: Path = BASE_DIR) -> None:
    """Concatène une sélection de fichiers dans un export texte léger."""
    lines: list[str] = []
    for f in files:
        rel = f.relative_to(root)
        content = f.read_text(encoding="utf-8", errors="ignore")
        lines.append(f"{'=' * 60}\nFILE: {rel}\n{'=' * 60}\n{content}\n")

    output_path.write_text("\n".join(lines), encoding="utf-8")
    size_kb = output_path.stat().st_size / 1024
    print(f"[✓] Généré : {output_path.name} ({len(files)} fichiers, {size_kb:.1f} Ko)")


def main(drive_sync_dir: str | None = DEFAULT_DRIVE_DIR) -> None:
    all_files = list_project_files(BASE_DIR)
    print_inventory(all_files, BASE_DIR)

    # 1. Package cœur + configuration (sans les tests)
    core_files = [
        f
        for f in all_files
        if (f.relative_to(BASE_DIR).parts[0] == "sandmare" and "tests" not in f.parts)
        or (f.parent == BASE_DIR and f.suffix in {".toml", ".md", ".yml", ".yaml"})
    ]

    # 2. Scripts d'exécution, audit, entraînement et collecte
    script_files = [
        f
        for f in all_files
        if f.relative_to(BASE_DIR).parts[0] == "scripts" and f.name != "export_code.py"
    ]

    # 3. Suite complète des tests unitaires (tests/ et sandmare/nlp/tests/)
    test_files = [f for f in all_files if "tests" in f.relative_to(BASE_DIR).parts]

    out_core = BASE_DIR / "code_sandmare.txt"
    out_scripts = BASE_DIR / "code_scripts.txt"
    out_tests = BASE_DIR / "code_tests.txt"

    export_bundle(core_files, out_core, BASE_DIR)
    export_bundle(script_files, out_scripts, BASE_DIR)
    export_bundle(test_files, out_tests, BASE_DIR)

    # Copie automatique vers Google Drive pour synchronisation en 1 clic
    if drive_sync_dir:
        dest_dir = Path(drive_sync_dir)
        dest_dir.mkdir(parents=True, exist_ok=True)
        for generated in (out_core, out_scripts, out_tests):
            shutil.copy2(generated, dest_dir / generated.name)
        print(f"[✓] Copié vers Google Drive : {dest_dir}")


if __name__ == "__main__":
    main()
