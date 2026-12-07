import hashlib
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[2]
SAMPLES_BENIGN = BASE_DIR / "samples" / "samples_benign"
LOGS_BENIGN = BASE_DIR / "logs" / "logs_benign"
SEQ_BENIGN = BASE_DIR / "sequence" / "sequence_benign"


def main() -> None:
    if not SAMPLES_BENIGN.exists():
        print(f"[!] Dossier introuvable : {SAMPLES_BENIGN}")
        return

    seen_hashes: dict[str, Path] = {}
    removed = 0

    for exe_path in sorted(SAMPLES_BENIGN.rglob("*.exe")):
        if not exe_path.is_file():
            continue
        digest = hashlib.sha256(exe_path.read_bytes()).hexdigest()

        if digest not in seen_hashes:
            seen_hashes[digest] = exe_path
            continue

        original = seen_hashes[digest]
        rel_dup = exe_path.relative_to(BASE_DIR)
        rel_orig = original.relative_to(BASE_DIR)
        print(f"[-] Doublon supprimé : {rel_dup} (identique à {rel_orig})")

        rel_sub = exe_path.relative_to(SAMPLES_BENIGN).parent
        stem = exe_path.stem
        exe_path.unlink()
        (LOGS_BENIGN / rel_sub / f"{stem}.json").unlink(missing_ok=True)
        (LOGS_BENIGN / rel_sub / f"{stem}.diag.json").unlink(missing_ok=True)
        (SEQ_BENIGN / rel_sub / f"{stem}_sequence.json").unlink(missing_ok=True)
        removed += 1

    print(
        f"\n[✓] Nettoyage terminé : {removed} doublon(s) supprimé(s), "
        f"{len(seen_hashes)} bénin(s) unique(s) conservé(s)."
    )


if __name__ == "__main__":
    main()
