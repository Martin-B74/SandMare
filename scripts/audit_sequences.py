import json
from collections import Counter
from pathlib import Path

CURRENT_DIR = Path(__file__).resolve().parent
BASE_DIR = CURRENT_DIR.parent if CURRENT_DIR.name == "scripts" else CURRENT_DIR

SEQ_BENIGN = BASE_DIR / "sequence" / "sequence_benign"
SEQ_MALWARE = BASE_DIR / "sequence" / "sequence_malware"

REDUNDANT_PREFIXES = (
    "llvm_mingw_aarch64-",
    "llvm_mingw_armv7-",
    "llvm_mingw_i686-",
)


def _extract_seq_and_count(file_path: Path) -> tuple[list[str], int, bool]:
    """Retourne (séquence, nombre d'actions, lecture_ok)."""
    try:
        data = json.loads(file_path.read_text(encoding="utf-8-sig"))
    except Exception:
        return [], 0, False

    if isinstance(data, dict):
        seq = data.get("sequence", [])
        if not isinstance(seq, list):
            return [], 0, False
        seq_str = [str(item) for item in seq]
        count = int(data.get("action_count", len(seq_str)))
        return seq_str, count, True

    if isinstance(data, list):
        seq_str = [str(item) for item in data]
        return seq_str, len(seq_str), True

    return [], 0, False


def inspect_folder(folder: Path, label: str, check_llvm: bool = False) -> None:
    if not folder.exists():
        print(f"=== {label} ===")
        print(f"  [!] Dossier introuvable : {folder}\n")
        return

    files = sorted(folder.rglob("*_sequence.json"))
    empty_files: list[Path] = []
    short = 0
    valid = 0
    redundant_llvm = 0
    seq_counter: Counter[tuple[str, ...]] = Counter()

    for f in files:
        if check_llvm and f.name.startswith(REDUNDANT_PREFIXES):
            redundant_llvm += 1

        seq, count, ok = _extract_seq_and_count(f)
        if not ok or count <= 0:
            empty_files.append(f)
        elif count < 3:
            short += 1
            seq_counter[tuple(seq)] += 1
        else:
            valid += 1
            seq_counter[tuple(seq)] += 1

    unique_seqs = len(seq_counter)
    repeated_copies = sum(c - 1 for c in seq_counter.values() if c > 1)

    print(f"=== {label} ===")
    print(f"  Total fichiers JSON          : {len(files)}")
    print(f"  Séquences vides (0 action)   : {len(empty_files)}")
    print(f"  Séquences courtes (1-2)      : {short}")
    print(f"  Séquences riches (>= 3)      : {valid}")
    print(f"  Séquences uniques / doublons : {unique_seqs} / {repeated_copies}")
    if check_llvm:
        print(f"  Dont variantes LLVM arch     : {redundant_llvm}")

    for empty_path in empty_files[:15]:
        print(f"    [VIDE] {empty_path.relative_to(BASE_DIR)}")
    if len(empty_files) > 15:
        print(f"    ... et {len(empty_files) - 15} autre(s) séquence(s) vide(s)")
    print()


def main() -> None:
    inspect_folder(SEQ_BENIGN, "BÉNINS", check_llvm=True)
    inspect_folder(SEQ_MALWARE, "MALWARES", check_llvm=False)


if __name__ == "__main__":
    main()
