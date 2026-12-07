import hashlib
import io
import time
import zipfile
from pathlib import Path

import requests

BASE_BENIGN_DIR = Path("samples/samples_benign")
TARGET_DIR = BASE_BENIGN_DIR / "gui_and_tools"

HEADERS = {
    "User-Agent": "SandMare-Benign-Collector/1.0",
    "Accept": "application/vnd.github+json",
}

# Uniquement des outils GUI, diagnostic matériel et Go/Rust absents de download_to_700_benign.py
GITHUB_REPOS = {
    "notepadpp": ("notepad-plus-plus/notepad-plus-plus", "portable.x64.zip"),
    "keepassxc": ("keepassxreboot/keepassxc", "Win64-Portable.zip"),
    "sharex": ("ShareX/ShareX", "portable.zip"),
    "bleachbit": ("bleachbit/bleachbit", "portable.zip"),
    "winscp": ("winscp/winscp", "Portable.zip"),
    "rclone": ("rclone/rclone", "windows-amd64.zip"),
    "syncthing": ("syncthing/syncthing", "windows-amd64"),
    "restic": ("restic/restic", "windows_amd64.zip"),
    "yt_dlp": ("yt-dlp/yt-dlp", "yt-dlp.exe"),
    "librehwmonitor": ("LibreHardwareMonitor/LibreHardwareMonitor", ".zip"),
    "crystaldiskinfo": ("hiyohiyo/CrystalDiskInfo", ".zip"),
    "systeminformer": ("winsiderss/systeminformer", "bin.zip"),
    "sumatrapdf": ("sumatrapdfreader/sumatrapdf", "64.zip"),
    "flameshot": ("flameshot-org/flameshot", "win64.zip"),
    "greenshot": ("greenshot/greenshot", "NO-INSTALLER.zip"),
}

KNOWN_PREFIXES = (
    "w64devkit_",
    "llvm_mingw_",
    "git_mingit_",
    "gh_cli_",
    "bat_cli_",
    "dust_cli_",
    "bottom_cli_",
    "eza_cli_",
    "delta_cli_",
    *tuple(f"{k}_" for k in GITHUB_REPOS),
)


def normalize_exe_name(filename: str) -> str:
    """Retire les préfixes de collecte pour comparer le vrai nom de l'exécutable."""
    low = filename.lower()
    for prefix in KNOWN_PREFIXES:
        if low.startswith(prefix):
            return low[len(prefix) :]
    return low


def build_existing_index(root_dir: Path) -> tuple[set[str], set[str]]:
    """Indexe tous les SHA256 et noms normalisés déjà présents dans samples_benign."""
    seen_hashes: set[str] = set()
    seen_names: set[str] = set()

    if not root_dir.exists():
        return seen_hashes, seen_names

    for exe_path in root_dir.rglob("*.exe"):
        if not exe_path.is_file():
            continue
        try:
            digest = hashlib.sha256(exe_path.read_bytes()).hexdigest()
            seen_hashes.add(digest)
            seen_names.add(normalize_exe_name(exe_path.name))
        except OSError:
            continue

    return seen_hashes, seen_names


def save_if_unique(
    raw_bytes: bytes,
    prefix: str,
    original_exe_name: str,
    seen_hashes: set[str],
    seen_names: set[str],
) -> bool:
    """Enregistre l'exécutable uniquement si son SHA256 et son nom sont inédits."""
    if len(raw_bytes) < 1024 or raw_bytes[:2] != b"MZ":
        return False

    low_name = original_exe_name.lower()
    if "unins" in low_name or "setup" in low_name:
        return False

    norm_name = normalize_exe_name(original_exe_name)
    digest = hashlib.sha256(raw_bytes).hexdigest()

    if digest in seen_hashes or norm_name in seen_names:
        return False

    dest_file = TARGET_DIR / f"{prefix}_{original_exe_name}"
    if dest_file.exists():
        return False

    dest_file.write_bytes(raw_bytes)
    seen_hashes.add(digest)
    seen_names.add(norm_name)
    return True


def fetch_latest_github_asset(
    name: str,
    repo: str,
    pattern: str,
    seen_hashes: set[str],
    seen_names: set[str],
) -> tuple[int, int]:
    """Télécharge la dernière release GitHub et filtre les doublons."""
    api_url = f"https://api.github.com/repos/{repo}/releases/latest"
    try:
        resp = requests.get(api_url, headers=HEADERS, timeout=20)
        if resp.status_code != 200:
            print(f"    [-] API GitHub HTTP {resp.status_code} pour {repo}")
            return 0, 0

        assets = resp.json().get("assets", [])
        matching = [
            a
            for a in assets
            if pattern.lower() in a["name"].lower()
            and a["name"].lower().endswith((".zip", ".exe"))
        ]
        if not matching:
            print(f"    [!] Aucun asset correspondant à '{pattern}' pour {repo}")
            return 0, 0

        asset = matching[0]
        print(f"    [*] Téléchargement : {asset['name']}...")
        file_resp = requests.get(
            asset["browser_download_url"], headers=HEADERS, timeout=90
        )
        file_resp.raise_for_status()

        added = 0
        skipped_dup = 0

        if asset["name"].lower().endswith(".exe"):
            if save_if_unique(
                file_resp.content, name, asset["name"], seen_hashes, seen_names
            ):
                added += 1
            else:
                skipped_dup += 1
            return added, skipped_dup

        with zipfile.ZipFile(io.BytesIO(file_resp.content)) as zf:
            for member in zf.namelist():
                if not member.lower().endswith(".exe") or member.startswith("__MACOSX"):
                    continue
                exe_name = Path(member).name
                raw = zf.read(member)
                if save_if_unique(raw, name, exe_name, seen_hashes, seen_names):
                    added += 1
                else:
                    skipped_dup += 1

        return added, skipped_dup

    except Exception as err:
        print(f"    [-] Erreur sur '{name}' : {err}")
        return 0, 0


def main() -> None:
    TARGET_DIR.mkdir(parents=True, exist_ok=True)
    seen_hashes, seen_names = build_existing_index(BASE_BENIGN_DIR)
    print(
        f"[*] Index existant chargé : {len(seen_hashes)} binaires uniques "
        f"déjà dans {BASE_BENIGN_DIR}\n"
    )

    total_added = 0
    total_skipped = 0

    for name, (repo, pattern) in GITHUB_REPOS.items():
        print(f"[->] {name} ({repo})")
        added, skipped = fetch_latest_github_asset(
            name, repo, pattern, seen_hashes, seen_names
        )
        print(f"    [+] {added} ajouté(s) | {skipped} doublon(s) ignoré(s)")
        total_added += added
        total_skipped += skipped
        time.sleep(0.5)

    total_benign = len(list(BASE_BENIGN_DIR.rglob("*.exe")))
    print(
        f"\n[✓] Terminé : +{total_added} nouveaux bénins uniques "
        f"({total_skipped} doublons évités)."
    )
    print(f"[📊] Total bénins sur disque : {total_benign} fichiers .exe")


if __name__ == "__main__":
    main()
