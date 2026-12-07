import io
import zipfile
from pathlib import Path

import requests

BASE_BENIGN_DIR = Path("samples/samples_benign")
TARGET_DIR = BASE_BENIGN_DIR / "dev_and_cli"

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Accept": "application/vnd.github.v3+json",
}

# Dépôts GitHub contenant des archives riches en exécutables autonomes (.exe)
GITHUB_REPOS = {
    "w64devkit": "skeeto/w64devkit",  # ~90 .exe (GCC, G++, Make, BusyBox, GDB, Binutils)
    "llvm_mingw": "mstorsjo/llvm-mingw",  # ~120+ .exe (Clang, LLVM, Ar, Nm, Strip, etc.)
    "git_mingit": "git-for-windows/git",  # ~50+ .exe (MinGit / Git CLI portables)
    "gh_cli": "cli/cli",  # GitHub CLI
    "bat_cli": "sharkdp/bat",  # Utilitaires CLI
    "dust_cli": "bootandy/dust",
    "bottom_cli": "ClementTsang/bottom",
    "eza_cli": "eza-community/eza",
    "delta_cli": "dandavison/delta",
}


def get_github_latest_asset_url(repo_slug: str) -> str | None:
    """Interroge l'API GitHub pour obtenir l'URL de l'archive ZIP Windows de la dernière release."""
    api_url = f"https://api.github.com/repos/{repo_slug}/releases/latest"
    try:
        r = requests.get(api_url, headers=HEADERS, timeout=15)
        if r.status_code != 200:
            print(f"    [-] API HTTP {r.status_code} pour {repo_slug}")
            return None

        data = r.json()
        assets = data.get("assets", [])

        # Sélection de l'asset ZIP Windows 64-bit approprié
        for asset in assets:
            name = asset.get("name", "").lower()
            if name.endswith(".zip") and any(
                k in name
                for k in ["win", "x86_64", "x64", "w64devkit", "mingit", "ucrt"]
            ):
                return asset.get("browser_download_url")

        # Repli : premier binaire/zip disponible si aucun nom explicite
        for asset in assets:
            name = asset.get("name", "").lower()
            if name.endswith(".zip"):
                return asset.get("browser_download_url")

    except Exception as e:
        print(f"    [!] Erreur requête API GitHub pour {repo_slug}: {e}")

    return None


def download_and_extract_archive(name: str, url: str) -> int:
    TARGET_DIR.mkdir(parents=True, exist_ok=True)
    print(f"[*] Téléchargement de '{name}'...")
    try:
        resp = requests.get(url, headers=HEADERS, timeout=120, allow_redirects=True)
        if resp.status_code != 200:
            print(f"    [-] Échec HTTP {resp.status_code}")
            return 0

        extracted_count = 0
        with zipfile.ZipFile(io.BytesIO(resp.content)) as zf:
            for member in zf.namelist():
                if member.lower().endswith(".exe") and not member.startswith(
                    "__MACOSX"
                ):
                    exe_filename = Path(member).name
                    dest_file = TARGET_DIR / f"{name}_{exe_filename}"

                    # Gestion des doublons éventuels de noms de fichiers
                    if dest_file.exists():
                        dest_file = (
                            TARGET_DIR / f"{name}_{extracted_count}_{exe_filename}"
                        )

                    with zf.open(member) as src, open(dest_file, "wb") as dst:
                        dst.write(src.read())
                    extracted_count += 1

        print(f"    [+] {extracted_count} exécutable(s) extrait(s)")
        return extracted_count

    except Exception as err:
        print(f"    [-] Erreur lors de l'extraction de '{name}': {err}")
        return 0


def main():
    print("==================================================")
    print("[*] Collecte étendue vers ~700 échantillons bénins")
    print("==================================================\n")

    initial_count = len(list(BASE_BENIGN_DIR.rglob("*.exe")))
    print(f"[*] Total actuel sur disque : {initial_count} fichiers .exe\n")

    total_added = 0
    for name, repo_slug in GITHUB_REPOS.items():
        print(f"[->] Recherche du dernier release pour '{repo_slug}'...")
        asset_url = get_github_latest_asset_url(repo_slug)
        if asset_url:
            added = download_and_extract_archive(name, asset_url)
            total_added += added
        else:
            print(f"    [-] Aucun asset ZIP Windows trouvé pour {repo_slug}")

    final_count = len(list(BASE_BENIGN_DIR.rglob("*.exe")))
    print("\n--------------------------------------------------")
    print(f"[✓] Nouveaux exécutables ajoutés : {total_added}")
    print(f"[📊] NOUVEAU TOTAL ÉCHANTILLONS BÉNINS : {final_count} fichiers .exe")


if __name__ == "__main__":
    main()
