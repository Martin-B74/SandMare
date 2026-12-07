import io
import zipfile
from pathlib import Path

import requests

BASE_BENIGN_DIR = Path("samples/samples_benign")
TARGET_DIR = BASE_BENIGN_DIR / "gui_and_portable"

HEADERS = {
    "User-Agent": "SandMare-Dataset-Collector/1.0",
    "Accept": "application/vnd.github.v3+json",
}

# Applications GUI portables, monitoring matériel et jeux open-source (x64)
GUI_GITHUB_REPOS = {
    "winscp": "winscp/winscp",
    "sharex": "ShareX/ShareX",
    "greenshot": "greenshot/greenshot",
    "peazip": "peazip/PeaZip",
    "doublecmd": "doublecmd/doublecmd",
    "librehardwaremonitor": "LibreHardwareMonitor/LibreHardwareMonitor",
    "crystaldiskinfo": "hiyohiyo/CrystalDiskInfo",
    "systeminformer": "winsiderss/systeminformer",
    "notepadplusplus": "notepad-plus-plus/notepad-plus-plus",
    "keepassxc": "keepassxreboot/keepassxc",
    "openttd": "OpenTTD/OpenTTD",
    "gzdoom": "ZDoom/gzdoom",
    "openra": "OpenRA/OpenRA",
    "luanti": "luanti-org/luanti",
    "sumatrapdf": "sumatrapdfreader/sumatrapdf",
}

EXCLUDED_EXES = {"uninstall.exe", "unins000.exe", "updater.exe", "crashreporter.exe"}


def get_windows_zip_url(repo_slug: str) -> str | None:
    api_url = f"https://api.github.com/repos/{repo_slug}/releases/latest"
    try:
        resp = requests.get(api_url, headers=HEADERS, timeout=15)
        if resp.status_code != 200:
            return None
        assets = resp.json().get("assets", [])
        for asset in assets:
            name = asset.get("name", "").lower()
            if (
                name.endswith(".zip")
                and any(k in name for k in ("win", "x64", "x86_64", "portable"))
                and not any(
                    bad in name for bad in ("arm", "aarch64", "src", "source", "pdb")
                )
            ):
                return asset.get("browser_download_url")
    except Exception:
        return None
    return None


def download_and_extract(name: str, url: str) -> int:
    TARGET_DIR.mkdir(parents=True, exist_ok=True)
    print(f"[*] Téléchargement de '{name}'...")
    try:
        resp = requests.get(url, headers=HEADERS, timeout=120, allow_redirects=True)
        if resp.status_code != 200:
            print(f"    [-] Échec HTTP {resp.status_code}")
            return 0

        added = 0
        with zipfile.ZipFile(io.BytesIO(resp.content)) as zf:
            for member in zf.namelist():
                low_name = Path(member).name.lower()
                if (
                    low_name.endswith(".exe")
                    and not member.startswith("__MACOSX")
                    and low_name not in EXCLUDED_EXES
                ):
                    dest = TARGET_DIR / f"{name}_{Path(member).name}"
                    if not dest.exists():
                        dest.write_bytes(zf.read(member))
                        added += 1
        print(f"    [+] {added} exécutable(s) GUI extrait(s)")
        return added
    except Exception as err:
        print(f"    [-] Erreur ({name}) : {err}")
        return 0


def main() -> None:
    total = 0
    for name, repo in GUI_GITHUB_REPOS.items():
        url = get_windows_zip_url(repo)
        if url:
            total += download_and_extract(name, url)
        else:
            print(f"[-] Aucune archive ZIP Windows x64 trouvée pour {repo}")
    print(f"\n[✓] Total ajouté dans {TARGET_DIR} : {total} exécutables GUI.")


if __name__ == "__main__":
    main()
