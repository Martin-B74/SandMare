import io
import zipfile
from pathlib import Path

import requests

TARGET_DIR = Path("samples/samples_benign/gui_and_portable")

GITHUB_HEADERS = {
    "User-Agent": "SandMare-Dataset-Collector/1.0",
    "Accept": "application/vnd.github.v3+json",
}

NIRSOFT_HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
    "Referer": "https://www.nirsoft.net/",
}

# 1. Applications Windows GUI & portables sur GitHub
GITHUB_GUI_REPOS = {
    "rufus": "pbatard/rufus",
    "winmerge": "WinMerge/winmerge",
    "bleachbit": "bleachbit/bleachbit",
    "audacity": "audacity/audacity",
    "qbittorrent": "qbittorrent/qBittorrent",
    "obs_studio": "obsproject/obs-studio",
    "mpv": "shinchiro/mpv-winbuild-cmake",
    "flameshot": "flameshot-org/flameshot",
    "copyq": "hluk/CopyQ",
    "espanso": "espanso/espanso",
    "autohotkey": "AutoHotkey/AutoHotkey",
    "ventoy": "ventoy/Ventoy",
    "balena_etcher": "balena-io/etcher",
    "handbrake": "HandBrake/HandBrake",
    "vcxsrv": "marchaesen/vcxsrv",
}

# 2. Utilitaires système NirSoft (réseau, registre, processus, fichiers)
NIRSOFT_TOOLS = [
    "cports-x64.zip",
    "currprocess.zip",
    "openedfilesview-x64.zip",
    "regscanner-x64.zip",
    "usbdeview-x64.zip",
    "wirelessnetview.zip",
    "windupdatesview-x64.zip",
    "appcrashview.zip",
    "driverview-x64.zip",
    "shellexview-x64.zip",
    "autorunsc.zip",
    "serviwin-x64.zip",
    "netbscanner.zip",
    "wnetwatcher.zip",
    "hashmyfiles-x64.zip",
    "resourcesextract-x64.zip",
    "iconsext.zip",
    "heapmemview-x64.zip",
    "gdiview-x64.zip",
    "dllimportview-x64.zip",
]

EXCLUDED_NAMES = {"uninstall.exe", "unins000.exe", "updater.exe", "crashreporter.exe"}


def extract_exes_from_zip(content: bytes, prefix: str) -> int:
    TARGET_DIR.mkdir(parents=True, exist_ok=True)
    added = 0
    with zipfile.ZipFile(io.BytesIO(content)) as zf:
        for member in zf.namelist():
            name = Path(member).name
            low = name.lower()
            if (
                low.endswith(".exe")
                and not member.startswith("__MACOSX")
                and low not in EXCLUDED_NAMES
            ):
                dest = TARGET_DIR / f"{prefix}_{name}"
                if not dest.exists():
                    dest.write_bytes(zf.read(member))
                    added += 1
    return added


def collect_github() -> int:
    total = 0
    for name, repo in GITHUB_GUI_REPOS.items():
        try:
            r = requests.get(
                f"https://api.github.com/repos/{repo}/releases/latest",
                headers=GITHUB_HEADERS,
                timeout=15,
            )
            if r.status_code != 200:
                continue
            assets = r.json().get("assets", [])
            for asset in assets:
                aname = asset.get("name", "").lower()
                url = asset.get("browser_download_url", "")
                if any(
                    b in aname
                    for b in ("arm", "aarch64", "src", "source", "pdb", "symbols")
                ):
                    continue
                if aname.endswith(".zip") and any(
                    k in aname for k in ("win", "x64", "x86_64", "portable")
                ):
                    print(f"[*] GitHub ZIP '{name}'...")
                    dl = requests.get(url, headers=GITHUB_HEADERS, timeout=120)
                    if dl.status_code == 200:
                        c = extract_exes_from_zip(dl.content, name)
                        print(f"    [+] {c} .exe extrait(s)")
                        total += c
                    break
                if aname.endswith(".exe") and "portable" in aname:
                    print(f"[*] GitHub EXE '{name}'...")
                    dl = requests.get(url, headers=GITHUB_HEADERS, timeout=120)
                    if dl.status_code == 200:
                        TARGET_DIR.mkdir(parents=True, exist_ok=True)
                        dest = TARGET_DIR / f"{name}_{Path(aname).name}"
                        if not dest.exists():
                            dest.write_bytes(dl.content)
                            total += 1
                            print("    [+] 1 .exe téléchargé")
                    break
        except Exception as err:
            print(f"    [-] Erreur {name}: {err}")
    return total


def collect_nirsoft() -> int:
    total = 0
    for zip_name in NIRSOFT_TOOLS:
        url = f"https://www.nirsoft.net/utils/{zip_name}"
        try:
            r = requests.get(url, headers=NIRSOFT_HEADERS, timeout=20)
            if r.status_code == 200 and r.content[:2] == b"PK":
                c = extract_exes_from_zip(r.content, "nirsoft")
                if c:
                    print(f"[+] NirSoft {zip_name} -> {c} .exe")
                    total += c
        except Exception:
            continue
    return total


def main() -> None:
    g = collect_github()
    n = collect_nirsoft()
    print(f"\n[✓] Total ajouté : {g + n} exécutables (GitHub={g}, NirSoft={n})")


if __name__ == "__main__":
    main()
