import io
import os
import re
import time
import zipfile
from pathlib import Path

import requests
from dotenv import load_dotenv

load_dotenv()

# Clé API Demozoo chargée depuis le fichier .env
DEMOZOO_API_KEY = os.getenv("DEMOZOO_API_KEY", "").strip()

# Dossier cible SandMare
TARGET_DIR = Path("samples/samples_benign/demoscene")
TARGET_DIR.mkdir(parents=True, exist_ok=True)

HEADERS = {
    "User-Agent": "SandMare-Dataset-Collector/1.0",
    "Authorization": f"Bearer {DEMOZOO_API_KEY}",
}

MIRRORS = [
    "http://archive.scene.org/pub/",
    "https://nl.scene.org/pub/",
    "https://de.scene.org/pub/",
    "https://ftp.untergrund.net/pub/scene.org/",
]


def sanitize_name(name: str) -> str:
    return re.sub(r"[^\w\-_\.]", "_", name).strip()


def convert_scene_org_url(url: str) -> list[str]:
    match = re.search(r"(?:pub|get|view)/(.*)", url)
    if not match:
        return [url]
    rel_path = match.group(1).lstrip("/")
    return [mirror + rel_path for mirror in MIRRORS] + [url]


def get_demozoo_productions(target_count: int = 50) -> list[dict]:
    if not DEMOZOO_API_KEY:
        print("[!] Clé DEMOZOO_API_KEY manquante dans le fichier .env")
        return []

    print("[*] Interrogation de l'API Demozoo (avec temporisation anti-429)...")
    url = "https://demozoo.org/api/v1/productions/"
    params = {"platform": 1, "supertype": "production"}  # Windows

    candidates = []
    page = 1

    while len(candidates) < target_count and page <= 12:
        params["page"] = page
        try:
            r = requests.get(url, params=params, headers=HEADERS, timeout=10)

            if r.status_code == 429:
                print("    [!] Rate Limit (HTTP 429). Pause de 5 secondes...")
                time.sleep(5)
                continue

            if r.status_code != 200:
                print(f"    [!] Statut HTTP {r.status_code} sur la page {page}.")
                break

            results = r.json().get("results", [])
            if not results:
                break

            for prod in results:
                if len(candidates) >= target_count:
                    break

                prod_id = prod["id"]
                title = prod.get("title", f"demo_{prod_id}")
                time.sleep(0.4)

                detail_url = f"https://demozoo.org/api/v1/productions/{prod_id}/"
                d_resp = requests.get(detail_url, headers=HEADERS, timeout=8)

                if d_resp.status_code == 429:
                    time.sleep(5)
                    d_resp = requests.get(detail_url, headers=HEADERS, timeout=8)

                if d_resp.status_code != 200:
                    continue

                d_data = d_resp.json()
                for dl in d_data.get("download_links", []):
                    link_url = dl.get("url", "")
                    if link_url.lower().endswith(
                        (".zip", ".exe")
                    ) and not link_url.startswith("ftp://"):
                        candidates.append({"title": title, "url": link_url})
                        break

            print(f"    [+] Page {page} traitée. ({len(candidates)} démos identifiées)")
            page += 1

        except Exception as err:
            print(f"    [!] Erreur réseau : {err}")
            time.sleep(2)

    return candidates


def download_and_extract(title: str, raw_url: str) -> list[str]:
    urls_to_try = convert_scene_org_url(raw_url)
    clean_title = sanitize_name(title)

    for url in urls_to_try:
        try:
            resp = requests.get(
                url,
                headers={"User-Agent": "Mozilla/5.0"},
                timeout=12,
                allow_redirects=True,
            )
            if resp.status_code != 200 or len(resp.content) < 500:
                continue

            if url.lower().endswith(".zip") or resp.content[:4] == b"PK\x03\x04":
                with zipfile.ZipFile(io.BytesIO(resp.content)) as zf:
                    exe_files = [f for f in zf.namelist() if f.lower().endswith(".exe")]
                    if not exe_files:
                        continue

                    saved = []
                    for exe_path in exe_files:
                        exe_filename = Path(exe_path).name
                        dest = (
                            TARGET_DIR / f"{clean_title}_{sanitize_name(exe_filename)}"
                        )
                        with zf.open(exe_path) as src, open(dest, "wb") as dst:
                            dst.write(src.read())
                        saved.append(dest.name)
                    return saved

            elif url.lower().endswith(".exe") or resp.content[:2] == b"MZ":
                dest = TARGET_DIR / f"{clean_title}.exe"
                with open(dest, "wb") as dst:
                    dst.write(resp.content)
                return [dest.name]

        except Exception:
            continue

    return []


def main() -> None:
    print(f"[*] Répertoire de destination : {TARGET_DIR.resolve()}\n")
    demos = get_demozoo_productions(target_count=50)
    print(f"\n[*] {len(demos)} démos prêtes à être téléchargées.\n")

    extracted_count = 0
    for idx, demo in enumerate(demos, start=1):
        print(f"[{idx}/{len(demos)}] Téléchargement de '{demo['title']}'...")
        saved = download_and_extract(demo["title"], demo["url"])
        if saved:
            for s in saved:
                print(f"    [+] Fichier extrait : {s}")
                extracted_count += 1
        else:
            print("    [-] Échec sur les miroirs.")

    print(
        f"\n[✓] Terminé : {extracted_count} exécutables démos enregistrés"
        f" dans {TARGET_DIR.resolve()}"
    )


if __name__ == "__main__":
    main()
