import os
import time
from pathlib import Path

import requests
from dotenv import load_dotenv

load_dotenv()

API_KEY = os.getenv("MALWAREBAZAAR_API_KEY", "").strip()
API_URL = "https://mb-api.abuse.ch/api/v1/"
BASE_MALWARE_DIR = Path("samples/samples_malware_zip")

FAMILIES = [
    "AgentTesla",
    "Amadey",
    "AsyncRAT",
    "AveMariaRAT",
    "CobaltStrike",
    "DarkComet",
    "DCRat",
    "Emotet",
    "Formbook",
    "GuLoader",
    "Lokibot",
    "LummaStealer",
    "NanoCore",
    "NjRAT",
    "QakBot",
    "QuasarRAT",
    "RaccoonStealer",
    "RedLineStealer",
    "RemcosRAT",
    "SnakeKeylogger",
    "TrickBot",
    "Vidar",
    "XWorm",
]


def get_hashes_by_signature(signature: str, limit: int = 50) -> list[str]:
    """Récupère les empreintes SHA256 des derniers malwares d'une famille donnée."""
    headers = {"Auth-Key": API_KEY}
    data = {"query": "get_siginfo", "signature": signature, "limit": limit}

    try:
        resp = requests.post(API_URL, data=data, headers=headers, timeout=20)
        resp.raise_for_status()
        payload = resp.json()

        if payload.get("query_status") != "ok":
            print(
                f"    [!] Aucun résultat pour '{signature}'"
                f" ({payload.get('query_status')})"
            )
            return []

        return [
            item["sha256_hash"]
            for item in payload.get("data", [])
            if item.get("file_type") == "exe" and "sha256_hash" in item
        ]
    except Exception as err:
        print(f"    [-] Erreur API pour '{signature}' : {err}")
        return []


def download_malware_zip(sha256_hash: str, output_dir: Path) -> bool:
    """Télécharge l'archive ZIP protégée par mot de passe ('infected')."""
    dest_file = output_dir / f"{sha256_hash}.zip"
    if dest_file.exists():
        return False

    headers = {"Auth-Key": API_KEY}
    data = {"query": "get_file", "sha256_hash": sha256_hash}

    try:
        resp = requests.post(API_URL, data=data, headers=headers, timeout=30)
        if resp.status_code == 200 and resp.content[:2] == b"PK":
            output_dir.mkdir(parents=True, exist_ok=True)
            dest_file.write_bytes(resp.content)
            return True
    except Exception as err:
        print(f"    [-] Échec téléchargement {sha256_hash[:12]}... : {err}")

    return False


def main(samples_per_family: int = 50) -> None:
    if not API_KEY:
        print("[!] Clé MALWAREBAZAAR_API_KEY manquante dans le fichier .env")
        return

    print(
        f"[*] Collecte MalwareBazaar par famille dans : {BASE_MALWARE_DIR.resolve()}\n"
    )
    total_downloaded = 0

    for family in FAMILIES:
        family_dir = BASE_MALWARE_DIR / family
        print(f"[->] Famille : {family}")
        hashes = get_hashes_by_signature(family, limit=samples_per_family)
        print(f"    [*] {len(hashes)} hash(es) .exe identifié(s)")

        added = 0
        for sha256 in hashes:
            if download_malware_zip(sha256, family_dir):
                added += 1
                total_downloaded += 1
            time.sleep(0.3)

        print(f"    [+] {added} nouvelle(s) archive(s) enregistrée(s)")

    print(f"\n[✓] Collecte terminée : {total_downloaded} nouvelles archives ajoutées.")


if __name__ == "__main__":
    main(samples_per_family=50)
