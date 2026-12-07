from pathlib import Path

# Dossier des installeurs
INSTALLERS_DIR = Path("samples/samples_benign/installers")
MAX_INSTALLERS = 150  # Nombre maximum d'installeurs à conserver

if INSTALLERS_DIR.exists():
    installers = sorted([f for f in INSTALLERS_DIR.glob("*.exe") if f.is_file()])
    total = len(installers)

    if total > MAX_INSTALLERS:
        to_delete = installers[MAX_INSTALLERS:]
        print(f"[*] Suppression de {len(to_delete)} installeurs sur {total}...")

        deleted = 0
        for f in to_delete:
            try:
                f.unlink()
                deleted += 1
            except Exception as e:
                print(f"    [-] Erreur suppression {f.name}: {e}")

        print(f"[✓] Nettoyage terminé. Installeurs restants : {total - deleted}")
    else:
        print(
            f"[*] Rien à supprimer. Installeurs actuels ({total}) <= limite ({MAX_INSTALLERS})."
        )
else:
    print(f"[!] Dossier introuvable : {INSTALLERS_DIR}")
