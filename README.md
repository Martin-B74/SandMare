# SandMare
Analyse dynamique de logiciels malveillants assistée par Deep Learning

## Introduction
SandMare est une plateforme d'analyse dynamique de logiciels malveillants intégrant un modèle d'apprentissage profond (Deep Learning).

Le système orchestre l'exécution de binaires suspects au sein d'une sandbox VMware complètement isolée et capture les événements système Windows via Sysmon. Les flux d'événements bruts sont ensuite transformés en séquences chronologiques d'actions, exploitées par un réseau de neurones récurrent à mémoire court/long terme (LSTM) afin d'identifier et classer les comportements malveillants.


## Fonctionnalités
Composant
Description
Orchestration VMware
Automatisée via l'utilitaire vmrun : restauration d'états propres (snapshots), injection de binaires et récupération sécurisée des journaux d'exécution.
Parsing & Séquençage Sysmon
Reconstruction complète de l'arborescence des processus (relations PID/PPID) et conversion des événements JSON en séquences chronologiques exploitables (extract_sequence).
Modélisation Deep Learning
Vectorisation des séquences d'appels système et classification binaire (sain / malveillant) propulsée par TensorFlow/Keras (prepare_dataset, build_sequence_model).



## Architecture du Projet
sandmare/
├── sandmare/          # Package Python principal
│   ├── orchestrator.py  # Gestion des machines virtuelles et exécution
│   ├── parser.py        # Anonymisation et séquençage des journaux Sysmon
│   ├── dataset.py       # Traitement des données et vectorisation
│   └── model.py         # Architecture et entraînement du réseau LSTM
├── scripts/           # Scripts d'automatisation et outils CLI
│   ├── run_pipeline.py  # Exécution du workflow global d'analyse
│   ├── train_demo.py    # Démonstration d'entraînement du modèle
│   └── collect/         # Scripts auxiliaires de collecte d'échantillons
└── tests/             # Suite de tests unitaires et d'intégration (Pytest)


## Installation
1. Cloner le dépôt
git clone https://github.com/votre-user/sandmare.git
cd sandmare
2. Installer le package
Choisissez l'option d'installation adaptée à votre environnement de travail :

Installation légère (Orchestration, parsing et tests uniquement) :

pip install -e ".[dev]"

Installation complète (Incluant TensorFlow, pipeline ML et outils de collecte) :

pip install -e ".[all]"
3. Configuration de l'environnement
Dupliquez le fichier de configuration modèle et ajustez vos variables :

cp .env.example .env

Renseignez dans le fichier .env les éléments suivants :

Chemins d'accès aux exécutables et VMs VMware (vmrun, fichiers .vmx)
Identifiants d'accès du système invité (Guest OS)
Clés d'API pour les services tiers


## Utilisation
En tant que bibliothèque Python
Vous pouvez intégrer directement les modules de SandMare dans vos propres scripts :

from sandmare import detonate, extract_sequence

# 1. Détoner un binaire dans la sandbox isolée (durée spécifiée en secondes)
log_path = detonate("samples/payload_sample.exe", duration=30)

# 2. Extraire la séquence chronologique d'événements Sysmon associés
sequence = extract_sequence(log_path)
print(sequence)
Exécution de la pipeline complète
Pour lancer la chaîne de traitement automatisée sur l'ensemble de vos ensembles de données (échantillons bénins et malveillants) :

python scripts/run_pipeline.py
Tests et qualité du code
Exécutez la suite de tests unitaires avec couverture de code :

pytest --cov=sandmare

Pour vérifier la conformité du code et exécuter les hooks de qualité avant validation :

pre-commit run --all-files
