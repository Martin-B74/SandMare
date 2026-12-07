"""Chargement du corpus réel, découpage stratifié et évaluation binaire."""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path

import numpy as np

LLVM_ARCH_PREFIXES = (
    "llvm_mingw_aarch64-",
    "llvm_mingw_armv7-",
    "llvm_mingw_i686-",
)


def load_sequence_corpus(
    benign_dir: str | Path,
    malware_dir: str | Path,
    skip_empty: bool = True,
    min_length: int = 1,
    exclude_prefixes: tuple[str, ...] = (),
) -> tuple[list[list[str]], list[int], list[str]]:
    """Charge les fichiers `*_sequence.json` bénins et malveillants.

    Prend en charge à la fois le format liste JSON produit par
    `scripts/run_pipeline.py` (`["ProcessCreate", ...]`) et le format objet
    JSON (`{"sample": "...", "sequence": [...]}`).

    Parameters
    ----------
    benign_dir : str or Path
        Dossier contenant les séquences JSON d'applications légitimes.
    malware_dir : str or Path
        Dossier contenant les séquences JSON de malwares.
    skip_empty : bool, default=True
        Si True, ignore les fichiers dont la séquence d'appels est vide.
    min_length : int, default=1
        Nombre minimal d'actions Sysmon requis pour conserver une trace.
    exclude_prefixes : tuple of str, default=()
        Préfixes de noms de fichiers à ignorer lors du chargement.

    Returns
    -------
    traces : list of list of str
        Liste des traces d'appels d'APIs nettoyées.
    labels : list of int
        Étiquettes binaires correspondantes (`0` = bénin, `1` = malware).
    sample_names : list of str
        Noms des échantillons associés à chaque trace.

    Raises
    ------
    FileNotFoundError
        Si `benign_dir` ou `malware_dir` n'existe pas.
    ValueError
        Si aucune trace exploitable n'est trouvée.
    """
    benign_path = Path(benign_dir)
    malware_path = Path(malware_dir)

    for directory in (benign_path, malware_path):
        if not directory.is_dir():
            raise FileNotFoundError(f"Dossier introuvable : {directory}")

    traces: list[list[str]] = []
    labels: list[int] = []
    sample_names: list[str] = []

    effective_min = max(1, min_length) if skip_empty else max(0, min_length)

    for directory, label in ((benign_path, 0), (malware_path, 1)):
        for json_file in sorted(directory.rglob("*_sequence.json")):
            if exclude_prefixes and json_file.name.startswith(exclude_prefixes):
                continue

            payload = json.loads(json_file.read_text(encoding="utf-8"))
            if isinstance(payload, list):
                seq = payload
                sample_name = json_file.stem.removesuffix("_sequence")
            elif isinstance(payload, dict):
                seq = payload.get("sequence", [])
                sample_name = str(
                    payload.get("sample", json_file.stem.removesuffix("_sequence"))
                )
            else:
                continue

            if not isinstance(seq, list) or not all(
                isinstance(token, str) for token in seq
            ):
                continue
            if len(seq) < effective_min:
                continue

            traces.append(seq)
            labels.append(label)
            sample_names.append(sample_name)

    if not traces:
        raise ValueError("Aucune trace valide trouvée dans les dossiers spécifiés.")

    return traces, labels, sample_names


def stratified_train_val_test_split(
    traces: Sequence[Sequence[str]],
    labels: Sequence[int],
    val_ratio: float = 0.15,
    test_ratio: float = 0.15,
    seed: int = 42,
) -> dict[str, tuple[list[list[str]], list[int]]]:
    """Découpe le corpus en train/validation/test en préservant le ratio de classes.

    Parameters
    ----------
    traces : sequence of sequence of str
        Corpus complet des traces d'APIs.
    labels : sequence of int
        Étiquettes binaires (`0` ou `1`) de même longueur que `traces`.
    val_ratio : float, default=0.15
        Proportion réservée à la validation, dans `]0, 1[`.
    test_ratio : float, default=0.15
        Proportion réservée au test final, dans `]0, 1[`.
    seed : int, default=42
        Graine aléatoire pour rendre le découpage reproductible.

    Returns
    -------
    dict of {str: tuple}
        Dictionnaire contenant les clés `"train"`, `"val"` et `"test"`, chacune
        associée à un couple `(traces_split, labels_split)`.

    Raises
    ------
    ValueError
        Si les tailles diffèrent, si les ratios sont invalides ou si une classe
        contient moins de 3 échantillons.
    """
    if len(traces) != len(labels) or len(traces) == 0:
        raise ValueError("traces et labels doivent être non vides et de même longueur.")
    if val_ratio <= 0.0 or test_ratio <= 0.0 or (val_ratio + test_ratio) >= 1.0:
        raise ValueError(
            "val_ratio et test_ratio doivent être > 0 avec val_ratio + test_ratio < 1."
        )

    rng = np.random.default_rng(seed)
    labels_arr = np.asarray(labels, dtype=int)
    classes = np.unique(labels_arr)
    if not set(classes.tolist()).issubset({0, 1}) or len(classes) < 2:
        raise ValueError(
            "Le corpus doit contenir des échantillons des deux classes (0 et 1)."
        )

    split_indices: dict[str, list[int]] = {"train": [], "val": [], "test": []}

    for cls in classes:
        cls_idx = np.where(labels_arr == cls)[0]
        if len(cls_idx) < 3:
            raise ValueError(
                f"La classe {cls} nécessite au moins 3 échantillons pour un split "
                f"train/val/test stratifié (trouvé : {len(cls_idx)})."
            )

        rng.shuffle(cls_idx)
        n_total = len(cls_idx)
        n_test = max(1, int(round(n_total * test_ratio)))
        n_val = max(1, int(round(n_total * val_ratio)))

        if n_test + n_val >= n_total:
            n_test = 1
            n_val = 1

        split_indices["test"].extend(cls_idx[:n_test].tolist())
        split_indices["val"].extend(cls_idx[n_test : n_test + n_val].tolist())
        split_indices["train"].extend(cls_idx[n_test + n_val :].tolist())

    splits: dict[str, tuple[list[list[str]], list[int]]] = {}
    for split_name, indices in split_indices.items():
        rng.shuffle(indices)
        splits[split_name] = (
            [list(traces[i]) for i in indices],
            [int(labels_arr[i]) for i in indices],
        )

    return splits


def evaluate_binary_predictions(
    y_true: Sequence[int] | np.ndarray,
    y_prob: Sequence[float] | np.ndarray,
    threshold: float = 0.5,
) -> dict[str, int | float]:
    """Calcule la matrice de confusion et les métriques de classification binaire.

    Parameters
    ----------
    y_true : sequence of int or np.ndarray
        Étiquettes réelles (`0` ou `1`).
    y_prob : sequence of float or np.ndarray
        Probabilités prédites par le MLP (sortie sigmoïde dans `[0, 1]`).
    threshold : float, default=0.5
        Seuil de décision au-delà duquel un échantillon est classé malware (`1`).

    Returns
    -------
    dict of {str: int or float}
        Dictionnaire contenant `tp`, `tn`, `fp`, `fn`, `accuracy`, `precision`,
        `recall` et `f1_score`.

    Raises
    ------
    ValueError
        Si les entrées sont vides, de longueurs différentes ou si `threshold`
        n'est pas dans `]0, 1[`.
    """
    if not 0.0 < threshold < 1.0:
        raise ValueError("threshold doit être strictement compris entre 0 et 1.")

    y_true_arr = np.asarray(y_true, dtype=int).ravel()
    y_prob_arr = np.asarray(y_prob, dtype=np.float32).ravel()

    if len(y_true_arr) == 0 or len(y_true_arr) != len(y_prob_arr):
        raise ValueError("y_true et y_prob doivent être non vides et de même longueur.")

    y_pred = (y_prob_arr >= threshold).astype(int)

    tp = int(np.sum((y_true_arr == 1) & (y_pred == 1)))
    tn = int(np.sum((y_true_arr == 0) & (y_pred == 0)))
    fp = int(np.sum((y_true_arr == 0) & (y_pred == 1)))
    fn = int(np.sum((y_true_arr == 1) & (y_pred == 0)))

    total = tp + tn + fp + fn
    accuracy = (tp + tn) / total if total > 0 else 0.0
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1_score = (
        2.0 * precision * recall / (precision + recall)
        if (precision + recall) > 0
        else 0.0
    )

    return {
        "tp": tp,
        "tn": tn,
        "fp": fp,
        "fn": fn,
        "accuracy": float(accuracy),
        "precision": float(precision),
        "recall": float(recall),
        "f1_score": float(f1_score),
    }
