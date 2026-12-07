"""Entraînement et évaluation du pipeline NLP + MLP sur le corpus SandMare."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import tensorflow as tf

from sandmare.nlp import (
    ApiVectorizer,
    build_mlp_model,
    evaluate_binary_predictions,
    load_sequence_corpus,
    prepare_vector_dataset,
    stratified_train_val_test_split,
)
from sandmare.nlp._training import LLVM_ARCH_PREFIXES

CURRENT_DIR = Path(__file__).resolve().parent
BASE_DIR = CURRENT_DIR.parent if CURRENT_DIR.name == "scripts" else CURRENT_DIR


def compute_class_weights(labels: list[int]) -> dict[int, float]:
    """Calcule des poids équilibrés pour compenser un déséquilibre de classes."""
    n_total = len(labels)
    n_pos = sum(labels)
    n_neg = n_total - n_pos
    return {
        0: n_total / (2.0 * n_neg) if n_neg > 0 else 1.0,
        1: n_total / (2.0 * n_pos) if n_pos > 0 else 1.0,
    }


def parse_args() -> argparse.Namespace:
    """Analyse les arguments en ligne de commande."""
    parser = argparse.ArgumentParser(
        description="Entraîne le classifieur NLP (BoW/TF-IDF) + MLP de SandMare."
    )
    parser.add_argument(
        "--benign-dir",
        type=Path,
        default=BASE_DIR / "sequence" / "sequence_benign",
        help="Dossier des séquences bénignes.",
    )
    parser.add_argument(
        "--malware-dir",
        type=Path,
        default=BASE_DIR / "sequence" / "sequence_malware",
        help="Dossier des séquences malveillantes.",
    )
    parser.add_argument(
        "--method",
        choices=["bow", "tfidf"],
        default="tfidf",
        help="Méthode de vectorisation (défaut: tfidf).",
    )
    parser.add_argument(
        "--ngram-max",
        type=int,
        default=1,
        help="Taille max des n-grammes (1=unigrammes, 2=unigrammes+bigrammes).",
    )
    parser.add_argument(
        "--min-actions",
        type=int,
        default=1,
        help="Nombre minimal d'actions Sysmon pour conserver une trace (défaut: 1).",
    )
    parser.add_argument(
        "--exclude-llvm",
        action="store_true",
        help="Exclut les variantes d'architectures llvm_mingw (aarch64, armv7, i686).",
    )
    parser.add_argument("--epochs", type=int, default=30)
    parser.add_argument("--batch-size", type=int, default=16)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=BASE_DIR / "artifacts",
        help="Dossier de sauvegarde du vectoriseur, du modèle et des métriques.",
    )
    return parser.parse_args()


def main() -> None:
    """Exécute chargement, split stratifié, entraînement, évaluation et export."""
    args = parse_args()
    tf.keras.utils.set_random_seed(args.seed)

    prefixes = LLVM_ARCH_PREFIXES if args.exclude_llvm else ()
    traces, labels, _ = load_sequence_corpus(
        args.benign_dir,
        args.malware_dir,
        min_length=args.min_actions,
        exclude_prefixes=prefixes,
    )
    n_malware = sum(labels)
    n_benign = len(labels) - n_malware
    print(
        f"[*] Corpus chargé : {len(traces)} traces "
        f"({n_benign} bénignes, {n_malware} malwares)"
    )

    splits = stratified_train_val_test_split(traces, labels, seed=args.seed)
    x_train_seq, y_train = splits["train"]
    x_val_seq, y_val = splits["val"]
    x_test_seq, y_test = splits["test"]

    # Ajustement du vectoriseur UNIQUEMENT sur train (zéro fuite de données)
    vectorizer = ApiVectorizer(
        method=args.method,
        ngram_range=(1, args.ngram_max),
    )
    x_train = vectorizer.fit_transform(x_train_seq)
    x_val = vectorizer.transform(x_val_seq)
    x_test = vectorizer.transform(x_test_seq)

    train_ds = prepare_vector_dataset(
        x_train, y_train, batch_size=args.batch_size, shuffle=True, seed=args.seed
    )
    val_ds = prepare_vector_dataset(
        x_val, y_val, batch_size=args.batch_size, shuffle=False
    )

    model = build_mlp_model(
        input_dim=x_train.shape[1],
        hidden_units=(64, 32),
        dropout_rate=0.3,
    )
    early_stop = tf.keras.callbacks.EarlyStopping(
        monitor="val_loss",
        patience=5,
        restore_best_weights=True,
    )

    print(
        f"[*] Entraînement du MLP (method={args.method}, "
        f"vocab_size={x_train.shape[1]})..."
    )
    model.fit(
        train_ds,
        validation_data=val_ds,
        epochs=args.epochs,
        class_weight=compute_class_weights(y_train),
        callbacks=[early_stop],
        shuffle=False,
        verbose=1,
    )

    y_test_prob = model.predict(x_test, verbose=0)
    metrics = evaluate_binary_predictions(y_test, y_test_prob, threshold=0.5)

    print("\n=== Résultats sur le jeu de test ===")
    print(f"Accuracy  : {metrics['accuracy']:.4f}")
    print(f"Precision : {metrics['precision']:.4f}")
    print(f"Recall    : {metrics['recall']:.4f}")
    print(f"F1-score  : {metrics['f1_score']:.4f}")
    print(
        f"Matrice de confusion -> TP={metrics['tp']}, TN={metrics['tn']}, "
        f"FP={metrics['fp']}, FN={metrics['fn']}"
    )

    args.output_dir.mkdir(parents=True, exist_ok=True)
    vec_path = vectorizer.save(args.output_dir / "vectorizer.json")
    model_path = args.output_dir / "mlp_model.keras"
    model.save(model_path)

    metrics_path = args.output_dir / "metrics.json"
    metrics_path.write_text(json.dumps(metrics, indent=2), encoding="utf-8")

    print(f"\n[✓] Artefacts enregistrés dans {args.output_dir}/ :")
    print(f" - {vec_path.name}")
    print(f" - {model_path.name}")
    print(f" - {metrics_path.name}")


if __name__ == "__main__":
    main()
