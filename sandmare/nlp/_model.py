"""Architecture Perceptron Multicouche (MLP) pour la classification de malwares."""

from __future__ import annotations

import tensorflow as tf


def build_mlp_model(
    input_dim: int,
    hidden_units: tuple[int, ...] = (64, 32),
    dropout_rate: float = 0.3,
    learning_rate: float = 1e-3,
) -> tf.keras.Model:
    """Construit et compile un Perceptron Multicouche (MLP) pour vecteurs d'APIs.

    Parameters
    ----------
    input_dim : int
        Dimension du vecteur d'entrée (taille du vocabulaire vectorisé).
    hidden_units : tuple of int, default=(64, 32)
        Nombre de neurones de chaque couche dense cachée (activation ReLU).
    dropout_rate : float, default=0.3
        Taux de dropout appliqué après chaque couche cachée. Si `0.0`, aucune
        couche Dropout n'est ajoutée.
    learning_rate : float, default=1e-3
        Taux d'apprentissage de l'optimiseur Adam.

    Returns
    -------
    tf.keras.Model
        Modèle Keras compilé avec `binary_crossentropy` et `accuracy`.

    Raises
    ------
    TypeError
        Si un paramètre n'a pas le type attendu.
    ValueError
        Si `input_dim <= 0`, si `hidden_units` est vide ou invalide, si
        `dropout_rate` n'est pas dans `[0.0, 1.0[` ou si `learning_rate <= 0`.
    """
    _validate_model_params(input_dim, hidden_units, dropout_rate, learning_rate)

    layers: list[tf.keras.layers.Layer] = [
        tf.keras.Input(shape=(input_dim,), name="api_vector_input")
    ]

    for idx, units in enumerate(hidden_units, start=1):
        layers.append(
            tf.keras.layers.Dense(units, activation="relu", name=f"hidden_dense_{idx}")
        )
        if dropout_rate > 0.0:
            layers.append(tf.keras.layers.Dropout(dropout_rate, name=f"dropout_{idx}"))

    layers.append(
        tf.keras.layers.Dense(1, activation="sigmoid", name="malware_classifier")
    )

    model = tf.keras.Sequential(layers, name="sandmare_mlp")
    model.compile(
        optimizer=tf.keras.optimizers.Adam(learning_rate=learning_rate),
        loss="binary_crossentropy",
        metrics=["accuracy"],
    )
    return model


def _validate_model_params(
    input_dim: int,
    hidden_units: tuple[int, ...],
    dropout_rate: float,
    learning_rate: float,
) -> None:
    if isinstance(input_dim, bool) or not isinstance(input_dim, int):
        raise TypeError("input_dim doit être un entier strictement positif.")
    if input_dim <= 0:
        raise ValueError("input_dim doit être strictement supérieur à 0.")

    if not isinstance(hidden_units, (tuple, list)):
        raise TypeError("hidden_units doit être un tuple ou une liste d'entiers.")
    if len(hidden_units) == 0 or any(
        isinstance(u, bool) or not isinstance(u, int) or u <= 0 for u in hidden_units
    ):
        raise ValueError(
            "hidden_units doit contenir au moins un entier strictement positif."
        )

    if isinstance(dropout_rate, bool) or not isinstance(dropout_rate, (int, float)):
        raise TypeError("dropout_rate doit être un flottant dans [0.0, 1.0[.")
    if not 0.0 <= dropout_rate < 1.0:
        raise ValueError("dropout_rate doit être compris dans [0.0, 1.0[.")

    if isinstance(learning_rate, bool) or not isinstance(learning_rate, (int, float)):
        raise TypeError("learning_rate doit être un nombre strictement positif.")
    if learning_rate <= 0.0:
        raise ValueError("learning_rate doit être strictement supérieur à 0.")
