import pytest

tf = pytest.importorskip("tensorflow")

from sandmare.dataset import prepare_dataset  # noqa: E402
from sandmare.model import build_sequence_model  # noqa: E402


def test_prepare_dataset():
    """Teste la création du dataset TensorFlow, le padding et la tokenisation."""
    sequences = [
        ["ProcessCreate", "FileCreate"],
        ["ProcessCreate", "NetworkConnect", "ProcessTerminate"],
    ]
    labels = [1, 0]

    dataset = prepare_dataset(sequences, labels, max_len=4, batch_size=2)

    assert isinstance(dataset, tf.data.Dataset)

    for batch_x, batch_y in dataset.take(1):
        assert batch_x.shape == (2, 4)
        assert batch_y.shape == (2,)


def test_build_sequence_model():
    """Teste la compilation et l'architecture du réseau récurrent."""
    vocab_size = 20
    model = build_sequence_model(vocab_size=vocab_size, embedding_dim=8, rnn_units=16)

    assert isinstance(model, tf.keras.Model)
    assert len(model.layers) == 3
    assert model.loss == "binary_crossentropy"
