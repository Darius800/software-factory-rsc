import pytest

from textnorm import normalize


def test_trims_and_lowers():
    assert normalize("  HeLLo ") == "hello"


def test_rejects_non_string():
    with pytest.raises(TypeError):
        normalize(5)
