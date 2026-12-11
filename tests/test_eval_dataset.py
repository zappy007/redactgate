from collections import Counter

from evals.generate_dataset import PER_GROUP, build, self_check


def test_dataset_has_right_shape():
    rows = build()
    self_check(rows)  # raises AssertionError if any label is inconsistent
    groups = Counter(row["group"] for row in rows)
    assert groups == {"plain": PER_GROUP, "obfuscated": PER_GROUP,
                      "normal": PER_GROUP, "hard_negative": PER_GROUP}


def test_same_seed_gives_same_dataset():
    assert build(seed=1) == build(seed=1)


def test_different_seed_gives_different_dataset():
    assert build(seed=1) != build(seed=2)
