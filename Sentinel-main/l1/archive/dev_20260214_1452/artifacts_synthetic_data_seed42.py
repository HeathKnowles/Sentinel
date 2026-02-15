#!/usr/bin/env python3
"""
Reproducibility: synthetic data and surrogate model generation (seed=42).
Use only for latency tests; do not use for production inference.
"""
from __future__ import annotations

import numpy as np

SEED = 42
N_SAMPLES = 200
N_FEATURES = 20


def generate_synthetic_data(
    n: int = N_SAMPLES,
    n_features: int = N_FEATURES,
    seed: int = SEED,
) -> tuple[np.ndarray, np.ndarray]:
    """Deterministic synthetic X (float), y (0/1). Simple rule: label = 1 if sum of first 5 features > 0 else 0 (non-trivial)."""
    rng = np.random.default_rng(seed)
    X = rng.standard_normal((n, n_features)).astype(np.float32)
    y = (X[:, :5].sum(axis=1) > 0).astype(np.int64)
    return X, y
