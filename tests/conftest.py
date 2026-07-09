"""Shared pytest fixtures for the PhishGuard test-suite."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SAMPLES = REPO_ROOT / "samples"

# Ensure the package is importable when tests are run from anywhere.
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


@pytest.fixture(autouse=True)
def _chdir_repo_root(monkeypatch):
    """Run every test from the repo root so ``samples/...`` paths resolve."""
    monkeypatch.chdir(REPO_ROOT)
    yield


def read_sample(name: str) -> bytes:
    """Return the raw bytes of a sample .eml by file name."""
    return (SAMPLES / name).read_bytes()
