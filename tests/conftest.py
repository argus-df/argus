from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "tests" / "data"


def _load_generator():
    spec = importlib.util.spec_from_file_location("make_fat16_image", ROOT / "scripts" / "make_fat16_image.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="session")
def fat16(tmp_path_factory) -> tuple[Path, dict]:
    """Image FAT16 générée à la volée, avec sa vérité terrain."""
    out = tmp_path_factory.mktemp("images")
    _load_generator().main(out)
    truth = json.loads((out / "fat16.truth.json").read_text(encoding="utf-8"))
    return out / "fat16.raw", truth


def ewf_images() -> list[Path]:
    return sorted((DATA / "ewf").glob("*.E01"))
