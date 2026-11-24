"""Smoke tests for ClipBeam."""

from __future__ import annotations

import clipbeam
from clipbeam.__main__ import main


def test_package_version_and_cli():
    assert clipbeam.__version__ == "0.1.0"
    assert main(["--version"]) == 0
