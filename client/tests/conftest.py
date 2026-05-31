"""Pytest configuration for LogAnalyzer local bridge tests."""

from __future__ import annotations

import sys
from pathlib import Path


CLIENT_ROOT = Path(__file__).resolve().parents[1]
if str(CLIENT_ROOT) not in sys.path:
    sys.path.insert(0, str(CLIENT_ROOT))
