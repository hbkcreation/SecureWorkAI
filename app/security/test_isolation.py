"""Fail-closed guard against tests touching application-owned production paths."""
from __future__ import annotations

import os
from pathlib import Path
import sys



PROJECT_ROOT = Path(__file__).resolve().parents[2]
PROTECTED_ROOTS = tuple(PROJECT_ROOT / name for name in ("data", "config", "models"))


class ProtectedTestPathError(RuntimeError):
    """A test attempted to access a production database, credential or config path."""


def in_test_process() -> bool:
    if os.environ.get("SECUREWORK_TEST_MODE") == "1" or "pytest" in sys.modules or "unittest" in sys.orig_argv:
        return True
    # Some ML dependencies import unittest during normal startup.
    frame = sys._getframe(1)
    while frame:
        module = frame.f_globals.get("__name__", "")
        if module != __name__ and (
            module.startswith(("unittest.", "tests.", "test_"))
            or Path(frame.f_code.co_filename).name.startswith("test_")
        ):
            os.environ["SECUREWORK_TEST_MODE"] = "1"
            return True
        frame = frame.f_back
    return False


def assert_safe_in_tests(path: str | Path, *, purpose: str = "application data") -> Path:
    candidate = Path(path).expanduser().resolve(strict=False)
    if not in_test_process():
        return candidate
    for protected in PROTECTED_ROOTS:
        try:
            candidate.relative_to(protected.resolve())
        except ValueError:
            continue
        raise ProtectedTestPathError(
            f"Test attempted to access protected production {purpose}; inject a temporary path."
        )
    return candidate
