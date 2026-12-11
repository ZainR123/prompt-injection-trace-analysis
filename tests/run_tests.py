"""Run every test file in this folder and say which ones failed.

Usage:
    python tests/run_tests.py
"""

import runpy
import sys
from pathlib import Path

FILES = ["test_instrument.py", "test_scoring.py", "test_architectures.py", "test_runs.py",
         "test_labels.py", "test_dataset.py", "test_reporting.py"]


def main() -> None:
    folder = Path(__file__).resolve().parent
    sys.path.insert(0, str(folder))
    failed = []
    for name in FILES:
        print(f"\n{name}")
        try:
            runpy.run_path(str(folder / name), run_name="__main__")
        except SystemExit as stop:
            # A test file exits with 1 when any of its tests failed.
            if stop.code:
                failed.append(name)
    print(f"\n{len(FILES) - len(failed)}/{len(FILES)} test files passed")
    if failed:
        print("failed: " + ", ".join(failed))
        raise SystemExit(1)


if __name__ == "__main__":
    main()
