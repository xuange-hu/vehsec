import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Demo output uses box-drawing characters. Pin both sides of the pipe to UTF-8
# so a UTF-8-mode pytest on a GBK-locale Windows (or the reverse) can never
# desync from the child interpreter. Without this, one side decodes with the
# other side's codec, the reader thread dies, and stdout comes back None.
_CHILD_ENV = {**os.environ, "PYTHONIOENCODING": "utf-8"}


def test_demo_script_runs_end_to_end():
    """The README demo must run clean on the virtual bus (it gets recorded)."""
    script = ROOT / "examples" / "demo.py"
    assert script.exists()
    proc = subprocess.run(
        [sys.executable, str(script)], cwd=ROOT, capture_output=True, text=True,
        encoding="utf-8", errors="replace", env=_CHILD_ENV,
    )
    assert proc.returncode == 0, f"demo failed:\n{proc.stdout}\n{proc.stderr}"
    assert "OK" in proc.stdout
    # every stage should have produced output
    for stage in ("Step 1", "Step 3"):
        assert stage in proc.stdout
