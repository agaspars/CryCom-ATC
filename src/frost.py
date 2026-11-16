"""Run our two-party FROST signing experiment."""

from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def run_frost():
    return subprocess.check_output(
        ["cargo", "run", "--quiet", "--manifest-path", str(ROOT / "rust/Cargo.toml")],
        cwd=ROOT,
        text=True,
    )


if __name__ == "__main__":
    print(run_frost())
