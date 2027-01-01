#!/usr/bin/env python3
"""Bounded CTest smoke run for the libFuzzer targets."""

import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
TARGETS = ("frame_parser", "rule_parser", "control_protocol")
RUNS = "1000"


def main() -> int:
    if len(sys.argv) != 3:
        print(f"usage: {sys.argv[0]} CORPUS_DIR EXECUTABLE_DIR", file=sys.stderr)
        return 2
    corpus = pathlib.Path(sys.argv[1])
    exe_dir = pathlib.Path(sys.argv[2])

    subprocess.run([sys.executable, str(HERE / "generate_corpus.py"), str(corpus)], check=True)
    for target in TARGETS:
        executable = exe_dir / f"fuzz_{target}"
        result = subprocess.run(
            [str(executable), str(corpus / target), f"-runs={RUNS}", "-seed=1"],
            check=False,
        )
        if result.returncode != 0:
            print(f"fuzz_{target} exited with {result.returncode}", file=sys.stderr)
            return result.returncode
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
