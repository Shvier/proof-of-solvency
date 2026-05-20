#!/usr/bin/env python3
import argparse
import subprocess
from pathlib import Path
import sys

def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run `cargo run --release` multiple times with the given arguments."
    )
    parser.add_argument(
        "--times",
        type=int,
        default=1,
        help="Number of times to run the command (default: 1).",
    )
    parser.add_argument(
        "--manifest-path",
        type=Path,
        default=Path("Cargo.toml"),
        help="Path to Cargo.toml for the target crate.",
    )
    parser.add_argument(
        "--choice",
        type=int,
        help="Optional menu choice to pass as the first argument to the binary.",
    )
    parser.add_argument(
        "args",
        nargs=argparse.REMAINDER,
        help="Arguments to pass to the binary. Start these after `--`.",
    )

    args = parser.parse_args()
    if args.args and args.args[0] == "--":
        cmd_args = args.args[1:]
    else:
        cmd_args = args.args

    stdin_input = None
    if args.choice is not None:
        stdin_input = f"{args.choice}\n"

    if args.times < 1:
        print("--times must be at least 1", file=sys.stderr)
        return 2

    manifest_path = args.manifest_path.resolve()
    if not manifest_path.exists():
        print(f"Cargo manifest not found at: {manifest_path}", file=sys.stderr)
        return 3

    cwd = manifest_path.parent
    for i in range(1, args.times + 1):
        print(f"\nRun {i}/{args.times}: cargo run --release -- {' '.join(cmd_args)}")
        result = subprocess.run(
            ["cargo", "run", "--release", "--manifest-path", str(manifest_path), "--", *cmd_args],
            cwd=cwd,
            input=stdin_input,
            text=True,
        )
        if result.returncode != 0:
            print(f"Command failed on run {i} with exit code {result.returncode}", file=sys.stderr)
            return result.returncode

    print(f"\nCompleted {args.times} successful run(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
