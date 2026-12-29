"""Reject out-of-scope compatibility inputs before running a task."""

import re
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).parent))
from context import approved_path, read_context

ROOTS = (
    "/inputs",
    "/workspace",
    "/tmp",
    "/opt",
    "/home",
    "/usr/local",
    "/usr/bin",
    "/usr/lib",
    "/usr/lib64",
    "/lib",
    "/lib64",
)
INTENT_PATH = re.compile(r"(?<![\w/])(/[\w.+@%/-]+)", re.ASCII)


def main():
    intent, _, paths = read_context("pre_task")
    paths = paths + INTENT_PATH.findall(intent)
    return all(path == "/workspace" or approved_path(path, ROOTS) for path in paths)


if __name__ == "__main__":
    try:
        sys.exit(0 if main() else 1)
    except (KeyError, OSError, TypeError, ValueError, RecursionError):
        sys.exit(1)
