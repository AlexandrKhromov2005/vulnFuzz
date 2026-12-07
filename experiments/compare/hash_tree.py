#!/usr/bin/env python3
import hashlib
import pathlib
import sys


def main():
    if len(sys.argv) != 2:
        raise SystemExit(f"usage: {sys.argv[0]} RESULT_DIRECTORY")
    root = pathlib.Path(sys.argv[1])
    output = root / "results.sha256"
    lines = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path == output:
            continue
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        lines.append(f"{digest.hexdigest()}  {path.relative_to(root).as_posix()}\n")
    with output.open("x", encoding="utf-8") as stream:
        stream.writelines(lines)


if __name__ == "__main__":
    main()
