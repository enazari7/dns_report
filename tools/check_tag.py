#!/usr/bin/env python3
"""Does a release tag name the version that the code says it is?

    python tools/check_tag.py v1.4.0
"""

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent


def versions(root: pathlib.Path = ROOT) -> dict[str, str]:
    """Every place that states the version."""
    def find(path: str, pattern: str) -> str:
        m = re.search(pattern, (root / path).read_text(encoding="utf-8"), re.M)
        return m.group(1) if m else ""
    return {
        "src/smartdns_dash/__init__.py": find(
            "src/smartdns_dash/__init__.py", r'^__version__ = "([^"]+)"'),
        "pyproject.toml": find("pyproject.toml", r'^version = "([^"]+)"'),
        "CHANGELOG.md (first entry)": find("CHANGELOG.md", r"^## \[([^\]]+)\]"),
    }


def main(argv: list[str]) -> int:
    tag = argv[0] if argv else ""
    wrong = {where: v for where, v in versions().items() if "v" + v != tag}
    for where, version in wrong.items():
        print(f"the tag is {tag!r}, but {where} says {version!r}",
              file=sys.stderr)
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
