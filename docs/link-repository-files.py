"""Link to the repository for Markdown targets outside the Doxygen index."""

import os
import re
import sys
from pathlib import Path
from urllib.parse import quote, urlsplit

ROOT = Path(__file__).resolve().parent.parent
LINK = re.compile(r"(\]\()([^\s)]+)(\))")
SOURCE_TREES = {"client", "common", "server"}


def repository_link(markdown, match):
    target = urlsplit(match[2])
    if not target.path or target.scheme or target.netloc or target.path.startswith("/"):
        return match[0]

    path = (markdown.parent / target.path).resolve().relative_to(ROOT)
    if not (ROOT / path).is_file():
        raise ValueError(f"{markdown.relative_to(ROOT)} links to missing file {path}")

    # Doxygen resolves the active guides and indexed C source by itself.
    if path.suffix == ".md" and path.parts[:2] != ("docs", "history"):
        return match[0]
    if path.parts[0] in SOURCE_TREES and path.suffix in {".c", ".h"}:
        return match[0]
    if path.parts[:2] == ("docs", "assets"):
        return match[0]

    repository = os.environ.get("GITHUB_REPOSITORY", "lovyagin/nasfs")
    revision = os.environ.get("GITHUB_SHA", "develop")
    url = f"https://github.com/{repository}/blob/{revision}/{quote(path.as_posix())}"
    if target.fragment:
        url += "#" + target.fragment
    return match[1] + url + match[3]


def main():
    markdown = Path(sys.argv[1]).resolve()
    fence = None
    for line in markdown.read_text(encoding="utf-8").splitlines(keepends=True):
        marker = re.match(r"^ {0,3}(`{3,}|~{3,})", line)
        if marker:
            if fence is None:
                fence = marker[1]
            elif marker[1].startswith(fence) and not line[marker.end():].strip():
                fence = None
        elif fence is None:
            line = LINK.sub(lambda match: repository_link(markdown, match), line)
        sys.stdout.write(line)


if __name__ == "__main__":
    main()
