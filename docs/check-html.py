"""Check internal links, fragment identifiers and assets in generated HTML."""

import sys
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urlsplit


class Page(HTMLParser):
    def __init__(self, path):
        super().__init__()
        self.anchors = set()
        self.links = set()
        self.feed(path.read_text(encoding="utf-8"))
        self.close()

    def handle_starttag(self, tag, attrs):
        for key, value in attrs:
            if not value:
                continue
            if key == "id" or (tag == "a" and key == "name"):
                self.anchors.add(value)
            elif key in {"href", "src"} or (tag == "object" and key == "data"):
                self.links.add(value)


def check_site(root):
    pages = {path: Page(path) for path in sorted(root.rglob("*.html"))}
    errors = []
    if root / "index.html" not in pages:
        errors.append("Missing index.html")
    for source, page in pages.items():
        for link in sorted(page.links):
            url = urlsplit(link)
            if url.scheme or url.netloc:
                continue
            path = unquote(url.path)
            target = (source.parent / path).resolve() if path else source
            if path.endswith("/") and target.is_dir():
                target /= "index.html"
            if root not in target.parents or not target.is_file():
                errors.append(f"{source.relative_to(root)}: missing local target {link}")
            elif target in pages and url.fragment:
                if unquote(url.fragment) not in pages[target].anchors:
                    errors.append(f"{source.relative_to(root)}: missing anchor {link}")
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print(f"Checked links and assets across {len(pages)} HTML pages")
    return 0


if __name__ == "__main__":
    sys.exit(check_site(Path(sys.argv[1]).resolve()))
