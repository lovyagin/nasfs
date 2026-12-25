"""Choose whether the current CI event requires the build and lint jobs."""

import json
import os
import re
import subprocess
from pathlib import PurePosixPath

from pages_refs import snapshot_path


def documentation_path(path):
    if path in {"README.md", "CONTRIBUTING.md"}:
        return True
    path = PurePosixPath(path)
    if path.parts[0] != "docs":
        return False
    return path.suffix == ".md" or (
        path.parts[:2] == ("docs", "assets")
        and path.suffix in {".svg", ".png", ".jpg", ".jpeg", ".webp"}
    )


def publishes_docs(event_name, event):
    return (
        event_name == "push"
        and not event.get("deleted")
        and snapshot_path(event["ref"]) is not None
    )


def requires_full_ci(event_name, event):
    if event_name == "workflow_dispatch":
        return True
    if event_name == "pull_request":
        pull = event["pull_request"]
        base, head = pull["base"]["sha"], pull["head"]["sha"]
        separator = "..."
    elif event_name == "push":
        ref = event["ref"]
        if not ref.startswith(("refs/heads/", "refs/tags/")):
            raise ValueError("Unexpected push ref")
        if not publishes_docs(event_name, event):
            return False
        if ref.startswith("refs/tags/"):
            return True
        base, head = event["before"], event["after"]
        separator = ".."
    else:
        raise ValueError(f"Unexpected CI event: {event_name}")

    if not all(re.fullmatch(r"[0-9a-f]{40}", sha) for sha in (base, head)):
        raise ValueError("Invalid diff endpoints")
    if base == "0" * 40 or head == "0" * 40:
        print("No complete push range. Running full CI.")
        return True

    # Disabling rename detection counts both the deleted and added paths.
    changed = subprocess.check_output(
        ["git", "diff", "--name-only", "--no-renames", "-z", base + separator + head, "--"]
    )
    paths = [os.fsdecode(path) for path in changed.split(b"\0") if path]
    return not paths or not all(map(documentation_path, paths))


def main():
    with open(os.environ["GITHUB_EVENT_PATH"], encoding="utf-8") as source:
        event = json.load(source)
    event_name = os.environ["GITHUB_EVENT_NAME"]
    full = requires_full_ci(event_name, event)
    print(f"Full CI: {str(full).lower()}")
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        print(f"full={str(full).lower()}", file=output)
        print(f"publish={str(publishes_docs(event_name, event)).lower()}", file=output)


if __name__ == "__main__":
    main()
