"""References and version paths supported by the Pages workflow."""

import re
import sys


BRANCH_VERSIONS = {"main": "main", "develop": "dev"}
RELEASE_TAG = re.compile(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")


def snapshot_path(ref):
    if not ref.startswith("refs/"):
        return None
    namespace, _, name = ref[5:].partition("/")
    if namespace == "heads":
        return BRANCH_VERSIONS.get(name)
    if namespace == "tags" and RELEASE_TAG.fullmatch(name):
        return f"versions/{name}"
    return None


if __name__ == "__main__":
    version = snapshot_path(sys.argv[1])
    if version is None:
        raise SystemExit(f"Unexpected Pages source ref: {sys.argv[1]}")
    print(version)
