"""Compare captured CodeQL source files against the traced CMake build."""
import csv
import json
from pathlib import Path
import sys

database, capture = map(Path, sys.argv[1:])
with database.open() as stream:
    expected = {Path(entry["file"]).resolve() for entry in json.load(stream)}

with capture.open(newline="") as stream:
    rows = csv.reader(stream)
    next(rows, None)
    captured = {Path(row[0]).resolve() for row in rows if row}

print(f"CodeQL coverage: {len(expected & captured)}/{len(expected)} CMake source files.")
for missing in sorted(expected - captured):
    print(f"Incomplete: missing {missing}", file=sys.stderr)

sys.exit(int(not expected or not expected <= captured))
