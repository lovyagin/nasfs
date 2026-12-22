"""Run Clang Static Analyzer with arguments from the real CMake compilation."""
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile

database = Path(sys.argv[1]) / "compile_commands.json"
with database.open() as stream:
    entries = json.load(stream)

clang = os.environ.get("CLANG", "clang")
if not shutil.which(clang):
    sys.exit(f"Incomplete: missing {clang}")

reports = Path(tempfile.mkdtemp(prefix="clang-sa-", dir=sys.argv[2])).resolve()
failed = False
for index, entry in enumerate(entries):
    args = iter(entry.get("arguments") or shlex.split(entry["command"]))
    next(args)
    flags = []
    for arg in args:
        if arg == "-o":
            next(args)
        elif arg != "-c":
            flags.append(arg)
    process = subprocess.run(
        [clang, "--analyze", "-Xanalyzer", "-analyzer-output=html",
         "-o", str(reports / str(index)), *flags],
        cwd=entry["directory"], check=False,
    )
    failed |= process.returncode != 0

print(f"Clang Static Analyzer: {len(entries)} compiler invocations. HTML: {reports}")
sys.exit(int(failed or not entries or any(reports.rglob("*.html"))))
