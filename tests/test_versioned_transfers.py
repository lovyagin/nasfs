"""Integration coverage for the signed NASFS catalog and transfer paths."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import os
import re
import signal
import sqlite3
import subprocess
import sys
import threading
import time

from test_transfer_recovery import AUTH_ACK, GET_DATA, GET_DONE, PUT_DATA, PUT_DONE, PUT_RESULT, interrupt_transfer


CLIENT = os.path.abspath(sys.argv[1])
ROOT = Path(os.environ["NASFS_VERSION_TEST_ROOT"])
STORAGE = Path(os.environ["NASFS_VERSION_TEST_STORAGE"])
PORT = int(os.environ["NASFS_SERVER_PORT"])
CATALOG = STORAGE / ".nasfs-versions"


def run(*args, expected=0, env=None):
    result = subprocess.run([CLIENT, *map(str, args)], capture_output=True,
                            timeout=20, env=env)
    assert result.returncode == expected, (args, result.stdout, result.stderr)
    return result


def resolve(name):
    output = run("resolve", name).stdout
    match = re.search(rb"^([0-9a-f]{32}) ([0-9a-f]{64})$", output, re.M)
    assert match, output
    return tuple(word.decode() for word in match.groups())


def put(source, name, **env):
    output = run("put", source, name, env=dict(os.environ, **env)).stdout
    match = re.search(rb"^Upload published. Manifest digest: ([0-9a-f]{64})$", output, re.M)
    assert match, output
    return match[1].decode()


def wait_for_fsync(marker, process):
    deadline = time.monotonic() + 10
    while not marker.exists():
        assert process.poll() is None, process.communicate()
        assert time.monotonic() < deadline, "test fsync was not reached"
        time.sleep(0.02)


if sys.argv[2:3] == ["quota-cancellation"]:
    source = ROOT / "quota-empty"
    source.touch()
    marker = ROOT / "quota.entered"
    gate = ROOT / "quota.gate"
    publisher = None
    abandoned = None

    def hold_publication():
        global publisher, abandoned
        (abandoned,) = CATALOG.glob(".attempt.*")
        publisher = subprocess.Popen(
            [CLIENT, "put", str(source), "quota-publisher"],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
        wait_for_fsync(marker, publisher)

    try:
        interrupt_transfer(
            CLIENT, ["put", str(source), "quota-cancelled"], PORT,
            "put", PUT_DONE, signal.SIGTERM, on_pause=hold_publication,
        )
        deadline = time.monotonic() + 5
        while abandoned.exists():
            assert time.monotonic() < deadline, "abandoned staging was not removed"
            time.sleep(0.02)
        # Publication still holds the catalog mutex. An independent client
        # must nevertheless finish its handshake and receive AUTH_ACK.
        interrupt_transfer(
            CLIENT, ["resolve", "quota-publisher"], PORT,
            "get", AUTH_ACK, signal.SIGTERM,
        )
    finally:
        gate.touch()
        if publisher is not None:
            _, stderr = publisher.communicate(timeout=10)
            assert publisher.returncode == 0, stderr
    put(source, "quota-after-cancel")
    over = run("put", source, "quota-over", expected=1)
    assert b"quota exceeded" in over.stderr, over.stderr
    sys.exit(0)


if sys.argv[2:3] == ["checkpoint-backpressure"]:
    source = ROOT / "backpressure-source"
    with source.open("wb") as file:
        file.truncate(128 * 1024 * 1024)
    marker = ROOT / "backpressure.entered"
    gate = ROOT / "backpressure.gate"
    output = ROOT / "backpressure-output"
    journal = ROOT / "backpressure.checkpoint"
    env = dict(os.environ, NASFS_BLOCK_SIZE=str(1024 * 1024))
    with subprocess.Popen(
        [CLIENT, "put-resume", str(journal), str(source), "backpressure"],
        env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    ) as process:
        try:
            wait_for_fsync(marker, process)
            # The sender has over 64 MiB (the server receive-buffer limit)
            # still to send while the server is synchronizing the checkpoint.
            time.sleep(2.2)
            assert process.poll() is None, process.communicate()
        finally:
            gate.touch()
        _, stderr = process.communicate(timeout=20)
        assert process.returncode == 0, stderr
    run("get", "backpressure", output)
    subprocess.run(["cmp", source, output], check=True)
    sys.exit(0)


if sys.argv[2:3] == ["slow-preparation"]:
    source = ROOT / "first.bin"
    replacement = ROOT / "second.bin"
    server_log = ROOT / "logs" / "server.log"

    def disconnected():
        return server_log.read_text().count("Closing session for client.")

    def await_disconnect(previous):
        deadline = time.monotonic() + 0.8
        while disconnected() <= previous:
            assert time.monotonic() < deadline, "server did not observe the released connection"
            time.sleep(0.01)

    for name in ("slow-preparation", "parent-changed"):
        previous = disconnected()
        put(source, name)
        await_disconnect(previous)
        previous = disconnected()
        journal = ROOT / f"{name}.journal"
        gate = ROOT / f"{name}.gate"
        marker = ROOT / f"{name}.entered"
        env = dict(os.environ, LD_PRELOAD=sys.argv[3],
                   NASFS_TEST_BLOCK_FSYNC=".nasfs-download.",
                   NASFS_TEST_FSYNC_GATE=str(gate), NASFS_TEST_FSYNC_MARKER=str(marker))
        with subprocess.Popen(
            [CLIENT, "put-resume", str(journal), str(source), name],
            env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        ) as process:
            try:
                wait_for_fsync(marker, process)
                await_disconnect(previous)
                if name == "parent-changed":
                    version = put(replacement, name)
                time.sleep(2.2)  # Server ClientTimeout is one second.
            finally:
                gate.touch()
            stdout, stderr = process.communicate(timeout=10)
        output = ROOT / f"{name}.output"
        if name == "parent-changed":
            assert process.returncode == 1 and b"version conflict" in stderr, (stdout, stderr)
            assert resolve(name)[1] == version
            run("get", name, output)
            assert output.read_bytes() == replacement.read_bytes()
        else:
            assert process.returncode == 0, (stdout, stderr)
            run("get", name, output)
            assert output.read_bytes() == source.read_bytes()
    sys.exit(0)


if len(sys.argv) > 2 and sys.argv[2] == "crash-checkpoint":
    journal = ROOT / "crash.checkpoint"
    source = ROOT / "crash-source"
    source.write_bytes(bytes(i % 247 for i in range(4096 * 16 + 11)))

    def await_checkpoint():
        deadline = time.monotonic() + 6
        while True:
            with sqlite3.connect(CATALOG / "catalog.db") as db:
                row = db.execute(
                    "SELECT sequence FROM attempts WHERE name='crash.bin'"
                ).fetchone()
            if row and row[0] >= 2:
                return
            assert time.monotonic() < deadline, row
            time.sleep(0.04)

    interrupt_transfer(CLIENT, ["put-resume", str(journal), str(source), "crash.bin"],
                       PORT, "put", PUT_DATA, signal.SIGKILL,
                       int(os.environ["NASFS_VERSION_TEST_SERVER_PID"]),
                       occurrence=4, on_pause=await_checkpoint, reconnect=True)
    assert not list(ROOT.glob(".nasfs-client.*/.nasfs-download.*"))
    sys.exit(0)


first = ROOT / "first.bin"
first.write_bytes(bytes(i % 251 for i in range(17519)))
second = ROOT / "second.bin"
second.write_bytes(bytes(i % 239 for i in range(29475)))
output = ROOT / "download"

for profile in ("blake2b", "sha256", "blake3"):
    name = f"{profile}.bin"
    digest = put(first, name, NASFS_FILE_HASH=profile)
    object_id, version = resolve(name)
    assert version == digest
    assert (CATALOG / f"v-{digest}").read_bytes()[:8] == b"NASFSV2\0"
    run("get", name, output)
    assert output.read_bytes() == first.read_bytes()
    run("get-version", object_id, digest, 4089, 5028, output)
    assert output.read_bytes() == first.read_bytes()[4089:9117]
    run("get-version", object_id, digest, 17519, 0, output)
    assert not output.read_bytes()

empty = ROOT / "empty"
empty.touch()
put(empty, "empty")
run("get", "empty", output)
assert not output.read_bytes()

name = "versions.bin"
old = put(first, name, NASFS_BLOCK_SIZE="4096")
object_id, version = resolve(name)
assert version == old
new = put(second, name, NASFS_BLOCK_SIZE="16384")
assert resolve(name) == (object_id, new)
for digest, block_size, source in ((new, 16384, second), (old, 4096, first)):
    with (CATALOG / f"v-{digest}").open("rb") as container:
        container.seek(64)
        assert int.from_bytes(container.read(4), "big") == block_size
    run("get-version", object_id, digest, 0, "all", output,
        env=dict(os.environ, NASFS_BLOCK_SIZE="65536"))
    assert output.read_bytes() == source.read_bytes()
wrong = run("get", name, output, expected=1,
            env=dict(os.environ, NASFS_EXPECTED_MANIFEST=old))
assert b"Unexpected file manifest version" in wrong.stderr, wrong.stderr
assert output.read_bytes() == first.read_bytes()

# Deleting the old catalog row does not interrupt an already opened GET.
interrupt_transfer(CLIENT, ["get-version", object_id, old, "0", "all", str(output)],
                   PORT, "get", GET_DATA, None, before_forward=lambda: run("collect"),
                   accepted_codes=(0,))
assert output.read_bytes() == first.read_bytes()
assert not (CATALOG / f"v-{old}").exists()
run("get-version", object_id, old, 0, "all", output, expected=1)

# A transfer paused at GET_DONE keeps the original snapshot of the destination.
original = output.stat()
def update_in_place():
    output.write_bytes(b"x" * original.st_size)
    os.utime(output, ns=(original.st_atime_ns, original.st_mtime_ns))
    assert output.stat().st_ino == original.st_ino

error = interrupt_transfer(CLIENT, ["get", name, str(output)], PORT, "get",
                           GET_DONE, None, before_forward=update_in_place)
assert b"destination changed during transfer" in error, error
assert output.read_bytes() == b"x" * original.st_size

interrupt_transfer(CLIENT, ["get", name, str(output)], PORT, "get", GET_DONE,
                   signal.SIGTERM)
assert output.read_bytes() == b"x" * original.st_size
assert not list(ROOT.glob(".nasfs-client.*/.nasfs-download.*"))

# Both writers resolved the same parent before either PUT_DONE reached NAS.
commit = threading.Barrier(2, timeout=10)
def contender(source):
    return interrupt_transfer(CLIENT, ["put", str(source), str(name)], PORT,
                              "put", PUT_DONE, None,
                              before_forward=commit.wait,
                              accepted_codes=(0, 1))

with ThreadPoolExecutor(max_workers=2) as pool:
    a = pool.submit(contender, first)
    b = pool.submit(contender, second)
    results = [a.result(), b.result()]
assert sum(b"version conflict" in stderr for stderr in results) == 1, results
run("get", name, output)
assert output.read_bytes() in (first.read_bytes(), second.read_bytes())

# A connection can drop after the catalog has committed.
error = interrupt_transfer(CLIENT, ["put", str(first), str(name)], PORT,
                           "get", PUT_RESULT, None)
assert b"PUT outcome unknown" in error, error
run("get", name, output)
assert output.read_bytes() == first.read_bytes()

# A prepared upload can continue from the server's durable prefix. The
# checkpoint binds a per-attempt token, authenticated subject, name and proof.
journal = ROOT / "upload.checkpoint"
resumable = ROOT / "resume-source"
resumable.write_bytes(first.read_bytes() * 8)
resume_name = "resume.bin"
resumable_args = ["put-resume", str(journal), str(resumable), resume_name]

def competing_resume():
    second_writer = run(*resumable_args, expected=1)
    assert b"Upload attempt unavailable" in second_writer.stderr
    wrong_owner = run(*resumable_args, expected=1,
                      env=dict(os.environ, NASFS_AUTH_USER="different-subject"))
    assert b"Upload attempt unavailable" in wrong_owner.stderr

interrupt_transfer(CLIENT, resumable_args, PORT, "put", PUT_DATA, signal.SIGTERM,
                   occurrence=5, on_pause=competing_resume, reconnect=True)
assert journal.stat().st_mode & 0o077 == 0
deadline = time.monotonic() + 5
while True:
    with sqlite3.connect(CATALOG / "catalog.db") as db:
        checkpoint = db.execute(
            "SELECT sequence,result FROM attempts WHERE name=?", (resume_name,)
        ).fetchone()
    if checkpoint and checkpoint[0] > 0:
        break
    assert time.monotonic() < deadline, checkpoint
    time.sleep(0.02)

expected_bytes = resumable.read_bytes()
resumable.unlink()
lost = interrupt_transfer(CLIENT, resumable_args, PORT, "get", PUT_RESULT, None)
assert b"PUT outcome unknown" in lost, lost
committed = resolve(resume_name)
result = run(*resumable_args)
assert committed[1].encode() in result.stdout
assert resolve(resume_name) == committed
run("get", resume_name, output)
assert output.read_bytes() == expected_bytes
run("get", name, output)
assert output.read_bytes() == first.read_bytes()

# Different spellings of a GET journal must not create ciphertext at the
# destination, including when neither spelling has an existing inode.
alias_output = ROOT / "alias-output"
alias_directory = ROOT / "alias-directory"
alias_directory.symlink_to(ROOT, target_is_directory=True)
for path in (str(ROOT) + "/./alias-output", str(alias_directory / "alias-output")):
    failure = run("get-resume", path, *committed, alias_output, expected=1)
    assert b"checkpoint" in failure.stderr, failure.stderr
    assert not alias_output.exists()
alias_output.write_bytes(b"existing destination")
alias_checkpoint = ROOT / "alias-checkpoint"
os.link(alias_output, alias_checkpoint)
failure = run("get-resume", alias_checkpoint, *committed, alias_output, expected=1)
assert b"checkpoint" in failure.stderr, failure.stderr
assert alias_output.read_bytes() == alias_checkpoint.read_bytes() == b"existing destination"

# The client keeps only verified ciphertext in its local GET journal. A
# subsequent invocation verifies the prefix and requests the same version tail.
get_journal = ROOT / "download.checkpoint"
download_args = ["get-resume", str(get_journal), *committed, str(output)]
previous = output.read_bytes()
def await_download_checkpoint():
    deadline = time.monotonic() + 5
    while not get_journal.exists() or get_journal.stat().st_size <= 328:
        assert time.monotonic() < deadline, "GET journal has no verified rows"
        time.sleep(0.02)

interrupt_transfer(CLIENT, download_args, PORT, "get", GET_DATA,
                   signal.SIGTERM, occurrence=5, on_pause=await_download_checkpoint)
assert output.read_bytes() == previous
result = run(*download_args)
assert b"Restored verified download prefix" in result.stdout, result.stdout
assert output.read_bytes() == expected_bytes
run(*download_args)  # the entire version is already in the local journal
assert output.read_bytes() == expected_bytes
run("get", name, output)
assert output.read_bytes() == first.read_bytes()

# A local integrity check failure leaves the previous destination intact.
for position, marker in ((288 + 44, b"hash mismatch"), (288 + 12, b"hash mismatch")):
    digest = put(second, name)
    stored = CATALOG / f"v-{digest}"
    with stored.open("r+b") as stream:
        stream.seek(position)
        value = stream.read(1)
        stream.seek(position)
        stream.write(bytes([value[0] ^ 1]))
    failure = run("get", name, output, expected=1)
    assert marker in failure.stderr, failure.stderr
    assert output.read_bytes() == first.read_bytes()

# ECC is selected by the signed version, independently of GET environment.
ecc_input = ROOT / "ecc-source"
ecc_input.write_bytes(bytes(i % 241 for i in range(4096 * 19 + 33)))
for profile, failure_limit in (("xor-4+1", 1), ("xor-8+1", 1),
                               ("xor-16+1", 1), ("rs-8+2", 2)):
    digest = put(ecc_input, profile, NASFS_ECC=profile)
    object_id, _ = resolve(profile)
    stored = CATALOG / f"v-{digest}"
    run("get", profile, output)
    assert output.read_bytes() == ecc_input.read_bytes()
    with stored.open("r+b") as stream:
        for index in range(failure_limit):
            position = 288 + index * (4096 + 16 + 44) + 44
            stream.seek(position)
            value = stream.read(1)
            stream.seek(position)
            stream.write(bytes([value[0] ^ 1]))
    result = run("get", profile, output)
    assert b"Recovered ciphertext with ECC" in result.stdout, result.stdout
    assert output.read_bytes() == ecc_input.read_bytes()
    run("get-version", object_id, digest, 123, 9000, output)
    assert output.read_bytes() == ecc_input.read_bytes()[123:9123]
    with stored.open("r+b") as stream:
        position = 288 + failure_limit * (4096 + 16 + 44) + 44
        stream.seek(position)
        value = stream.read(1)
        stream.seek(position)
        stream.write(bytes([value[0] ^ 1]))
    failure = run("get", profile, output, expected=1)
    assert b"ECC recovery failed" in failure.stderr, failure.stderr
    assert output.read_bytes() == ecc_input.read_bytes()[123:9123]

assert run("get", "legacy.bin", output, expected=1).stderr
assert (STORAGE / "legacy.bin").read_text() == "legacy data remains in the original directory\n"
legacy_client = os.environ.get("NASFS_LEGACY_CLIENT_BIN")
if legacy_client:
    result = subprocess.run([legacy_client, "get", name, output], capture_output=True,
                            timeout=15)
    assert result.returncode == 1 and b"Unsupported transfer format" in result.stderr, result.stderr
assert not list(CATALOG.glob(".attempt.*"))
print("Signed version PUT, verified range GET, conflict, cleanup and recovery checks passed.")
