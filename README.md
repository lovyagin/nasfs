# NASFS

<div align="center"><img src="docs/assets/nasfs-mark.svg" width="96" height="96" alt="NASFS logo"><br><strong>Client-side encryption and file versioning for low-powered NAS devices</strong></div>

<div align="center"><a href="https://github.com/lovyagin/nasfs/actions/workflows/ci.yml"><img src="https://github.com/lovyagin/nasfs/actions/workflows/ci.yml/badge.svg" alt="GitHub Actions CI status"></a></div>

[Try it locally](#quick-start) · [Documentation](#documentation)

NASFS is a network filesystem under active development for low-powered NAS
devices. The current build is for development and testing. An experimental CLI
exercises encrypted uploads and downloads. Filesystem mounting is planned.

## Why NASFS?

On a NAS with a slow or heavily loaded CPU, SSH encryption can limit transfer
speed, especially when SSH negotiates AES and the NAS lacks hardware AES
acceleration. SSHFS makes the NAS decrypt incoming traffic and encrypt outgoing
traffic even when the file contents are already encrypted.

NASFS encrypts and decrypts file contents on the client. The NAS receives,
stores, and serves the ciphertext, while NASFS protects control messages
separately. The goal is higher throughput than SSHFS when the NAS CPU is the
bottleneck.

The [target NAS benchmark](docs/VERSIONED_TRANSFERS.md#замер-на-целевом-nas)
uses OpenSSH SFTP as its transfer baseline and measures throughput and NAS CPU
time per GiB. See the [performance criteria](REFACTOR_PLAN.md#критерий-производительности)
for the target conditions and acceptance metrics.

## Quick start

Use this walkthrough to build NASFS and test a file transfer on your machine.

**Build.** From the repository root, use a C11 toolchain, CMake, Ninja,
pkg-config, and development packages for libuv, liboqs, libsodium, OpenSSL, and
SQLite 3.38 or later.

```sh
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DNASFS_INSTALL_SYSTEMD=OFF
cmake --build build
ctest --test-dir build --output-on-failure
```

For a source archive made with `make dist`, run these commands from the
freshly extracted directory. Use OpenSSL 3 with either build.

```sh
./configure --disable-systemd
make -j4
make check
export NASFS_SERVER_BIN=server/nasfs_server
export NASFS_CLIENT_BIN=client/nasfs_client
```

**Set up a local server.** The [local setup guide](docs/OPERATIONS.md#локальная-настройка)
walks through generating keys, pinning the server identity, and running a
server on `127.0.0.1:5252`. The walkthrough uses `password` login with SPAKE2.
The [key login guide](docs/OPERATIONS.md#вход-по-ключу) covers `publickey` and
`password+key`.

**Transfer a file.** With the server running and the client environment from
the walkthrough set, use these commands with a local file of your choice.

```sh
"${NASFS_CLIENT_BIN:-build/nasfs_client}" put ./local.bin remote.bin
"${NASFS_CLIENT_BIN:-build/nasfs_client}" get remote.bin ./download.bin
cmp ./local.bin ./download.bin
```

## Documentation

- [Operations](docs/OPERATIONS.md) · Build with CMake or Autotools, configure
  a server, use the CLI, and diagnose failures.
- [Protocol](docs/PROTOCOL.md) · Handshake, authentication, and wire messages.
- [Versioned transfers](docs/VERSIONED_TRANSFERS.md) · Storage, ranges,
  checkpoints, error correction, and benchmark methodology.
- [Contributing](CONTRIBUTING.md) · Run checks, build the Doxygen reference,
  and prepare a PR.

- [Code map](docs/ARCHITECTURE.md) · Build targets, entry points, and module boundaries.
- [Transfers and storage](docs/TRANSFERS.md) · Container layout, publication, and recovery.
- [Open review items](docs/AUDIT.md) · Current limits and outstanding checks.
- [Doxygen and Pages](docs/DOXYGEN.md) · Build and preview the versioned documentation.
- [Repository instructions](AGENTS.md) · Sources of truth and verification workflow.
