# NASFS

<div align="center"><img src="docs/assets/nasfs-mark.svg" width="96" height="96" alt="NASFS logo"><br><strong>Encrypted, versioned file transfers for low-powered NAS devices</strong></div>

<div align="center"><a href="https://github.com/lovyagin/nasfs/actions/workflows/ci.yml"><img src="https://github.com/lovyagin/nasfs/actions/workflows/ci.yml/badge.svg" alt="GitHub Actions CI status"></a></div>

[Quick start](#quick-start) · [Documentation](#documentation)

NASFS is a network storage prototype. Your client holds the file keys and
encrypts data before sending it. The NAS verifies, stores, and serves the
ciphertext. Uploads create immutable versions with signed manifests. Downloads
can target a specific version or byte range, and interrupted transfers can
resume from checkpoints.

## Why NASFS?

Cryptography on a low-powered NAS can limit transfer speed. NASFS moves file
encryption and decryption to the client, with the goal of outperforming SSHFS.
The [target NAS benchmark](docs/VERSIONED_TRANSFERS.md#замер-на-целевом-nas)
uses OpenSSH SFTP as its transfer baseline and measures throughput and NAS CPU
time per GiB.

## Quick start

**Build.** From the repository root, use a C11 toolchain, CMake, Ninja,
pkg-config, and development packages for libuv, liboqs, libsodium, OpenSSL, and
SQLite 3.38 or later.

```sh
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DNASFS_INSTALL_SYSTEMD=OFF
cmake --build build
ctest --test-dir build --output-on-failure
```

**Set up a local server.** The [local setup guide](docs/OPERATIONS.md#локальная-настройка)
walks through generating keys, pinning the server identity, and running a
server on `127.0.0.1:5252`. The walkthrough uses `password` login with SPAKE2.
The [key login guide](docs/OPERATIONS.md#вход-по-ключу) covers `publickey` and
`password+key`.

**Transfer a file.** With the server running and the client environment from
the walkthrough set, use these commands with a local file of your choice.

```sh
build/nasfs_client put ./local.bin remote.bin
build/nasfs_client get remote.bin ./download.bin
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
