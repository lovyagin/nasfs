# NASFS

<p align="center">
  <img src="docs/assets/nasfs-mark.svg" width="80" height="80" alt="NASFS logo">
  <a href="https://github.com/lovyagin/nasfs/actions/workflows/ci.yml"><img src="https://github.com/lovyagin/nasfs/actions/workflows/ci.yml/badge.svg" alt="GitHub Actions CI status"></a>
</p>

NASFS is a network storage prototype for encrypted, versioned file transfers
on low-powered NAS devices. The client encrypts files and holds the keys.
The NAS verifies, stores, and serves the ciphertext.

- Upload immutable versions with signed manifests, download a specific version
  or range, and resume interrupted transfers.
- Choose XSalsa20-Poly1305, XChaCha20-Poly1305, or AES-256-GCM for file
  encryption. The client derives its master key with Argon2id and verifies
  file integrity before publishing a download.
- The control channel uses post-quantum KEM and XChaCha20-Poly1305. Login
  supports `password` (SPAKE2), `publickey`, and `password+key`.

The performance goal is to outperform SSHFS on a low-powered NAS by
reducing server-side cryptographic work. The transfer benchmark uses OpenSSH
SFTP as the baseline and tracks throughput and NAS CPU time per GiB.

## Quick start

Install a C11 toolchain, CMake, Ninja, pkg-config, and the development packages
for libuv, liboqs, libsodium, OpenSSL, and SQLite 3.38 or later. Run these
commands to build and test the project.

```sh
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DNASFS_INSTALL_SYSTEMD=OFF
cmake --build build
ctest --test-dir build --output-on-failure
```

Follow the [local setup](docs/OPERATIONS.md#локальная-настройка) to generate the
server and author keys, pin the server identity, and set login and file
credentials. Start the server with `build/nasfs_server /path/to/nasfs.conf`.
Once the server is running and the client environment is ready, try an upload
and download.

```sh
build/nasfs_client put ./local.bin remote.bin
build/nasfs_client get remote.bin ./download.bin
```

## Documentation

| Guide | Covers |
| --- | --- |
| [Operations](docs/OPERATIONS.md) | CMake and Autotools, setup, configuration, CLI, and troubleshooting |
| [Protocol](docs/PROTOCOL.md) | Handshake, authentication, and wire messages |
| [Versioned transfers](docs/VERSIONED_TRANSFERS.md) | Versions, ranges, checkpoints, ECC, and target NAS benchmarks |
| [Contributing](CONTRIBUTING.md) | Local checks, Doxygen build, and commit conventions |
