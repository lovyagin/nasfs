<p align="center">
  <a href="https://github.com/lovyagin/nasfs/actions/workflows/ci.yml"><img src="https://github.com/lovyagin/nasfs/actions/workflows/ci.yml/badge.svg" alt="GitHub Actions CI status"></a>
</p>
# NASFS

<p align="center">
  <img src="docs/assets/nasfs-mark.svg" width="80" height="80" alt="">
</p>

<p align="center">Encrypted, versioned file transfers for low-powered NAS devices</p>

[Build](#build) · [Run](#running) · [Client usage](#client-usage) · [Benchmarks](#end-to-end-benchmark)

NASFS is a network storage prototype. The client encrypts files and holds the
keys. The NAS verifies, stores, and serves the ciphertext.

- **Versioned transfers.** Publish immutable versions with signed manifests,
  download a specific version or byte range, and resume interrupted uploads and downloads.
- **End-to-end file encryption.** Choose XSalsa20-Poly1305, XChaCha20-Poly1305, or
  AES-256-GCM. The client uses Argon2id and verifies file integrity before publishing a download.
- **Post-quantum key exchange.** NASFS uses libuv for TCP, liboqs for key exchange
  and public-key login, and libsodium for the XChaCha20-Poly1305 control channel.
  Login supports a SPAKE2 password, a public-key signature, or both.

**Performance goal.** Outperform SSHFS on a low-powered NAS by reducing
server-side cryptographic work. The comparison tracks throughput and NAS CPU
time per GiB on equivalent workloads. OpenSSH SFTP is the transfer baseline
until NASFS has a filesystem driver.

## Documentation

| Guide | Covers |
| --- | --- |
| [Operations](docs/OPERATIONS.md) | Build, configure, run, and troubleshoot NASFS |
| [Protocol](docs/PROTOCOL.md) | Handshake, authentication, and wire messages |
| [Versioned transfers](docs/VERSIONED_TRANSFERS.md) | Versions, ranges, checkpoints, ECC, and target NAS benchmarks |

## Dependencies

Build dependencies:
- C11 compiler
- `cmake` or GNU autotools
- `pkg-config`
- `libuv`
- `liboqs`
- `libsodium`
- OpenSSL `libcrypto`
- SQLite ≥ 3.38, with development headers and the `sqlite3` module available via `pkg-config`

The server uses SQLite for the persistent version catalog and upload checkpoints.
Encrypted file contents are stored in separate containers on disk.

CI and linting also use:
- `clang-format`
- `clang-tidy`
- `shellcheck`

## Build

### Autotools

Generate build files:

```sh
./autogen.sh
```

Configure and build:

```sh
./configure
make -j"$(nproc)"
```

Useful options:

```sh
./configure --enable-debug
./configure --disable-systemd
./configure --with-systemdsystemunitdir=/lib/systemd/system
```

Run tests:

```sh
make check
```

Install:

```sh
sudo make install
```

### CMake

Configure and build:

```sh
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
```

Useful options:

```sh
-DNASFS_INSTALL_SYSTEMD=OFF
-DNASFS_SYSTEMD_UNIT_DIR=/lib/systemd/system
-DNASFS_ENABLE_SANITIZERS=ON
```

Run tests:

```sh
ctest --test-dir build --output-on-failure
```

Install:

```sh
sudo cmake --install build
```

For staged install verification:

```sh
cmake --install build --prefix "$PWD/install-root"
```

`make distclean` cleans Autotools outputs. The optional `./autoclean.sh`
removes generated source-tree bootstrap files and leaves runtime data and
separate build directories in place.

## Installed layout

Default install targets:
- binaries: `/usr/local/bin`
- config: `/usr/local/etc/nasfs/nasfs.conf`
- runtime directories:
  - `/usr/local/var/run/nasfs`
  - `/usr/local/var/log/nasfs`
- systemd unit: `/usr/local/lib/systemd/system/nasfs.service`

Installed commands:
- `nasfs_server`
- `nasfs_client`
- `nasfsctl`

Default PID file:

```text
/usr/local/var/run/nasfs/nasfs-server.pid
```

## Configuration

The server and client default to TCP port 5252. Set `Port` on the server
and `NASFS_SERVER_PORT` on the client to use another port. The installed
config enables public-key login. Both password methods require a nonempty
`AuthPassword` and a corresponding entry in `AuthMethods`.

The default server config is installed as:

```text
/usr/local/etc/nasfs/nasfs.conf
```

Without arguments, `nasfs_server` reads `nasfs.conf` in the working
directory. Run it from the CMake or Autotools build root, or from the
installed config directory. For a build-tree run, prepare the directories
in the generated config or point them at an existing test workspace. To
start the server from elsewhere, pass the config path explicitly. An
explicit path takes precedence.

Important options:
- `ListenAddr`
- `Port`
- `MaxConn`
- `ClientTimeout`
- `LogFile`
- `LogLevel`
- `DaemonMode`
- `PidFile`
- `StorageDir`
- `KexAlgorithms`
- `CipherAlgorithms`
- `AuthMethods`
- `AuthPassword`
- `AuthorizedKeysFile`
- `PubKeyAuthAlgorithms`

Example configuration enabling all three login methods

```text
ListenAddr 0.0.0.0
Port 5252
LogFile /usr/local/var/log/nasfs/nasfs-server.log
PidFile /usr/local/var/run/nasfs/nasfs-server.pid
KexAlgorithms ML-KEM-512,Kyber512,ML-KEM-768,Kyber768
CipherAlgorithms xchacha20poly1305
AuthMethods password,publickey,password+key
AuthPassword change-me
AuthorizedKeysFile /usr/local/etc/nasfs/authorized_keys
PubKeyAuthAlgorithms ML-DSA-65,ML-DSA-44
```

## Negotiation model

The secure control channel works in an SSH-like way:
- client sends ordered KEX and cipher preference lists
- server intersects them with `KexAlgorithms` and `CipherAlgorithms`
- server selects the first mutually supported suite by client preference order
- server returns the negotiated suite and completes the secure channel setup

At the moment:
- KEX is negotiable
- the control channel supports one cipher, `xchacha20poly1305`
- user authentication method is selectable
- file payload encryption (E2EE) is fully supported and enabled via client-side keys

## Authentication

NASFS does not use `libssh`. Authentication is implemented in the NASFS
control protocol after the post-quantum KEX completes and after the control
channel is encrypted.

| Method | How the client authenticates |
| --- | --- |
| `password` | Proves knowledge of the shared password through SPAKE2 on Ristretto255. |
| `publickey` | Signs a session-bound message using a login key listed in `AuthorizedKeysFile`. |
| `password+key` | Completes SPAKE2 and proves possession of an authorized login key in the same session. The server requires both checks. |

The CLI defaults to `password`. Set `NASFS_AUTH_METHOD=publickey` to
use the installed server configuration. Both password methods use
`NASFS_AUTH_PASSWORD` on the client and `AuthPassword` on the server.
Set `NASFS_AUTH_USER` to the login name. It defaults to `user` and can
be up to 255 bytes for a password method.

After verifying `READY`, the client sends `PAKE_HELLO` and receives
`PAKE_RESPONSE` for either password method. It sends `AUTH` with the
proof and, for `password+key`, the signature. A `publickey` client sends
`AUTH` with its signature immediately after `READY`. File operations
begin after `AUTH_ACK`. [Protocol](docs/PROTOCOL.md).

The signature methods use algorithms from liboqs. The client defaults to
`ML-DSA-65`. Set `NASFS_IDENTITY_FILE` to the private login key and use
`PubKeyAuthAlgorithms` to restrict signature algorithms on the server.
Server identity and file manifests use separate Ed25519 keys.

Generate a client identity and an `authorized_keys` file:

```sh
mkdir -p ~/.nasfs
nasfs_client keygen ~/.nasfs/id_mldsa ~/.nasfs/id_mldsa.pub ML-DSA-65
```

The private key file is written in a NASFS-specific text format and should stay
client-side. Add the public line to the server file named by `AuthorizedKeysFile`.

```text
ML-DSA-65 <hex-encoded-public-key>
```

The following examples configure login. Set the file encryption and author
key variables described in [Client usage](#client-usage) before running them.

Password-only client auth:

```sh
NASFS_AUTH_METHOD=password \
NASFS_AUTH_USER=alice \
NASFS_AUTH_PASSWORD='change-me' \
nasfs_client put ./local.bin remote.bin
```

Public-key client auth:

```sh
NASFS_AUTH_METHOD=publickey \
NASFS_AUTH_USER=alice \
NASFS_AUTH_SIG_ALGORITHM=ML-DSA-65 \
NASFS_IDENTITY_FILE=~/.nasfs/id_mldsa \
nasfs_client get remote.bin ./local.bin
```

Password plus public key:

```sh
NASFS_AUTH_METHOD=password+key \
NASFS_AUTH_USER=alice \
NASFS_AUTH_PASSWORD='change-me' \
NASFS_AUTH_SIG_ALGORITHM=ML-DSA-65 \
NASFS_IDENTITY_FILE=~/.nasfs/id_mldsa \
nasfs_client put ./local.bin remote.bin
```

## Running

### Portable control script

Use `nasfsctl` for start/stop/status management:

```sh
nasfsctl start
nasfsctl stop
nasfsctl restart
nasfsctl status
```

The script uses:
- installed server binary
- installed config file
- PID file under `/usr/local/var/run/nasfs`
- log file under `/usr/local/var/log/nasfs`

### systemd

Both installers create the default storage directory under `<datadir>/nasfs/storage`.
If you change `StorageDir`, create the replacement directory and grant the
server account access before starting NASFS.

The unit embeds installation paths from the build configuration. For a
custom prefix, set it when configuring CMake or Autotools.

If installed with systemd support, run `sudo systemctl edit nasfs` and add
a service drop-in with the paths to your raw Ed25519 key files:

```ini
[Service]
Environment=NASFS_SERVER_SIGNING_SEED=/etc/nasfs/server.seed
Environment=NASFS_AUTHOR_PUBLIC_KEY=/etc/nasfs/author.pub
```

Keep the signing seed readable only by the service account. Configure
`StorageDir` and authentication in the installed `nasfs.conf`. For this unit,
keep `DaemonMode Yes` and match the config's `PidFile` to the unit's `PIDFile`.
The key paths above are examples.

```sh
sudo systemctl daemon-reload
sudo systemctl enable nasfs
sudo systemctl start nasfs
sudo systemctl status nasfs
```

For a new store, the server creates `StorageDir/.nasfs-versions/` for the
SQLite catalog, encrypted containers, and staging files. Keep the store on
a local filesystem with working SQLite file locks. A server holds an exclusive
lock on the store while it runs. [Versioned transfers](docs/VERSIONED_TRANSFERS.md).

### Privileged startup and PUT publication

For `nasfsctl` startup through sudo, provision the two absolute key paths
in the installed `nasfs.conf`:

```text
ServerSigningSeed /etc/nasfs/server.seed
AuthorPublicKey /etc/nasfs/author.pub
```

The configured paths take precedence over the corresponding environment
variables. Automatic sudo startup clears those variables. Administrators
must keep the installed executable, configuration, key files and their
parent directories under trusted ownership and protected from unprivileged
writes. Ordinary server startup still accepts the environment variables
when the paths are absent from the config.

The server checks ownership and permissions when opening the storage directory.
PUT links the completed container into the version store and commits the
current version in SQLite. A concurrent PUT that starts from the same parent
version can fail if another PUT publishes first.

The client and server count each successful socket read toward the idle
timeout, including reads that contain only part of a frame.

## Client usage

Every transfer requires a pinned server key, configured login credentials and
`NASFS_ENCRYPTION_KEY`. The file password must differ from the login
password. Set `NASFS_AUTHOR_SIGNING_SEED` for uploads or
`NASFS_AUTHOR_PUBLIC_KEY` for downloads.

Upload:

```sh
nasfs_client put ./local.bin remote.bin
```

Download:

```sh
nasfs_client get remote.bin ./local.bin
```

Keep a backup of `~/.nasfs/master.salt`. The first upload creates the salt.
`put` and `mput` derive the master key from the file encryption password
with Argon2id. Leave `NASFS_KDF` unset or set it to `argon2id`. Other
selections fail before the client connects.

To download a file, use the encryption password and `master.salt` from its
upload. See the commands for downloading a specific version, requesting a byte
range, and resuming transfers. [Versioned transfers](docs/VERSIONED_TRANSFERS.md).

Override client-side preference lists:

```sh
NASFS_KEX_ALGORITHMS="Kyber512,ML-KEM-512" \
NASFS_CIPHER_ALGORITHMS="xchacha20poly1305" \
NASFS_AUTH_METHOD="password" \
NASFS_AUTH_USER="alice" \
NASFS_AUTH_PASSWORD="change-me" \
nasfs_client put ./local.bin remote.bin
```

## NASLUKS owner slot

New PUTs generate a random file key and wrap it in one NASLUKS owner slot
using XChaCha20-Poly1305. The wrapping key comes from the client master key
and per-file salt. Backup and recovery require the original encryption
password and client `master.salt`. Keep these on the client.
The login password belongs to a separate authentication flow.

Set `NASFS_AUTHOR_SIGNING_SEED` to a private 32-byte Ed25519 seed on the
uploading client. Independently install its raw public key as
`NASFS_AUTHOR_PUBLIC_KEY` on the server and downloading clients. Use a
separate key pair from the server identity. PUT and GET verify the manifest
before publishing. For an exact version, save the 64-digit manifest digest
reported after PUT and use it as `NASFS_EXPECTED_MANIFEST` for a single GET.

## Server identity

The server requires two separate raw Ed25519 files. Set `ServerSigningSeed`
to the absolute path of the server's 32-byte seed, owned by the server account
with mode `0600`, and `AuthorPublicKey` to the absolute path of the trusted
author's 32-byte public key. Each configured path takes precedence over its
environment fallback, `NASFS_SERVER_SIGNING_SEED` or
`NASFS_AUTHOR_PUBLIC_KEY`. Provision both paths in the service configuration
when starting through `nasfsctl` with sudo.

Provision a seed and its matching public key using OpenSSL 3:

```sh
umask 077
openssl genpkey -algorithm ED25519 -out server-key.pem
openssl pkey -in server-key.pem -outform DER | tail -c 32 > server.seed
openssl pkey -in server-key.pem -pubout -outform DER | tail -c 32 > server.pub
```

Keep the PEM private along with the seed. Deliver the raw public key to the
client over an independently trusted channel. For a server at
`192.0.2.10:5252`, install it as
`~/.nasfs/server-192.0.2.10-5252.pub` under the client account. To rotate
the identity, verify the replacement public key independently and atomically
replace the endpoint's pin. The CLI reads the pin on each invocation and
requires a valid signature and key-exchange confirmation before sending login
frames. Update the client and server together when using password login.

The server requires a readable configuration and a writable configured log
file. It rejects a second process using the same PID file. `ClientTimeout`
sets the server's idle session timeout in seconds. Key generation creates
new destination files, so choose unused paths for a replacement key pair.

After an interrupted transfer, reuse the checkpoint with `put-resume` or
`get-resume` if the transfer started with that command. Otherwise start a
fresh transfer. Checkpoint compatibility across the login update depends on
the original method. [Versioned transfers](docs/VERSIONED_TRANSFERS.md#возобновление).

A client process that was forcibly stopped may leave a
`.nasfs-download.*` staging file next to the destination.

If key generation is forcibly stopped between the two publications, the
private key may exist before its corresponding public file. A retry on
those paths preserves the existing private key and fails. To generate a
fresh pair, use two unused paths.

## Testing

The integration tests require Python 3.8 or later.

On Linux with a running systemd user manager, run the optional service test:

```sh
prefix=$(mktemp -d)
cmake -S . -B build-systemd -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX="$prefix" -DCMAKE_INSTALL_LIBDIR=lib \
    -DCMAKE_INSTALL_SYSCONFDIR=etc -DCMAKE_INSTALL_LOCALSTATEDIR=var \
    -DNASFS_INSTALL_SYSTEMD=ON
cmake --build build-systemd
cmake --install build-systemd
NASFS_TEST_INSTALL_PREFIX="$prefix" tests/test_systemd.sh
```

Autotools:

```sh
make check
```

CMake:

```sh
ctest --test-dir build --output-on-failure
```

Test suite contents:
- handshake unit test
- config parser unit test
- auth payload unit test
- file encryption unit test
- PAKE unit test
- ECC unit test (CMake)
- end-to-end `PUT/GET` integration test
- end-to-end file encryption integration test
- service lifecycle integration test

The integration tests validate:
- server startup
- secure control-channel negotiation
- failed authentication rejection
- each login method and rejection when either required factor fails
- byte-for-byte recovery of plaintext after encrypted upload and download
- client-side key derivation (Argon2id)
- encrypted chunk processing and block substitution protection
- zero-knowledge encrypted upload/download integrity

## End-to-end benchmark

Run `tests/benchmark_e2e.sh` with Bash 4 or later and the CMake binaries in
`build/`, or set `NASFS_SERVER_BIN` and `NASFS_CLIENT_BIN`. The script creates
temporary server and author keys, pins its server key, and compares downloaded
bytes with the input. Each NASFS timing includes Argon2id master-key
derivation, connection setup, SPAKE2 login, and transfer. The optional SFTP
comparison requires a trusted SSH host key and working batch authentication.
The script measures elapsed time and throughput. Acceptance also requires
measuring NAS CPU time on the target hardware under equivalent workloads.

## Linting and CI

GitHub Actions currently runs:
- `clang-format`
- `clang-tidy`
- `shellcheck`
- autotools build/test/install checks
- CMake build/test/install checks
- sanitizer build with ASan/UBSan

Typical local lint commands:

```sh
git ls-files '*.c' '*.h' ':!vendor/blake3/**' | xargs clang-format --dry-run --Werror
shellcheck autogen.sh autoclean.sh tests/test_end_to_end.sh
cmake -S . -B build-lint -G Ninja -DCMAKE_BUILD_TYPE=Release -DNASFS_INSTALL_SYSTEMD=OFF
git ls-files '*.c' ':!vendor/blake3/**' | xargs clang-tidy -p build-lint --quiet --warnings-as-errors='*'
```
