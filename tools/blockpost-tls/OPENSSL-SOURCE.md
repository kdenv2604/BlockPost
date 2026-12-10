# OpenSSL for the BlockPost native helper

The source lock pins OpenSSL 4.1.1. Download the source archive, its detached
signature and the upstream public key bundle using the URLs in
[`openssl-source.json`](openssl-source.json).

The verifier checks both the archive SHA-256 and the signature. The expected
primary OpenPGP fingerprint is `B146647E45A7B33947AB226B2A2C87D161692D40`.
The 4.1.1 release was signed with subkey
`C46ED3F2CBEFDA1FDAADA44264ED7B1DCCE71CB2`. The verification uses an isolated
GnuPG home and accepts the matching primary key or its signing subkey.
[OpenSSL downloads and signing keys](https://openssl-library.org/source/)

Use Python 3.12+, GnuPG, Perl, a C compiler, CMake 3.25+ and make. Use an MSVC
developer prompt with nmake on Windows. The OpenSSL build disables shared
libraries, dynamic provider loading, the legacy provider, DTLS, compression
and TLS versions below 1.3. It installs to the selected build tree.
[OpenSSL build instructions](https://github.com/openssl/openssl/blob/openssl-4.1.1/INSTALL.md)

```sh
python3 tools/blockpost-tls/build-openssl.py \
  --archive openssl-4.1.1.tar.gz \
  --signature openssl-4.1.1.tar.gz.asc \
  --public-keys pubkeys.asc \
  --target linux-x86_64 --work-dir /tmp/blockpost-openssl-4.1.1
cmake -S tools/blockpost-tls -B /tmp/blockpost-tls-build \
  -DCMAKE_BUILD_TYPE=Release \
  -DBLOCKPOST_OPENSSL_PREFIX=/tmp/blockpost-openssl-4.1.1/install
cmake --build /tmp/blockpost-tls-build --config Release
ctest --test-dir /tmp/blockpost-tls-build -C Release --output-on-failure
```

| Target | OpenSSL Configure target |
|---|---|
| Linux x64 | `linux-x86_64` |
| Linux ARM64 | `linux-aarch64` |
| FreeBSD x64 | `BSD-x86_64` |
| FreeBSD ARM64 | `BSD-aarch64` |
| FreeBSD i386 | `BSD-x86-elf` |
| macOS x64 | `darwin64-x86_64-cc` |
| macOS ARM64 | `darwin64-arm64-cc` |
| Windows x64 | `VC-WIN64A` |
| Windows ARM64 | `VC-WIN64-ARM` |

M0 exposes `BlockPost.Quic --version` as a build probe. It reports the source
revision, linked OpenSSL version and target profile. CTest checks the build
identity, dynamic imports and forbidden API patterns. Test the resulting
executable on its target platform.

The target 4.0.0 WSS carrier uses HTTP/1.1 with the exact WebSocket subprotocol
`blockpost-inner-stream-v3`. Its inner TLS accepts only `blockpost-inner/4`.
The 4.0.0 profile requires both peers to upgrade.

The helper initializes OpenSSL with `OPENSSL_INIT_NO_LOAD_CONFIG`. It
disables core dumps and process tracing on supported Unix targets. On Windows,
`SEM_NOGPFAULTERRORBOX` suppresses Windows Error Reporting for the process.
Apply local Windows dump-collection policy where the service runs.
