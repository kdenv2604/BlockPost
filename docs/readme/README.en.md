# BlockPost Quantum-Safe Gateway

Post-quantum protection

[All languages](../../README.md#languages)

BlockPost is an open source gateway for quickly tunneling existing TCP services between trusted peers. The optional local CONNECT proxy accepts configured host and port pairs. Each carrier forwards application data as a TCP stream to an authorized service. Gateway tries enabled carriers in the order **QUIC → WSS → TLS/TCP**, moving on only when a carrier is unavailable. A failed TLS, identity, or route check ends the attempt.

```text
Application → local CONNECT → QUIC / WSS / TLS/TCP → remote Gateway → authorized TCP service
```

## 4.0.0 protocol

The 4.0.0 profile is deliberately **double hybrid**: key establishment combines ML-KEM-1024 with ephemeral P-384 ECDHE in `SecP384r1MLKEM1024`, while peer authentication requires both ML-DSA-87 mutual TLS and a separate session-bound ECDSA P-384 proof. Outer and inner connections use TLS 1.3 and the sole cipher suite `TLS_AES_256_GCM_SHA384`. Each handshake derives fresh traffic keys. Session resumption, tickets, and 0-RTT are disabled. The profile rejects RSA, P-256, and earlier wire versions.

| Connection segment | ALPN |
| --- | --- |
| Outer QUIC and direct TLS/TCP | `blockpost-inner-stream/3` |
| Outer WSS | `http/1.1` |
| Inner TLS for all transports | `blockpost-inner/4` |

WSS accepts only `GET /blockpost/v1/tunnel` with an HTTP/1.1 WebSocket upgrade and the exact `Sec-WebSocket-Protocol: blockpost-inner-stream-v3` header. Other requests receive the **BlockPost · 403 Forbidden** page after a successful TLS handshake.

The `BPI4` identity combines an ML-DSA-87 key proven in mutual TLS with a separate P-384 ECDSA key that signs a proof bound to the session. For key rotation, peers can pin the SLH-DSA-SHAKE-256s root `BPR1`. Its signed binding links the root to the current `BPI4` for a limited time. The `SHA384:` fingerprint covers the complete identity. Third-party libraries may support other algorithms. The Gateway handshake and identity checks enforce this profile. [Protocol](../protocol.md)

Incoming and outgoing connections use independent identities and rotation roots. Pinning, rotation and revocation apply to the identity of the selected direction.

## Add trusted gateways

Learning uses existing routes and requires approval before application traffic can pass. Use `allowLearning` on the intended outbound route and the `gateway` function from the deployment guide.

1. On both gateways, open a window with `gateway learning enable 2m --from <IP|CIDR>`, using the expected peer source address or network.
2. Request the existing route. The first request adds a candidate to `gateway learning pending`. Close both windows with `gateway learning disable`.
3. Exchange `gateway learning fingerprints` reports over a trusted channel. Check the full SHA-384 fingerprints and routes with `gateway learning compare peer.json`.
4. Run `gateway learning approve SHA384:...` on each side with the verified peer fingerprint, then repeat the request.

To migrate to 4.0.0, update both peers, reissue their transport certificates, run `gateway init pq`, and pin or re-enroll the verified identities. [Quick start](../DEPLOY.md#gateway-learning) · [Migration](../DEPLOY.md#gateway-migration)

## Build and deploy

Choose the signed archive for your OS and architecture from [release 4.0.0](https://github.com/kdenv2604/BlockPost-Quantum-Safe-Gateway/releases/tag/v4.0.0). Before extracting it, use the trusted release keys to verify both signatures on `SHA384SUMS` (ML-DSA-87 and SLH-DSA-SHAKE-256s), then check the archive’s SHA-384 digest.

Gateway requires the .NET and ASP.NET Core runtimes, version 10.0.16 or later, and SQLite 3.54.1 or later with mutex support. The archive includes the native `BlockPost.Quic` helper for its architecture.

- **Windows x64/ARM64.** Install both runtimes and SQLite separately. [Installation](../WINDOWS.md)
- **Linux x64/ARM64.** Requires glibc 2.34 or later. Before running `sudo sh install.sh 4.0.0`, install both runtimes, SQLite, systemd and OpenSSL 3.5 or later. Run the script from a trusted checkout. [Installation](../DEPLOY.md)
- **macOS.** Install both runtimes and SQLite separately. The corrected 4.0.0 archives support macOS 15 and later. Use x64 on Intel Macs and ARM64 on Apple Silicon. [Installation](../MACOS.md)
- **FreeBSD.** Use the installer from a trusted checkout of the release (FreeBSD 14.5 i386 or 15.1 x64/ARM64). It verifies the archive, downloads the verified 10.0.16 runtimes and installs the bundled SQLite 3.55.0. On ARM64, keep the system TCP send buffer size. [Installation](https://github.com/kdenv2604/BlockPost-Quantum-Safe-Gateway/blob/366ddc1f9d1f34e24192d36b39a933f5b31a4312/docs/FREEBSD.md)

Use the [Docker Compose demo](https://github.com/kdenv2604/BlockPost-Quantum-Safe-Gateway/blob/13b5177bf7dd34804c9f4bd33c2f5a4bb88c5f27/demo/README.md) for an automated local check between two test gateways. For the first connection between production gateways, compare and approve their fingerprints over a trusted channel as described above.

Build Gateway with .NET SDK 10.0.405 or newer and `dotnet publish src/BlockPost.Gateway/BlockPost.Gateway.csproj -c Release -p:BlockPostGatewayOnly=true -p:Version=4.0.0 -o ./app`. The native helper statically links the pinned OpenSSL 4.1.1 build. Gateway stores private keys in SQLite records encrypted with AES-256-GCM and uses a separate unlock key. [Build the native helper](../../tools/blockpost-tls/OPENSSL-SOURCE.md)

[Deployment guide](../DEPLOY.md) · [Configure up to 64 concurrent tunnels](../DEPLOY.md#gateway-capacity) · [Move SSH behind BlockPost](../SSH-CUTOVER.md)

## License

BlockPost's own code is under MIT. [License](../../LICENSE) · [Third-party components](../THIRD-PARTY.md) · [Threat model and private reporting](../../SECURITY.md)
