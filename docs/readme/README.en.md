# BlockPost Quantum-Safe Gateway

Post-quantum protection

[All languages](../../README.md#languages)

BlockPost is an open source gateway for quickly tunneling existing TCP services between trusted peers. The optional local CONNECT proxy accepts configured host and port pairs. Each carrier forwards application data as a TCP stream to an authorized service. Gateway tries enabled carriers in the order **QUIC → WSS → TLS/TCP**, moving on only when a carrier is unavailable. A failed TLS, identity, or route check ends the attempt.

```text
Application → local CONNECT → QUIC / WSS / TLS/TCP → remote Gateway → authorized TCP service
```

## 4.0.0 protocol

The 4.0.0 profile is deliberately **double hybrid**: key establishment combines ML-KEM-1024 with ephemeral P-384 ECDHE in `SecP384r1MLKEM1024`, while peer authentication requires both ML-DSA-87 mutual TLS and a separate session-bound ECDSA P-384 proof. Outer and inner connections use TLS 1.3 and the sole cipher suite `TLS_AES_256_GCM_SHA384`. Each handshake derives fresh traffic keys. Session resumption, tickets, and 0-RTT are disabled. The profile rejects RSA, P-256, and earlier wire versions.

QUIC and direct TLS/TCP use outer ALPN `blockpost-inner-stream/3`. WSS uses outer ALPN `http/1.1` and accepts `GET /blockpost/v1/tunnel` with an HTTP/1.1 WebSocket upgrade and the exact `Sec-WebSocket-Protocol: blockpost-inner-stream-v3`. Other requests receive the **BlockPost · 403 Forbidden** page after successful TLS. The inner ALPN is `blockpost-inner/4` on all carriers.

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

[Release 4.0.0](https://github.com/kdenv2604/BlockPost-Quantum-Safe-Gateway/releases/tag/v4.0.0) provides packages for Windows, Linux and macOS on x64 and ARM64, plus FreeBSD i386, x64, and ARM64. [FreeBSD installation](https://github.com/kdenv2604/BlockPost-Quantum-Safe-Gateway/blob/be489269f66d23578f99d2e29ff52b0389d279b3/docs/FREEBSD.md). Gateway requires .NET and ASP.NET Core Runtime 10.0.16 or newer, SQLite 3.54.1 or newer with mutex support, and the native helper for the host architecture.

On FreeBSD, run `uname -m` (`i386` → `i386`, `amd64` → `x64`, `arm64` → `arm64`) and use the matching package with the release installer (`install-freebsd.sh`). On ARM64, keep the system TCP send buffer. The FreeBSD 15.1 ARM64 test used the system default of 49,032 bytes. [.NET and ASP.NET Core 10.0.16 runtimes](https://github.com/kdenv2604/runtime/releases/tag/freebsd-v10.0.16)

Build Gateway with .NET SDK 10.0.405 or newer and `dotnet build src/BlockPost.Gateway/BlockPost.Gateway.csproj -c Release -p:BlockPostGatewayOnly=true`. The native helper statically links the pinned OpenSSL 4.1.1 build. Gateway stores private keys in SQLite records encrypted with AES-256-GCM and uses a separate unlock key. [Build the native helper](../../tools/blockpost-tls/OPENSSL-SOURCE.md)

[Deployment guide](../DEPLOY.md) · [Configure up to 64 concurrent tunnels](../DEPLOY.md#gateway-capacity) · [Move SSH behind BlockPost](../SSH-CUTOVER.md)

## License

BlockPost's own code is under MIT. [License](../../LICENSE) · [Third-party components](../THIRD-PARTY.md) · [Threat model and private reporting](../../SECURITY.md)
