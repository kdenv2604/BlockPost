# BlockPost Gateway Post-Quantum

Post-quantum protection

[![Build & Tests](https://github.com/kdenv2604/BlockPost-Post-Quantum/actions/workflows/build-and-test.yml/badge.svg?branch=main)](https://github.com/kdenv2604/BlockPost-Post-Quantum/actions/workflows/build-and-test.yml)

[All languages](../../README.md)

BlockPost links trusted peers over encrypted tunnels and grants access to specific routes. Gateway uses one mutual TLS 1.3 TCP tunnel profile across QUIC, WSS and TLS/TCP. The optional local CONNECT proxy accepts only configured host and port pairs and tries enabled transports in the order **QUIC → WSS → TLS/TCP**. Each accepted tunnel reaches its authorized local TCP service. Browsers that support ML-KEM-1024 and ML-DSA-87 in TLS and trust the certificate receive the **BlockPost · 403 Forbidden** page for requests without a WebSocket upgrade.

The 4.0.0 WSS profile accepts only `GET /blockpost/v1/tunnel` with an HTTP/1.1 WebSocket upgrade and the exact `Sec-WebSocket-Protocol: blockpost-inner-stream-v3`. Other requests receive the branded 403 page after TLS succeeds.

```text
Application → local CONNECT → QUIC / WSS / TLS/TCP → remote Gateway → local TCP service
```

## Try it with Docker

From the repository root, start two gateways on an internal Docker network and request the private demo service.

```sh
docker compose up --build --wait --wait-timeout 90
docker compose exec -T gateway-a /demo/check.sh
```

The expected response is `BlockPost demo OK`. The demo generates its own temporary keys. [How to run and clean up the demo](../../demo/README.md)

## Download and deploy

Gateway includes systemd templates for Linux. It uses the host's ASP.NET Core Runtime 10 and SQLite 3.37 or newer with mutex support. [Gateway releases and SHA‑256](https://github.com/kdenv2604/BlockPost-Post-Quantum/releases)

**3.4.0 Unified** uses the same post-quantum tunnel profile as Gateway 1.4.0 and adds automatic gateway key rotation. Both managed DLLs in the distribution are obfuscated. Each of the seven platforms has a separate archive. [Download 3.4.0 Unified](https://github.com/kdenv2604/BlockPost-Post-Quantum/releases/tag/v3.4.0-unified)

For a fresh Linux x64 or ARM64 host with systemd, run `sudo sh install.sh` in the repository root. The installer checks the published archive digest and prepares the gateway files, service account, and base configuration. Configure the route, trust, and vault credential before starting the service. [Deployment guide](../DEPLOY.md)

Synchronize both clocks with NTP for certificate expiry checks. Gateway stores private keys in SQLite records encrypted with AES‑256‑GCM and loads the unlock key from a separate system credential.

The native helper implements all three transports and the inner channel on Windows x64 and ARM64, Linux x64 and ARM64, and FreeBSD i386, x64, and ARM64. [Gateway deployment](../DEPLOY.md)

## Quickly add trusted servers

Gateway 1.4.0 requires TLS 1.3 with ML-KEM-1024 and ML-DSA-87 on QUIC, WSS, direct TCP and the inner channel. Gateways mutually authenticate with ML-DSA-87 certificates. A SHA‑256 fingerprint covers the complete `BPI3` identity, which carries the public key in DER SPKI. Session resumption and 0‑RTT are disabled. To migrate, reissue transport certificates, run `init pq`, and enroll the gateways again.

Third-party libraries may support classical public-key algorithms. The BlockPost tunnel in the finished build uses only ML-KEM-1024 for key exchange and ML-DSA-87 for signatures.

Run `gateway learning enable 2m` on both gateways, then connect through an existing route. Close the window with `gateway learning disable`. Exchange `gateway learning fingerprints` reports through a trusted channel and compare them with `gateway learning compare peer.json`. Both ends must use the new protocol.

[Quick start](../DEPLOY.md#gateway-learning) · [Protocol](../protocol.md)

[Move SSH behind BlockPost](../SSH-CUTOVER.md) with a timed firewall trial and automatic rollback.

## Build and license

Build Gateway with `dotnet build src/BlockPost.Gateway/BlockPost.Gateway.csproj -c Release -p:BlockPostGatewayOnly=true` using the .NET 10 SDK. Build the helper with Go 1.27.4 as described in the deployment guide. BlockPost's own code is under MIT. [License](../../LICENSE) · [Third-party components](../THIRD-PARTY.md)

[Threat model and private reporting](../../SECURITY.md) · [TCP tunnel protocol](../protocol.md)
