# BlockPost Gateway Post-Quantum

Post-quantum protection

[![Build & Tests](https://github.com/kdenv2604/BlockPost-Post-Quantum/actions/workflows/build-and-test.yml/badge.svg?branch=main)](https://github.com/kdenv2604/BlockPost-Post-Quantum/actions/workflows/build-and-test.yml)

[All languages](../../README.md)

BlockPost links trusted peers over encrypted tunnels and grants access to specific routes. Gateway uses one mutual TLS 1.3 TCP tunnel profile across QUIC, WSS and TLS/TCP. The optional local CONNECT proxy accepts only configured host and port pairs and tries enabled transports in the order **QUIC → WSS → TLS/TCP**. Each accepted tunnel reaches its authorized local TCP service. After hybrid TLS succeeds, browser requests without a WebSocket upgrade see the **BlockPost · 403 Forbidden** page in the browser's preferred light or dark theme.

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

Gateway includes systemd templates for Linux. It uses the host's ASP.NET Core Runtime 10 and SQLite 3.37 or newer with mutex support. [Gateway 1.3.0 download and SHA‑256](https://github.com/kdenv2604/BlockPost-Post-Quantum/releases)

For a fresh Linux x64 or ARM64 host with systemd, run `sudo sh install.sh` in the repository root. The installer checks the published archive digest and prepares the gateway files, service account, and base configuration. Configure the route, trust, and vault credential before starting the service. [Deployment guide](../DEPLOY.md)

Synchronize both clocks with NTP for certificate expiry checks. Gateway stores private keys in SQLite records encrypted with AES‑256‑GCM and loads the unlock key from a separate system credential.

The native helper implements all three transports and the inner channel on Windows x64 and ARM64, Linux x64 and ARM64, and FreeBSD i386, x64, and ARM64. BlockPost Server has a separate setup guide for source builds. [Gateway deployment](../DEPLOY.md) · [Server setup](../SERVER.md)

## Quickly add trusted servers

Gateway 1.3.0 requires TLS 1.3 with X25519MLKEM768 on QUIC, WSS, direct TCP and the inner channel. ECDSA P‑384/SHA‑384 and ML‑DSA‑65 prove both peer keys. The ML‑DSA proof is bound to the TLS exporter for this session. A single SHA‑256 fingerprint covers the complete `BPI2` public identity. RSA, P‑256, session resumption and 0‑RTT are disabled. Upgrading an existing node requires `init hybrid` and re-enrollment.

Run `gateway learning enable 2m` on both gateways, then connect through an existing route. Close the window with `gateway learning disable`. Exchange `gateway learning fingerprints` reports through a trusted channel and compare them with `gateway learning compare peer.json`. Both ends must use the new protocol.

[Quick start](../DEPLOY.md#gateway-learning) · [Protocol](../protocol.md)

[Move SSH behind BlockPost](../SSH-CUTOVER.md) with a timed firewall trial and automatic rollback.

## Build and license

Build Gateway with `dotnet build src/BlockPost.Gateway/BlockPost.Gateway.csproj -c Release -p:BlockPostGatewayOnly=true` using the .NET 10 SDK. Build the helper with Go 1.26.4 as described in the deployment guide. BlockPost's own code is under MIT. [License](../../LICENSE) · [Third-party components](../THIRD-PARTY.md)

[Threat model and private reporting](../../SECURITY.md) · [TCP tunnel protocol](../protocol.md)
