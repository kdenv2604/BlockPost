# BlockPost

[![Build & Tests](https://github.com/kdenv2604/BlockPost/actions/workflows/build-and-test.yml/badge.svg?branch=main)](https://github.com/kdenv2604/BlockPost/actions/workflows/build-and-test.yml)

[All languages](../../README.md)

BlockPost links trusted peers over encrypted tunnels and grants access to specific routes. Gateway uses one mutual TLS 1.3 TCP tunnel profile across QUIC, WSS and TLS/TCP. The optional local CONNECT proxy accepts only configured host and port pairs and tries enabled transports in the order **QUIC → WSS → TLS/TCP**. Each accepted tunnel reaches its authorized local TCP service. Regular browser requests see the **BlockPost · 403 Forbidden** page in the browser's preferred light or dark theme.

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

Gateway includes nginx and systemd templates for Linux. It uses the host's ASP.NET Core Runtime 10 and SQLite 3.37 or newer with mutex support. [Gateway 1.3.0 download and SHA‑256](https://github.com/kdenv2604/BlockPost/releases)

For a fresh Linux x64 or ARM64 host with systemd, run `sudo sh install.sh` in the repository root. The installer checks the published archive digest and prepares the gateway files, service account, and base configuration. Configure the route, trust, and vault credential before starting the service. [Deployment guide](../DEPLOY.md)

Synchronize both clocks with NTP. Gateway stores private keys in SQLite records encrypted with AES‑256‑GCM and loads the unlock key from a separate system credential.

Gateway passed end-to-end testing on Linux. The QUIC helper was cross-compiled for FreeBSD i386. The deployment guide covers CONNECT and direct transports. BlockPost Server provides local administration and additional exchange modes and has its own setup guide for source builds. [Gateway deployment](../DEPLOY.md) · [Server setup](../SERVER.md)

## Quickly add trusted servers

Gateway 1.3.0 uses mutual TLS 1.3 on QUIC, WSS, and TLS/TCP. The ECDSA P-256 keys sign the handshake, while fresh ECDHE produces a secret for the traffic keys. The protected stream disables RSA, resumption, and 0-RTT.

Run `gateway learning enable 2m` on both gateways, then connect through an existing route. Close the window with `gateway learning disable`. Exchange `gateway learning fingerprints` reports through a trusted channel and compare them with `gateway learning compare peer.json`. Both ends must use the new protocol.

[Quick start](../DEPLOY.md#gateway-learning) · [Protocol](../protocol.md)

[Move SSH behind BlockPost](../SSH-CUTOVER.md) with a timed firewall trial and automatic rollback.

## Build and license

Run `dotnet build BlockPost.slnx -c Release` with the .NET 10 SDK. Windows source builds also require Go 1.26.4 in `PATH`. BlockPost's own code is under MIT. [License](../../LICENSE) · [Third-party components](../THIRD-PARTY.md)

[Threat model and private reporting](../../SECURITY.md) · [TCP tunnel protocol](../protocol.md)
