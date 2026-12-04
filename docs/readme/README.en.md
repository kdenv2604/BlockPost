# BlockPost

[![Build & Tests](https://github.com/kdenv2604/BlockPost/actions/workflows/build-and-test.yml/badge.svg?branch=main)](https://github.com/kdenv2604/BlockPost/actions/workflows/build-and-test.yml)

[All languages](../../README.md)

BlockPost links trusted peers over encrypted tunnels and grants access to specific routes. Gateway uses one signed TCP tunnel profile across QUIC, WSS and TLS/TCP. The optional local CONNECT proxy accepts only configured host and port pairs and tries enabled transports in the order **QUIC → WSS → TLS/TCP**. Each accepted tunnel reaches its authorized local TCP service. Regular browser requests see the **BlockPost · 403 Forbidden** page in the browser's preferred light or dark theme.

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

Gateway includes nginx and systemd templates for Linux. It uses the host's ASP.NET Core Runtime 10 and SQLite 3.37 or newer with mutex support. [Gateway 1.2.5 download and SHA‑256](https://github.com/kdenv2604/BlockPost/releases/tag/v1.2.5)

For a fresh Linux x64 or ARM64 host with systemd, run `sudo sh install.sh` in the repository root. The installer checks the published archive digest and prepares the gateway files, service account, and base configuration. Configure the route, trust, and vault credential before starting the service. [Deployment guide](../DEPLOY.md)

Synchronize both clocks with NTP. The recommended `allowedClockSkewSeconds` value is 60 seconds for a sender clock running ahead. The signed request expiry is enforced separately. Gateway stores private keys in SQLite records encrypted with AES‑256‑GCM and loads the unlock key from a separate system credential.

Gateway passed end-to-end testing on Linux. The QUIC helper was cross-compiled for FreeBSD i386. The deployment guide covers CONNECT and direct transports. BlockPost Server provides local administration and additional exchange modes and has its own setup guide for source builds. [Gateway deployment](../DEPLOY.md) · [Server setup](../SERVER.md)

## Quickly add trusted servers

Gateway can enroll new peers for a limited time. Enrollment is off by default. Configure a separate HTTPS endpoint that requires TLS client certificates from trusted partner gateways, then set `BLOCKPOST_LEARNING_SOCKET=/run/blockpost-gateway/learning.sock`. The regular WSS endpoint uses its own socket.

Define the `gateway` shell function from the [deployment guide](../DEPLOY.md#gateway-learning). It runs commands with the service's configuration and vault credential. The guide also includes the HTTPS setup and a `peer.json` example.

1. Run `gateway learning enable 2h` on the receiving gateway to allow enrollment for two hours. Check the deadline with `gateway learning status`.
2. Run `gateway learning introduce /etc/blockpost-gateway/peer.json` on the sending gateway. Repeat with the gateways reversed to grant access in both directions.
3. Let the window expire or close it with `gateway learning disable`. Previously enrolled gateways keep access to the configured local TCP route.

[Move SSH behind BlockPost](../SSH-CUTOVER.md) with a timed firewall trial and automatic rollback.

## Build and license

Run `dotnet build BlockPost.slnx -c Release` with the .NET 10 SDK. Windows source builds also require Go 1.26.4 in `PATH`. BlockPost's own code is under MIT. [License](../../LICENSE) · [Third-party components](../THIRD-PARTY.md)

[Threat model and private reporting](../../SECURITY.md) · [TCP tunnel protocol](../protocol.md)
