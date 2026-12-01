# BlockPost

[All languages](../../README.md)

BlockPost links trusted peers over encrypted tunnels and grants access to specific routes. Gateway uses one signed TCP tunnel profile across QUIC, WSS and TLS/TCP. The optional local CONNECT proxy accepts only configured host and port pairs and tries enabled transports in the order **QUIC → WSS → TLS/TCP**. Each accepted tunnel reaches its authorized local TCP service. Regular browser requests see the **BlockPost · 403 Forbidden** page in the browser's preferred light or dark theme.

## Download and deploy

Gateway includes nginx and systemd templates for Linux. It uses the host's ASP.NET Core Runtime 10 and SQLite 3.37 or newer with mutex support. [Gateway 1.2.3 download and SHA‑256](https://github.com/kdenv2604/BlockPost/releases/tag/v1.2.3)

Synchronize both clocks with NTP. The recommended `allowedClockSkewSeconds` value is 60 seconds for a sender clock running ahead. The signed request expiry is enforced separately. Gateway stores private keys in SQLite records encrypted with AES‑256‑GCM and loads the unlock key from a separate system credential.

Gateway passed end-to-end testing on Linux. The QUIC helper was cross-compiled for FreeBSD i386. The deployment guide covers CONNECT and direct transports. BlockPost Server provides local administration and additional exchange modes and has its own setup guide for source builds. [Gateway deployment](../DEPLOY.md) · [Server setup](../SERVER.md)

## Quickly add trusted servers

Gateway can enroll new peers for a limited time. Enrollment is off by default. Configure a separate HTTPS endpoint that requires TLS client certificates from trusted partner gateways, then set `BLOCKPOST_LEARNING_SOCKET=/run/blockpost-gateway/learning.sock`. The regular WSS endpoint uses its own socket.

Define the `gateway` shell function from the [deployment guide](../DEPLOY.md#gateway-learning). It runs commands with the service's configuration and vault credential. The guide also includes the HTTPS setup and a `peer.json` example.

1. Run `gateway learning enable 2h` on the receiving gateway to allow enrollment for two hours. Check the deadline with `gateway learning status`.
2. Run `gateway learning introduce /etc/blockpost-gateway/peer.json` on the sending gateway. Repeat with the gateways reversed to grant access in both directions.
3. Let the window expire or close it with `gateway learning disable`. Previously enrolled gateways keep access to the configured local TCP route.

## Build and license

Run `dotnet build BlockPost.slnx -c Release` with the .NET 10 SDK. Windows source builds also require Go 1.26.4 in `PATH`. BlockPost's own code is under MIT. [License](../../LICENSE) · [Third-party components](../THIRD-PARTY.md)
