# BlockPost QUIC helper

> **Legacy helper:** this Go implementation and its ECDSA transport-certificate instructions are retained for older Gateway releases. They are not the 4.0.0 transport implementation. Gateway 4.0.0 uses the native OpenSSL helper documented in [`tools/blockpost-tls/OPENSSL-SOURCE.md`](../blockpost-tls/OPENSSL-SOURCE.md) and its double-hybrid TLS profile. Do not use this legacy helper to build or deploy a 4.0.0 Gateway.

The helper transports BlockPost sessions over one reliable, bidirectional QUIC stream per connection. It uses TLS 1.3 and ALPN `blockpost-inner-stream/1`. Transport certificates and their validated chain use ECDSA. The managed Gateway separately authenticates the peer inside that byte stream and decides whether to open the route.

Build with Go 1.26.4 and the versions pinned in `go.mod` and `go.sum`. The helper does not require cgo or a native MsQuic library.

```sh
CGO_ENABLED=0 go build -mod=readonly -trimpath -o BlockPost.Quic .
```

For native FreeBSD i386, set `GOOS=freebsd GOARCH=386` for the same build command. Redistribute the source tree's `licenses/THIRD-PARTY-NOTICES.txt`, `licenses/quic-go/0.65.0/`, and `licenses/Go/1.26.4/` with the helper.

```text
BlockPost.Quic serve-inner <udpHost:port> <absolutePrivateBridgeUnixSocket> <absoluteFullchainPEM> <absolutePrivateKeyPEM>
BlockPost.Quic dial-inner <udpHost:port> <TLS-server-name>
```

`serve-inner` offers the configured ECDSA certificate and accepts streams only for the configured local Unix socket. Its directory must be accessible only to its owner. The first stdout byte is `0` once the listener is ready. The helper also sends the observed QUIC peer IP to the Gateway over the protected local socket.

`dial-inner` verifies the TLS server name and either the trusted ECDSA chain or a matching self-signed ECDSA certificate. The protected tunnel always authenticates the peer independently. The first stdout byte is one of the following.

- `0` means TLS succeeded and the stream is open. The remaining bytes on stdin and stdout are the stream payload.
- `1` means the transport was unavailable before TLS succeeded, such as a timeout or an unreachable UDP endpoint.
- `2` means certificate verification, configuration, or the protocol failed. These failures must terminate the attempt.

After readiness, closing stdin sends a QUIC FIN and leaves the receive side usable. EOF on stdout indicates the remote send side closed. Let the helper finish normally after both sides close so final packets can be sent.
