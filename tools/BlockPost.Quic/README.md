# BlockPost QUIC helper

The helper transports BlockPost sessions over one reliable, bidirectional QUIC stream per connection. It uses TLS 1.3 and ALPN `blockpost-stream/1`. The managed Gateway authenticates the peer inside that byte stream and decides whether to open the route.

Build with Go 1.26.4 and the versions pinned in `go.mod` and `go.sum`. The helper does not require cgo or a native MsQuic library.

```sh
CGO_ENABLED=0 go build -mod=readonly -trimpath -o BlockPost.Quic .
```

For native FreeBSD i386, set `GOOS=freebsd GOARCH=386` for the same build command. Redistribute the source tree's `licenses/THIRD-PARTY-NOTICES.txt`, `licenses/quic-go/0.65.0/`, and `licenses/Go/1.26.4/` with the helper.

```text
BlockPost.Quic serve <udpHost:port> <absolutePrivateBridgeUnixSocket> <absoluteFullchainPEM> <absolutePrivateKeyPEM>
BlockPost.Quic dial <udpHost:port> <TLS-server-name>
```

`serve` offers the configured certificate and accepts streams only for the configured local Unix socket. Its directory must be accessible only to its owner. The first stdout byte is `0` once the listener is ready. `serve` emits no further stdout bytes.

`dial` verifies the TLS server name against the operating system's trust store. Its first stdout byte is one of the following.

- `0` means TLS succeeded and the stream is open. The remaining bytes on stdin and stdout are the stream payload.
- `1` means the transport was unavailable before TLS succeeded, such as a timeout or an unreachable UDP endpoint.
- `2` means certificate verification, configuration, or the protocol failed. These failures must terminate the attempt.

After readiness, closing stdin sends a QUIC FIN and leaves the receive side usable. EOF on stdout indicates the remote send side closed. Let the helper finish normally after both sides close so final packets can be sent.
