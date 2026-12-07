# BlockPost Gateway TCP protocol

## Gateway TLS 1.3 profile

The public Gateway uses mutual TLS 1.3 over WebSocket binary data on QUIC, WSS, or TLS/TCP. The outer QUIC and direct TCP ALPN is `blockpost-inner-stream/1`. Each inner connection authenticates the peers with ECDSA P-256 CertificateVerify and derives fresh traffic keys with ECDHE. Session resumption and early data are disabled for the inner connection.

The client sends byte `2`, a 16-bit big-endian UTF-8 length, and the configured route name. The gateway admits the verified identity to that route and answers with byte `2`. The two directions then carry raw TCP bytes inside TLS. A TLS close notification ends one direction and leaves the other available for the response.

The client pins the peer SPKI for the configured destination. Local learning can create a pin on an exact route while its window is open. The receiving gateway uses the observed address and route for the incoming pin and applies its local authorization rules. A key mismatch ends the connection. For self-signed IP transports, the outer certificate also requires the IP in SAN. [Quick start](DEPLOY.md#gateway-learning) · [TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446.html)

## Legacy profile in Gateway 1.2.5

The sections below describe `blockpost-tcp-v1` for operating or migrating installations of Gateway 1.2.5. The public Gateway in this branch accepts the TLS 1.3 profile above.

## Transport and framing

| Transport | How it carries the protocol |
| --- | --- |
| WSS | WebSocket Upgrade over HTTPS at `/blockpost/v1/tunnel`. In the Linux deployment example, nginx terminates TLS and forwards the connection over a local Unix socket. |
| QUIC | WebSocket framing over a reliable QUIC stream, with TLS 1.3 and ALPN `blockpost-stream/1`. It still relays TCP byte streams. |
| TLS/TCP | WebSocket framing directly over TLS 1.3 on TCP, with ALPN `blockpost-stream/1`. There is no HTTP Upgrade on this transport. |

The built-in outbound client checks the transport server certificate and the name in the configured endpoint. It tries enabled transports in the order QUIC → WSS → TLS/TCP when an earlier transport is unreachable or times out. Certificate validation and BlockPost authentication failures stop the connection. The inner opening and acknowledgement are ASCII text messages, followed by binary data messages containing one authenticated frame each. [Transport client](../src/BlockPost.Gateway/GatewayOutboundTransport.cs) · [Message pump](../src/BlockPost/Exchange/TunnelPump.cs)

## Opening and acknowledgement

Both handshake messages are compact JWS envelopes. The protected header carries `alg=ES256` and the signer's `kid`. ES256 uses ECDSA P-256 with SHA-256 and a fixed-width 64-byte signature. Key IDs are unpadded base64url encodings of the SHA-256 digest of the DER SubjectPublicKeyInfo. IDs for requests and sessions are 16 random bytes represented as 32 lowercase hexadecimal characters.

1. The initiating peer signs an opening envelope with `profile`, `role`, `recipientKeyId`, `requestId`, `issuedAtUnixSeconds`, `expiresAtUnixSeconds`, and `jwe`. The encrypted JSON contains `route`, `clientToServerKey`, `serverToClientKey`, and `replyKey`. The three keys are distinct random 32-byte values encoded as base64 in JSON. The compact JWE uses `RSA-OAEP-256` with the recipient's RSA-3072 public key to wrap the content encryption key and `A256GCM` to encrypt the content.
2. The receiver uses `kid` to look up a trusted signing public key, then verifies the signature, recipient, time bounds, peer role, blocklist status, and route permissions. The key ID is unverified until the signature check succeeds. Before connecting to the upstream, the receiver reserves the verified signing key ID and request ID in its persistent replay store.
3. After the upstream connects, the receiver signs an acknowledgement with `profile`, `requestId`, `requestDigest`, and `jwe`. The digest is SHA-256 of the entire ASCII opening JWS, encoded as unpadded base64url. The compact reply JWE uses `dir` and `A256GCM` with the opening's reply key. It contains the authorized `route` and a fresh `sessionId`. The initiating peer verifies the signature against the configured gateway signing key and checks that the acknowledgement matches its opening and route before relaying data.

Both JWEs use a 96-bit random IV and a 128-bit authentication tag. The encoded protected JWE header is authenticated as associated data. The receiver enforces expiration and maximum lifetime. The configured clock skew allowance applies to an opening timestamp in the future. [Handshake](../src/BlockPost/Exchange/TunnelProtocol.cs) · [JOSE implementation](../src/BlockPost/Exchange/CompactJose.cs) · [Receiver](../src/BlockPost.Server/GatewayTunnelEndpoint.cs)

## Data frames

Frames use AES-256-GCM. Each direction derives its frame key using HKDF-SHA-256 with its own opening key, the 16-byte session ID as salt, and `blockpost-tcp-v1/frame/client-to-server` or `blockpost-tcp-v1/frame/server-to-client` as the context string.

The frame consists of an 11-byte header, up to 16 KiB of encrypted payload, and a 16-byte authentication tag. The header has version `1`, direction `1` for client to server or `2` for server to client, an unsigned 64-bit big-endian sequence number, and a one-byte final flag (`0` or `1`). Each direction starts at sequence zero and requires consecutive frames. The nonce is four zero bytes followed by the sequence number in big-endian order. The header and the 16-byte session ID form the associated data. A final frame can have an empty payload and closes its direction only. [Frame codec](../src/BlockPost/Exchange/TunnelFrameCodec.cs)

## Trust and limits

Normal tunnel access is decided by BlockPost's peer signature and configured route permissions. Optional enrollment uses a **separate HTTPS endpoint with mutual TLS**. The window is off by default. When an administrator opens it, clients with certificates trusted by that endpoint can introduce keys. Only operators authorized to enroll partners should control the CA. An enrolled peer obtains a route grant through a verified request for an already configured route while the window is open. The gateway saves earlier grants when the window closes. [Enrollment and route configuration](DEPLOY.md#gateway-learning)

Outer TLS certificate validation and the inner signature and encryption checks protect different parts of the connection. Verify peer signing and encryption keys through a trusted channel or enroll them through the separate mTLS endpoint. If an attacker obtains the recipient's RSA private key and a recording of the inner opening envelope, they can recover the session's inner traffic keys. The inner profile alone therefore does not provide forward secrecy against that key compromise. Outer transport protection is separate.

The gateway can read the TCP payload for forwarding to the upstream service. Protect the upstream link when it crosses a separate network, and keep authentication in the upstream service. The protocol does not promise to hide traffic metadata or protect a compromised gateway, client, or upstream. [Vulnerability reporting](../SECURITY.md)
