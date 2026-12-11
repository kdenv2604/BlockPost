# BlockPost Gateway TCP protocol

## TLS 1.3 profile

The 4.0.0 cryptographic profile is deliberately **double hybrid**. Key establishment combines ML-KEM-1024 with ephemeral P-384 ECDHE through `SecP384r1MLKEM1024`; peer authentication combines ML-DSA-87 mutual TLS with a separate session-bound ECDSA P-384 proof. The native helper statically links the pinned OpenSSL 4.1.1 build. Both outer and inner layers require TLS 1.3 and the sole cipher suite `TLS_AES_256_GCM_SHA384`. Each handshake derives fresh traffic keys. Session resumption, tickets, and early data are disabled. RSA, P-256, and earlier wire versions are rejected. [TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446.html) · [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html#section-7.3) · [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) · [Native build](../tools/blockpost-tls/OPENSSL-SOURCE.md)

The outer ALPN for QUIC and direct TCP is `blockpost-inner-stream/3`. WSS uses outer ALPN `http/1.1` and accepts only `GET /blockpost/v1/tunnel` with `Upgrade: websocket`, `Connection: Upgrade`, WebSocket version 13, and the exact `Sec-WebSocket-Protocol: blockpost-inner-stream-v3`. The HTTP request parser has an 8192-byte header limit and a five-second deadline. It replaces client-supplied forwarding information with the source address observed on the TCP socket. Other requests receive the branded `403` page after successful TLS. A local `101 Switching Protocols` response passes only if it selects the exact subprotocol.

The outer transport certificate and its verified chain use ML-DSA-87 public keys and signatures. The configured name or address must match a subject alternative name. An endpoint configured by IP can use a matching self-signed certificate under the configured trust policy. The separate inner connection authenticates the gateway identity. [Carrier settings](DEPLOY.md#gateway-listeners)

## Identity and root binding

The inner TLS connection runs over WebSocket binary data on all carriers and selects ALPN `blockpost-inner/4`. Each peer proves possession of its ML-DSA-87 key by mutual TLS and its P-384 key by an ECDSA SHA-384 proof bound to the TLS exporter and its protocol role. The ML-DSA-87 key in the identity must match the peer's certificate key for that inner TLS session.

Each gateway keeps independent working pairs and optional roots for incoming and outgoing connections. The initiator presents its outgoing identity. The receiver presents its incoming identity. An outgoing route pins the receiver's incoming identity, and an inbound trust entry checks the initiator's outgoing identity.

- `BPI4` is the four-byte magic followed by two canonical DER SubjectPublicKeyInfo records, each with a two-byte unsigned big-endian length. The 2614-byte ML-DSA-87 record comes first and the 120-byte uncompressed P-384 record comes second, for a total of 2742 bytes.
- `BPR1` is the four-byte magic followed by the 64-byte SLH-DSA-SHAKE-256s root public key. An optional `BPB1` record contains the 48-byte root fingerprint, the 64-bit unsigned big-endian serial, the 64-bit unsigned big-endian expiry in Unix seconds, and the complete operational `BPI4`. A detached SLH-DSA-SHAKE-256s signature covers it using context `BlockPost root binding v1`. A pinned root authorizes an operational identity only with a valid binding for that identity and acceptable expiration, serial, and revocation status.
- The configured `peerIdentity` is the canonical Base64 encoding of a `BPI4` or `BPR1` pin. The fingerprint is `SHA384:` followed by the full uppercase hexadecimal SHA-384 digest of all identity bytes, including the magic.

[ML-DSA](https://csrc.nist.gov/pubs/fips/204/final) · [SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final) · [Deployment and key administration](DEPLOY.md)

## Learning, route admission, and fallback

An outgoing pin binds the identity to the configured destination and route. An incoming pin binds it to the observed source address and requested route. Learning has two phases. Open a source-limited window with `gateway learning enable 2m --from <IP|CIDR>` and use an eligible configured route to collect pending candidates. Close both windows with `gateway learning disable`. Exchange `gateway learning fingerprints` reports through a trusted channel, check full SHA-384 fingerprints and routes with `gateway learning compare peer.json`, then authorize the verified peer with `gateway learning approve SHA384:...`. A pending candidate has no route access. [Quick start](DEPLOY.md#gateway-learning)

After mutual authentication, the client sends an operation byte, a 16-bit big-endian name length, and the configured route name in UTF-8 (1–128 bytes). Operation `2` requests a tunnel. The gateway checks route access and answers with byte `2` on success. Both directions then carry raw TCP application bytes inside TLS, including when QUIC carries the tunnel. A TLS `close_notify` ends one direction and leaves the other available for the response. Operation `3` requests learning. A reply of `3` confirms that the identity is pending. The learning exchange then closes without opening the upstream connection.

The carrier order is QUIC → WSS → TLS/TCP. The next enabled carrier is tried only when the previous one is unavailable. All carriers enforce the same cryptographic policy. Rejection of the TLS handshake, peer identity, or route ends the attempt. [Operator capacity guide](DEPLOY.md#gateway-capacity)

The QUIC carrier advertises a 9-second idle timeout. With that negotiated value, OpenSSL normally sends a QUIC PING after about 4.5 seconds of inactivity. An established relay starts aborting after 8.5 seconds without an authenticated inbound QUIC frame. This leaves 0.5 seconds for local transport cleanup. An application must open a new TCP session after a tunnel breaks.

## Migration and scope

Upgrade both ends, reissue their transport certificates for ML-DSA-87, run `gateway init pq`, and pin or re-enroll the new identities. Gateways read the TCP payload to forward it to the configured service. Protect the upstream link when it crosses a separate network and keep authentication in the upstream service. [Upgrade procedure](DEPLOY.md#gateway-migration) · [Threat model and vulnerability reporting](../SECURITY.md)
