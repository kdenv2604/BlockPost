# BlockPost Gateway TCP protocol

## TLS 1.3 profile

The 4.0.0 native helper uses TLS 1.3 with the sole cipher suite `TLS_AES_256_GCM_SHA384`, the hybrid `SecP384r1MLKEM1024` key exchange (NamedGroup `0x11ED`) and `mldsa87` certificates. Each handshake derives fresh traffic keys. Session resumption, tickets and early data are disabled. The outer QUIC and direct TCP ALPN is `blockpost-inner-stream/3`; the inner ALPN is `blockpost-inner/4`. [TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446.html) · [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) · [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)

WSS uses outer ALPN `http/1.1` and accepts only `GET /blockpost/v1/tunnel` with `Upgrade: websocket`, `Connection: Upgrade`, WebSocket version 13 and the exact `Sec-WebSocket-Protocol: blockpost-inner-stream-v3`. The strict HTTP header parser is limited to 8192 bytes and a 5-second deadline. It removes client `Forwarded` and `X-Forwarded-For` values and inserts the source address observed on the TCP socket. Other requests receive the branded `403` page after TLS succeeds. A local `101 Switching Protocols` response is forwarded only when it selects the exact required subprotocol. The parser accepts only this narrow Upgrade form to avoid adding a general-purpose HTTP dependency.

The transport certificate and its verified chain use ML-DSA-87 public keys and signatures. The name or address in the configured endpoint must match a subject alternative name. An endpoint configured by IP can use a matching self-signed certificate. The inner connection separately authenticates the gateway identity. [Carrier settings](DEPLOY.md#gateway-listeners)

## Authentication and route admission

The inner connection runs over WebSocket binary data using ALPN `blockpost-inner/3`. Both peers prove possession of their ML-DSA-87 private keys through mutual TLS authentication before opening a route. The gateway identity contains the four ASCII bytes `BPI3` followed immediately by the canonical DER SubjectPublicKeyInfo of the ML-DSA-87 public key. `peerIdentity` is the canonical Base64 encoding of those bytes. The fingerprint is `SHA256:` followed by the full uppercase hexadecimal SHA-256 digest of the same bytes. [ML-KEM](https://csrc.nist.gov/pubs/fips/203/final) · [ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)

An outgoing pin binds the identity to the configured destination and route. An incoming pin binds it to the observed source address and requested route. Learning can add a pin on a configured route during an open window. An identity mismatch ends the connection. [Quick start](DEPLOY.md#gateway-learning)

After mutual authentication, the client sends byte `2`, a 16-bit big-endian name length, and the configured route name in UTF-8 (1–128 bytes). The gateway checks the identity's access to that route and answers with byte `2` on success. The two directions then carry raw TCP bytes inside TLS. A TLS `close_notify` ends one direction and leaves the other available for the response.

The transport sequence is QUIC → WSS → TLS/TCP. The next enabled transport is tried when the previous one is unavailable. Every transport uses the same cryptographic policy. Rejection of the TLS handshake, peer identity or route ends the attempt.

## Migration and scope

Upgrade both ends, reissue their transport certificates for ML-DSA-87, run `init pq`, and pin or re-enroll the new identities. The current Gateway rejects earlier wire profiles. [Upgrade procedure](DEPLOY.md#gateway-migration)

Gateways read the TCP payload to forward it to the configured service. Protect the upstream link when it crosses a separate network and keep authentication in the upstream service. [Threat model and vulnerability reporting](../SECURITY.md)

The historical gateway and standalone server protocols are documented in the earlier release. [Gateway 1.2.5 protocol](https://github.com/kdenv2604/BlockPost-Post-Quantum/blob/v1.2.5/docs/protocol.md)
