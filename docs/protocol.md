# BlockPost Gateway TCP protocol

## TLS 1.3 profile

The current Gateway source uses ML-KEM-1024 (NamedGroup `0x0202`) as the sole key exchange on every outer transport and the inner connection. Each TLS 1.3 handshake derives fresh symmetric traffic keys. Both layers disable session resumption and early data. The outer QUIC and direct TCP ALPN is `blockpost-inner-stream/2`. WSS uses HTTP/1.1 WebSocket Upgrade on `/blockpost/v1/tunnel`. After a successful TLS handshake, the WSS listener returns the branded `403` page to requests without a WebSocket upgrade. [TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446.html) · [NamedGroup registry](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-8)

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
