# Security policy

## Report a vulnerability privately

Sign in to GitHub, open the repository's [Security advisories](https://github.com/kdenv2604/BlockPost-Quantum-Safe-Gateway/security/advisories), and select **Report a vulnerability**. [GitHub reporting instructions](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/report-privately)

Include the affected release or commit, operating system and architecture, and the transport and relevant configuration. Describe the expected and observed behavior, the required privileges or access, and the potential impact. Share any reproduction details through the private form and use a test setup you control. Redact private keys, credentials, personal information, and production addresses from attachments. Use the private advisory to coordinate disclosure with the maintainers.

## Gateway security scope

BlockPost Gateway authenticates peers and limits them to configured TCP routes. The tunnel protects the byte stream between its two endpoints. The gateway and the upstream service remain trusted. Keep the upstream service on loopback or a restricted network, retain the service's own authentication, and protect any separate network link between the gateway and the service as needed.

- Verify the ML‑DSA‑87 transport certificate and obtain the complete `BPI4` or `BPR1` public identity of the intended peer through a trusted channel. Assign each peer only the routes it needs. Protect transport keys, identity records and the vault unlock key.
- Learning records an authenticated candidate for an existing route from a configured IP or CIDR. A candidate stays pending until an operator closes the window, compares complete SHA‑384 fingerprints out of band and approves the matching identity. Source filtering and the one-hour maximum reduce the enrollment window. Out-of-band verification establishes who owns the presented keys.
- Keep the operating system, the native transport helper and Gateway dependencies patched. Synchronize both gateway clocks. Limit who can reach the Gateway and the upstream services at the firewall.

A public `403 Forbidden` confirms outer TLS and the HTTP response. Test peer authentication and route access with a fresh gateway connection. Traffic timing, volume and endpoints remain observable. The gateway host and the upstream service handle the application data and remain in the trust boundary. Run Gateway under a dedicated service identity, protect its vault and control socket, keep the backend on a restricted address and authenticate users at the backend. [Protocol](docs/protocol.md) · [Deployment](docs/DEPLOY.md)

## Cryptographic assumptions

Each TLS 1.3 connection uses `SecP384r1MLKEM1024` and `TLS_AES_256_GCM_SHA384`. TLS resumption, tickets and early data are disabled. The hybrid group combines ephemeral P‑384 and ML‑KEM‑1024. Its shared secret is designed to retain protection when one component remains secure. The inner channel requires both ML‑DSA‑87 in mutual TLS and an ECDSA P‑384 proof bound to that TLS exporter and the peer identity. Authentication therefore depends on the security of the proofs, the verified binding and the endpoints. `BPR1` is an optional SLH‑DSA‑SHAKE‑256s root that binds short-lived working pairs.

## Identity visibility

TLS 1.3 encrypts certificate messages against passive network observers. A client that initiates a public TLS handshake can obtain the public transport certificate. A client that proceeds to the inner handshake can receive the public gateway identity before route admission. Limit who can reach the listener at the firewall or bind it to a private network when these public values should be visible only to known peers. An outer client certificate requirement controls access to the inner handshake and still sends the public server certificate in the outer handshake. [TLS 1.3 handshake](https://www.rfc-editor.org/rfc/rfc8446.html#section-2)

## Revocation and resource controls

Rotate the working pair before its binding expires. When a working generation is compromised, rotate at the affected node and raise the minimum generation for its `BPR1` at its peers. Revoke a compromised root by its full `SHA384:` fingerprint and establish a new root through a trusted channel. A revoked identity loses access after restart. An active tunnel associated with a revoked root or key closes on the running gateway. Review and remove any separate trust entries for the affected keys. [Operator commands](docs/DEPLOY.md)

The gateway limits the number and duration of pending inner handshakes globally and per source address. Network-facing listeners also have their own limits. Size these independently of the established-tunnel limit. Keep the upstream service private and restrict unnecessary public ingress at the firewall. [Capacity and limits](docs/DEPLOY.md#gateway-capacity)

## Release provenance

The claims in this document apply to deployments built from reviewed source and archives whose provenance has been verified. The historical 3.4.0 Unified distribution uses a separate, obfuscated build and has separate assurance scope.

| Version | Status |
| --- | --- |
| 4.0.0 | Local release validation in progress |
| Earlier releases | Historical versions outside this security profile |
