# Security policy

## Report a vulnerability privately

Sign in to GitHub, open the repository's [Security advisories](https://github.com/kdenv2604/BlockPost-Post-Quantum/security/advisories), and select **Report a vulnerability**. Use that form for suspected security issues instead of opening a public issue or pull request. [GitHub reporting instructions](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/report-privately)

Include the affected release or commit, operating system and architecture, and the transport and relevant configuration. Describe the expected and observed behavior, the required privileges or access, and the potential impact. Share any reproduction details through the private form and use a test setup you control. Redact private keys, credentials, personal information, and production addresses from attachments. Use the private advisory to coordinate disclosure with the maintainers.

## Gateway security scope

BlockPost Gateway authenticates peers and limits them to configured TCP routes. The tunnel protects the byte stream between its two endpoints. The gateway and the upstream service remain trusted. Keep the upstream service on loopback or a restricted network, retain the service's own authentication, and protect any separate network link between the gateway and the service as needed.

- Verify the ML‑DSA‑87 transport certificate and obtain the complete `BPI3` public identity from the intended peer through a trusted channel. Assign each peer only the routes it needs. Protect the transport certificate key, peer identity key and vault unlock key.
- If you use learning, restrict who can reach the existing routes while both gateways have the learning window open. The first valid connection establishes that the peer possesses the offered ML‑DSA‑87 key. Compare the complete SHA‑256 fingerprint out of band to establish that the key belongs to the intended peer. Close the window after enrollment. Previously accepted route pins remain available after closing the window.
- Keep the operating system, the native transport helper and Gateway dependencies patched. Synchronize both gateway clocks. Limit who can reach the Gateway and the upstream services at the firewall.

A public `403 Forbidden` confirms outer TLS and the HTTP response. WSS accepts only the exact HTTP Upgrade route and WebSocket subprotocol documented in [the protocol profile](docs/protocol.md). Test peer authentication and route access with a fresh gateway connection. Each TLS 1.3 connection uses the hybrid `SecP384r1MLKEM1024` key exchange and the sole `TLS_AES_256_GCM_SHA384` cipher suite; session resumption, tickets and early data are disabled. The inner channel admits application routes only after mutual ML‑DSA‑87 authentication. Traffic timing, volume and endpoints remain observable. The gateway cannot protect against loss of availability or compromise of either endpoint. [Protocol](docs/protocol.md) · [Deployment](docs/DEPLOY.md)
