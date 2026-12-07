# Security policy

## Report a vulnerability privately

Sign in to GitHub, open the repository's [Security advisories](https://github.com/kdenv2604/BlockPost-Post-Quantum/security/advisories), and select **Report a vulnerability**. Use that form for suspected security issues instead of opening a public issue or pull request. [GitHub reporting instructions](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/report-privately)

Include the affected release or commit, operating system and architecture, and the transport and relevant configuration. Describe the expected and observed behavior, the required privileges or access, and the potential impact. Share any reproduction details through the private form and use a test setup you control. Redact private keys, credentials, personal information, and production addresses from attachments. Use the private advisory to coordinate disclosure with the maintainers.

## Gateway security scope

BlockPost Gateway authenticates peers and limits them to configured TCP routes. The tunnel protects the byte stream between its two endpoints. The gateway and the upstream service remain trusted. Keep the upstream service on loopback or a restricted network, retain the service's own authentication, and protect any separate network link between the gateway and the service as needed.

- Verify the ECDSA P‑384 transport certificate and obtain the complete `BPI2` public identity from the intended peer through a trusted channel. Assign each peer only the routes it needs. Protect both identity keys and the vault unlock key.
- If you use learning, restrict who can reach the existing routes while both gateways have the learning window open. The first valid connection establishes that the peer possesses both offered keys. Review the complete SHA‑256 fingerprint out of band to establish that they belong to the intended peer. Close the window after enrollment. Previously accepted route pins remain available after closing the window.
- Keep the operating system, the native transport helper and Gateway dependencies patched. Synchronize both gateway clocks. Limit who can reach the Gateway and the upstream services at the firewall.

A public `403 Forbidden` shows the browser received the result after outer TLS. Test peer authentication and route access with a fresh gateway connection. Each outer and inner TLS 1.3 connection requires a fresh X25519MLKEM768 exchange. The protected inner channel admits application routes only after ECDSA P‑384/SHA‑384 and ML‑DSA‑65 proof. The latter is bound to the TLS exporter for that session. Traffic timing, volume and endpoints remain observable. The gateway cannot protect against loss of availability or compromise of either endpoint. [Protocol](docs/protocol.md) · [Deployment](docs/DEPLOY.md)
