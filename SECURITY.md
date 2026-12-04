# Security policy

## Report a vulnerability privately

Sign in to GitHub, open the repository's [Security advisories](https://github.com/kdenv2604/BlockPost/security/advisories), and select **Report a vulnerability**. Use that form for suspected security issues instead of opening a public issue or pull request. [GitHub reporting instructions](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/report-privately)

Include the affected release or commit, operating system and architecture, and the transport and relevant configuration. Describe the expected and observed behavior, the required privileges or access, and the potential impact. Share any reproduction details through the private form and use a test setup you control. Redact private keys, credentials, personal information, and production addresses from attachments. Use the private advisory to coordinate disclosure with the maintainers.

## Gateway security scope

BlockPost Gateway authenticates peers and limits them to configured TCP routes. The tunnel protects the byte stream between its two endpoints. The gateway and the upstream service remain trusted. Keep the upstream service on loopback or a restricted network, retain the service's own authentication, and protect any separate network link between the gateway and the service as needed.

- Verify transport certificate names and trust roots and obtain peer public keys through a trusted channel. Assign each peer only the routes it needs. Keep gateway private keys and the vault unlock key protected.
- If you use enrollment, configure a separate HTTPS listener with mutual TLS and a dedicated partner CA. Any valid client certificate trusted by that listener can introduce a gateway key during the open window. Enable the window only when needed and close it once enrollment is complete. Previously granted routes remain available to their enrolled peers.
- Keep the operating system, TLS terminator, and Gateway dependencies patched and synchronize both gateway clocks. Limit who can reach the Gateway and the upstream services at the firewall.

A public `403 Forbidden` page shows the browser's response. Check peer authentication and route restrictions separately. The protocol does not hide traffic timing or volume, guarantee availability, or protect data on a compromised endpoint. The inner profile uses RSA key transport for the opening envelope. Its forward-secrecy limits and transport trust are described in the [protocol documentation](docs/protocol.md). For setup and operational checks, see the [deployment guide](docs/DEPLOY.md).
