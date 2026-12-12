# Try BlockPost Quantum-Safe Gateway with Docker Compose

From the root of a trusted checkout, use Docker with the Compose plugin and Linux x64 or ARM64 containers. The build downloads the published BlockPost 4.0.0 archive, verifies its SHA-384 against the manifest and checks both release signatures using the public keys in this checkout. It runs the released Gateway and its native OpenSSL 4.1.1 helper with .NET and ASP.NET Core 10.0.16 and SQLite 3.55.0. Docker runs two Gateways on an internal network without opening host ports.

```sh
docker compose up --build --wait --wait-timeout 90
docker compose exec -T gateway-a /demo/check.sh
```

Expected output

```text
BlockPost demo OK
```

The check requests a private HTTP service through the local CONNECT listener in `gateway-a`. The tunnel to `gateway-b` uses TLS 1.3 with hybrid ML-KEM-1024 and P-384 key exchange. The inner channel authenticates both peers using ML-DSA-87 and a separate P-384 signature. Gateway B forwards only the configured route to the HTTP service on its loopback interface. The demo initializes both Gateways automatically, exchanges only a public certificate and the required public identities through Docker volumes, and keeps enrollment disabled. The carrier certificate is valid for one day.

Remove the containers and their demo credentials when finished. Run the cleanup below before restarting with a fresh certificate or replacing writable volumes from an older demo.

```sh
docker compose down --volumes
```

For deployment to your own servers, see the [Gateway deployment guide](../docs/DEPLOY.md).
