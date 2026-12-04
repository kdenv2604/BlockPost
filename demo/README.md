# Try BlockPost with Docker Compose

From the repository root, use Docker with the Compose plugin and Linux containers. The build downloads the .NET base images and dependencies. Docker runs two Gateways on an internal network without opening host ports.

```sh
docker compose up --build --wait --wait-timeout 90
docker compose exec -T gateway-a /demo/check.sh
```

Expected output

```text
BlockPost demo OK
```

The check requests a private HTTP service through the local CONNECT listener in `gateway-a`. `gateway-a` opens a TLS 1.3 tunnel to `gateway-b`. Gateway B verifies the sender's signature and forwards only the configured route to the HTTP service on its loopback interface. The demo initializes both Gateways automatically. It uses a one-day TLS certificate and passes only public certificates and keys between the containers via Docker volumes. Enrollment is disabled.

Remove the containers and their demo credentials when finished. To generate a fresh certificate after it expires, run these cleanup and startup commands again.

```sh
docker compose down --volumes
```

For deployment to your own servers, see the [Gateway deployment guide](../docs/DEPLOY.md).
