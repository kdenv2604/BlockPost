# Move direct SSH behind BlockPost

[Русская версия](SSH-CUTOVER.ru.md)

Use the cutover helper on Linux to block new direct SSH connections after verifying access through an existing trusted BlockPost route. The firewall rule covers IPv4 and IPv6 on the ingress interfaces and TCP port you select, with an exception for established connections.

## Before you begin

- Set up [BlockPost Gateway](DEPLOY.md) and a trusted client that can open an authenticated SSH session through it. Enable the Gateway service at boot. Its systemd main process must connect directly to the local SSH daemon on `127.0.0.1` or `::1`. Use a separate public TCP port for the Gateway.
- Use a Linux host with systemd, Python 3.9 or later at `/usr/bin/python3`, `nft` from nftables, and `ss` from iproute2. The native `nftables.service` must be enabled and active, with a single `nft -f /absolute/path` command for both start and reload that loads the same file. The helper requires an existing native nftables setup with firewalld and UFW inactive.
- Keep a provider console or equivalent recovery access available. Identify every ingress interface carrying direct SSH connections you want to close. Include the interfaces carrying IPv6, which may differ from the IPv4 interfaces. Check the names with `ip -brief addr`.
- From an external client that currently has direct SSH access, check that a fresh TCP connection reaches each public address on the SSH port. Use the same external client and addresses for the checks during the trial.

From the BlockPost repository or the unpacked distribution containing `deploy/`, install the helper to a root-owned location. The helper and parent directories must be root-owned and protected against writes by other users. Systemd uses this path for rollback and restoration.

```sh
sudo install -o root -g root -m 0755 \
  deploy/gateway/blockpost-ssh-cutover /usr/local/sbin/blockpost-ssh-cutover
```

## Prepare, apply, and confirm

1. **Prepare on the server and keep that session open.** Use your already verified SSH access through BlockPost. Replace `enp1s0`, `22`, and the service name with the actual ingress interface, SSH port, and local Gateway unit if they differ. Repeat `--interface` for each additional ingress interface. The helper checks the proposed rule and gives you 10 minutes to start the trial.

   ```sh
   sudo /usr/local/sbin/blockpost-ssh-cutover prepare \
     --interface enp1s0 --port 22 \
     --gateway-unit blockpost-gateway.service --rollback-seconds 120
   ```

2. **Open a fresh SSH login through BlockPost, then start the trial.** Here `blockpost-admin` stands for an SSH target that already routes through your trusted BlockPost client and checks the server’s SSH host key. Disable connection sharing so that OpenSSH creates a new connection. On the server, run `apply` from that new login and preserve `SSH_CONNECTION` through `sudo`.

   ```sh
   # On the SSH client
   ssh -o ControlMaster=no -o ControlPath=none -o StrictHostKeyChecking=yes blockpost-admin
   ```

   ```sh
   # Inside the new SSH session
   sudo --preserve-env=SSH_CONNECTION /usr/local/sbin/blockpost-ssh-cutover apply
   ```

   The helper verifies the tunneled login and starts a systemd rollback timer before loading the trial rule. The nftables kernel rule also expires on its own. The trial defaults to 120 seconds. You can set 30–900 seconds in `prepare` to allow time for your checks.

3. **Check direct SSH from outside the server.** Run fresh TCP connection attempts against every applicable public IPv4 and IPv6 address on the direct SSH port. Use the real addresses and port. The examples below use documentation addresses and assume a version of `nc` with `-4`, `-6`, and `-w` support.

   ```sh
   nc -4 -vz -w 4 192.0.2.10 22
   nc -6 -vz -w 4 2001:db8::10 22
   ```

   Each applicable connection should time out or otherwise fail to establish. A successful TCP handshake or an SSH authentication failure indicates that direct SSH is still reachable. If the server has no public IPv6 address, record that IPv6 was unavailable for this check.

4. **Open a second fresh SSH login through BlockPost, then confirm.** Repeat the SSH client command after `apply` has completed. Once you have verified that direct TCP connections fail and the second tunneled login works, run this inside the second login while the trial timer is still active.

   ```sh
   sudo --preserve-env=SSH_CONNECTION \
     /usr/local/sbin/blockpost-ssh-cutover confirm --external-check-ok
   ```

   With `--external-check-ok` you attest that you verified the direct port is blocked from outside. The helper verifies the fresh tunneled login locally.

## Check status and recover

```sh
sudo /usr/local/sbin/blockpost-ssh-cutover status
```

If the checks fail or you cannot complete them in time, let the trial expire or roll back from an existing administrative session or the recovery console. Until confirmed, the trial rule is temporary and is lost on reboot. A prepared cutover that expires before `apply` also needs `rollback` before you can retry.

```sh
sudo /usr/local/sbin/blockpost-ssh-cutover rollback
```

Preparation installs a systemd drop-in for `nftables.service`. Use `sudo systemctl reload nftables.service` when you change the firewall. The helper loads the original firewall configuration and the SSH guard in one nftables transaction, including when the configuration contains `flush ruleset`. During a trial, reload retains the time left in the original rollback window. An invalid reload leaves the running rules in place.

The service also loads the confirmed rule at startup. A separate service stop that flushes rules or a direct invocation of `nft -f` can bypass the managed transaction. After a reload or reboot, check `status`, repeat a fresh tunneled SSH login, and recheck direct access. Keep the helper installed. To undo a prepared, trial or confirmed cutover, run `rollback` to restore the native service commands and remove the cutover rule if present. If the Gateway becomes unavailable, run `rollback` from your recovery console.
