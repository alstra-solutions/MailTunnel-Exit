# MailTunnel Exit

Dedicated direct-MX worker for MailTunnel. Use a dedicated static public IPv4 VPS with a DNS-only A record, matching provider PTR, HELO SPF, port 25 egress, DNS over TLS egress on 853, and inbound 80/443 for Caddy. Ensure the provider permits sending. Disable swap and core dumps and do not enable request logging, tracing or payload capture. No persistent queue or message volume exists on this host. Only Caddy certificate state is persisted.

Clone this repository. Put EXIT_HOST and CONTROLLER_KEY from the controller's Exit Nodes page into .env. Optionally supply UPDATE_HOOK for an HTTPS deployment hook scoped to this checkout of main. Run docker compose up -d --build and add the hostname and IP to the controller. Publish all requested DNS records before use. Keep the application port private.

The controller verifies HTTPS against the configured hostname at a pinned public address. The worker verifies a controller Ed25519 signature covering the host, single-use in-memory challenge and exact body. A restart invalidates outstanding challenges. A message is delivered to one validated MX address with mandatory verified STARTTLS. The controller owns retries and ambiguous outcomes. Each authorized retry advances through eligible MX hosts in preference order before using another address on the same host. The exit reapplies STS and looks up the selected host’s TLSA records for each attempt. It never retries within a request. IPv4 egress and the actual provider PTR must be verified by the operator. The exit checks MTA-STS over pinned public addresses with an in-memory max_age cache. It requires TLS 1.2 or newer, valid PKIX and matching hostnames. Authenticated TLSA leaf records (usage 1 and 3) add certificate or SPKI constraints using the validating DoT resolver AD signal. Trust-anchor-only TLSA sets fail closed. Independent DNSSEC chain validation, DANE trust-anchor validation and TLS-RPT are outside this implementation. Failed policy discovery blocks sending. No mail is persisted in the policy cache.

Run npm ci and npm test for local SMTP sink and DNS refusal tests. No external recipients are contacted.

## Signed updates on a dedicated Linux host

This optional systemd hook is scoped to one checkout, one upstream and one Compose service. The controller must sign a one-time update request. The exit accepts no user-supplied Git arguments. The host checks main, a clean tree and fast-forward ancestry, builds the exit and checks the local challenge. The container never sees the Docker socket. The hook does not touch Caddy, certificates or other stacks. Root must trust changes to this repository including its build and Compose files. Protect main, review changes before deploying and reserve UID 61372 for trusted users on this host. The Unix socket only accepts the fixed deployment operation.

Pause the node, let all active attempts finish and confirm no other deployment is running. The installer creates a dedicated non-login mailtunnel-update account and group with UID and GID 61372. It accepts the matching existing account and rejects conflicting names, numeric IDs or interactive shells. Run as root with a root-owned checkout, Docker Compose v2, systemd and no custom UPDATE_HOOK in .env.

```sh
cd /opt/mailtunnel-exit
git pull --ff-only origin main
bash deploy/install.sh
systemctl is-active mailtunnel-update.socket
docker compose exec -T exit node -e 'import("./updates.js").then(async m=>console.log(await m.available()))'
```

In the admin console use Verify and then Check updater. Trigger Update while the node is paused. Accepted means the host accepted the fast-forward check. Check the host journal for mailtunnel-update@* and compare git rev-parse HEAD with the remote main commit before enabling. A failed build leaves the old container in place. To disable socket activation run systemctl disable --now mailtunnel-update.socket. An explicitly configured HTTPS UPDATE_HOOK takes precedence over the socket. Do not expose it in logs.
