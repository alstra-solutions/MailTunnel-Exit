# MailTunnel Exit

Dedicated direct-MX worker for MailTunnel. Use a dedicated static public IPv4 VPS with a DNS-only A record, matching provider PTR, HELO SPF, port 25 egress, DNS over TLS egress on 853, and inbound 80/443 for Caddy. Ensure the provider permits sending. Disable swap and core dumps and do not enable request logging, tracing or payload capture. No persistent queue or message volume exists on this host. Only Caddy certificate state is persisted.

Clone this repository. Put EXIT_HOST and CONTROLLER_KEY from the controller's Exit Nodes page into .env. Optionally supply UPDATE_HOOK for an HTTPS deployment hook scoped to this checkout of main. Run docker compose up -d --build and add the hostname and IP to the controller. Publish all requested DNS records before use. Keep the application port private.

The controller verifies HTTPS against the configured hostname at a pinned public address. The worker verifies a controller Ed25519 signature covering the host, single-use in-memory challenge and exact body. A restart invalidates outstanding challenges. A message is delivered to one validated MX address with mandatory verified STARTTLS. The controller owns retries and ambiguous outcomes. Each authorized retry advances through eligible MX hosts in preference order before using another address on the same host. The exit reapplies STS and looks up the selected host’s TLSA records for each attempt. It never retries within a request. IPv4 egress and the actual provider PTR must be verified by the operator. The exit checks MTA-STS over pinned public addresses with an in-memory max_age cache. It requires TLS 1.2 or newer, valid PKIX and matching hostnames. Authenticated TLSA leaf records (usage 1 and 3) add certificate or SPKI constraints using the validating DoT resolver AD signal. Trust-anchor-only TLSA sets fail closed. Independent DNSSEC chain validation, DANE trust-anchor validation and TLS-RPT are outside this implementation. Failed policy discovery blocks sending. No mail is persisted in the policy cache.

Run production with the Docker image containing the compiled guard. Run npm ci and npm test for local SMTP sink and DNS refusal tests. No external recipients are contacted.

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

## Native bounce receiver

The base stack has no SMTP listener. Use a dedicated host where port 25 is available and permitted by the provider. Set up the normal HTTPS exit and controller pairing first. Pause sending. Require cgroup v2 memory and swap controls, no host swap or hibernation, no payload inspection, no disk-backed request buffering, no packet recording, no payload logging and no core dump collector. The final Node process sets and checks PR_SET_DUMPABLE=0 and sets both core limits to zero before listening. This protects the mail process even with piped core handlers. Native mode also requires cgroup v2 memory.swap.max equal to zero. Do not place a buffering proxy in front of the SMTP listener. In native mode the protected Node process terminates both HTTPS and STARTTLS. Caddy only manages certificates via HTTP-01 on TCP 80. The base non-receiver stack still uses Caddy for HTTPS termination. The read-only containers disable logging, cap memory and set equal memory and swap limits to prohibit container swap. Only Caddy certificate state persists on the host. The exit uses memory for MIME in both directions and has no mail spool. Restrict access to the dedicated socket UID.

With Docker Compose 2.24.4 or newer, the root-owned checkout in /opt/mailtunnel-exit and an unquoted EXIT_HOST in .env, run these commands as root. Replace controller.example.org with the public controller hostname. Inspect any existing Compose override first.

```sh
cd /opt/mailtunnel-exit
git pull --ff-only origin main
bash deploy/bounce-install.sh controller.example.org
docker compose ps
systemctl is-active mailtunnel-bounce-cert.timer
docker compose exec -T exit cat /sys/fs/cgroup/memory.swap.max
```

The installer adds the controller hostname, installs an override for TCP 25 to container 2525 and refreshes only the exit's Caddy certificate and key in /run tmpfs every six hours. The listener reloads every five minutes. Verify STARTTLS externally with openssl s_client -starttls smtp using the exit hostname and port 25. The certificate must cover the MX hostname. Check the timer and verify readiness after host restarts. Allow encrypted DNS and HTTPS egress to the controller. Its HTTPS callback to the exit must be reachable. The receiver requires STARTTLS, a null MAIL FROM, one issued return address and a matching multipart delivery status report of at most 512 KiB. Limits are eight connections, 30 seconds idle and 90 seconds total. No AUTH, relay, generated bounce or disk queue. A temporary failure instructs the sending MTA to retry. No remote persistence is promised by a temporary response.

To disable while paused, remove only the installer-created compose.override.yaml symlink, disable mailtunnel-bounce-cert.timer and recreate the exit with the base Compose file. Keep receiving old reports until outstanding messages have drained.

### Abuse reports

Upgrade the controller first. The native receiver also accepts one abuse recipient at a configured bounce domain over STARTTLS, including ordinary non-null senders. DSNs still require a null envelope sender. The controller checks the domain and the signed callback for both RCPT and DATA. Keep inbound TCP 25 and the existing 512 KiB, memory-only and no-swap controls. No local inbox, relay or automatic reply is created. Monitor Complaints on the controller and keep ISP reporting channels open.
## SMTP submission

Each paired exit can accept SMTP from clients and forward it to the controller
over HTTPS. Use the DNS-only service hostname configured as `EXIT_HOST`, for
example `exit1.example.net`. Keep its A record and matching provider PTR.
Caddy obtains the certificate for
that hostname over ACME. Open TCP 80 and 443 for the existing service.

After pairing and verifying the exit, run
`sudo bash deploy/submission-install.sh controller.example.net` from
`/opt/mailtunnel-exit`, replacing the example with the controller's HTTPS
hostname. The installer copies the current Caddy certificate and key into
`/run` tmpfs and installs a renewal timer. If Caddy is still obtaining the
certificate, rerun the installer once HTTPS works. Allow inbound TCP 465, 587
and 2525 on the VPS and provider firewall. Use the source restrictions
appropriate for your SMTP clients. Publish the A record with proxying disabled
so SMTP connects directly to the exit.

In the controller, use **Enable submission** on the verified Exit Nodes row.
DNS Health verifies the listening ports and certificate. In Listmonk and other
clients use the exit hostname, implicit TLS on 465 or STARTTLS on 587 or 2525,
certificate verification, and a controller-created SMTP credential. Disabling
submission in the controller immediately stops new intake through that exit.
Its delivery setting is independent.

The exit holds mail and auth state in bounded memory and sends a DATA success
reply only after the controller queues the message. The exit does not spool or
log messages, or retain SMTP passwords between requests. Keep the stock
read-only container, zero container swap and disabled core dumps. The
controller handles authentication, lockouts, rate limits and delivery routing.
If forwarding fails, the client receives a temporary SMTP error and can retry.

The exit takes 64 submission connections, 32 from one address. Messages up to
256 KiB are forwarded on every connection. Up to three larger messages are held
at once and other senders wait without an error, which keeps memory bounded.
