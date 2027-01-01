# MailTunnel Exit

Dedicated direct-MX worker for MailTunnel. Use a dedicated static public IPv4 VPS with a DNS-only A record, matching provider PTR, HELO SPF, port 25 egress, DNS over TLS egress on 853, and inbound 80/443 for Caddy. Ensure the provider permits sending. Disable swap and core dumps and do not enable request logging, tracing or payload capture. No persistent queue or message volume exists on this host. Only Caddy certificate state is persisted.

Clone this repository. Put EXIT_HOST and CONTROLLER_KEY from the controller's Exit Nodes page into .env. Optionally supply UPDATE_HOOK for an HTTPS deployment hook scoped to this checkout of main. Run docker compose up -d --build and add the hostname and IP to the controller. Publish all requested DNS records before use. Keep the application port private.

The controller verifies HTTPS against the configured hostname at a pinned public address. The worker verifies a controller Ed25519 signature covering the host, single-use in-memory challenge and exact body. A restart invalidates outstanding challenges. A message is delivered to one validated MX address with mandatory verified STARTTLS. The controller owns retries and ambiguous outcomes. IPv4 egress and the actual provider PTR must be verified by the operator. No MTA-STS or DANE policy discovery is implemented.

Run npm ci and npm test for local SMTP sink and DNS refusal tests. No external recipients are contacted.
