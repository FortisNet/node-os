# Cloud public IPv4 detection

On its first boot as a machine, Node OS can discover public IPv4 addresses
assigned by DigitalOcean, AWS, Google Cloud, or Azure. It selects one
primary HTTPS IP and can serve one additional IPv4 address. The certificate
authority verifies that each address reaches the node.

## How Node OS chooses an address

1. An explicit `FORTIS_HTTPS_IP` in the first-boot settings takes precedence.
2. On a machine, Node OS checks the provider metadata endpoints below, in
   order. It uses the first valid public IPv4 address it receives. Metadata
   probes use the fixed link-local address `169.254.169.254`, with a short
   timeout and a bounded response size. They use no DNS, proxy, or redirects.
   Container first boot skips cloud metadata because the metadata belongs to
   the machine hosting the container.
3. When no probe returns a public IPv4 address, Node OS uses the outgoing
   route's local address. If that address is private, the existing supervisor
   lookup asks two HTTPS address services and requires their answers to agree.
   [First boot](first-boot.md#how-a-host-finds-its-public-address)

Loopback, link-local, private, shared and other reserved IPv4 ranges are
rejected as cloud candidates. A non-200 response, malformed response or
metadata timeout leaves the normal fallback available.

## Provider metadata

| Provider | How the public address is detected |
| --- | --- |
| DigitalOcean Droplets | Check `/metadata/v1/reserved_ip/ipv4/active`. When it is `true`, read `/metadata/v1/reserved_ip/ipv4/ip_address`. The older `floating_ip/ipv4` paths are tried if the newer paths cannot supply an address, except when the service reports the assignment inactive. [Reserved IP metadata](https://docs.digitalocean.com/reference/api/metadata/reserved-ips/) |
| AWS EC2 | Obtain a short-lived IMDSv2 session token with a bodyless `PUT` to `/latest/api/token`. Use that token only for `GET /latest/meta-data/public-ipv4`. The value is the Elastic IP when one is associated with the instance, or its automatically assigned public IPv4 when available. [EC2 public IPv4 metadata](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/working-with-ip-addresses.html) |
| Google Compute Engine | Send `Metadata-Flavor: Google` and read `/computeMetadata/v1/instance/network-interfaces/0/access-configs/0/external-ip`. The first interface's external IPv4 can be static or ephemeral. [Compute Engine metadata](https://docs.cloud.google.com/compute/docs/metadata/predefined-metadata-keys) |
| Microsoft Azure | Send `Metadata: true` and read `/metadata/instance/network/interface/0/ipv4/ipAddress/0/publicIpAddress?api-version=2025-04-07&format=text`. This selects the public IP reported for the first interface's first IPv4 configuration. [Azure instance metadata](https://learn.microsoft.com/en-us/azure/virtual-machines/instance-metadata-service) |

When DigitalOcean reports an active Reserved IP, Node OS also reads the
original public IPv4 from `/metadata/v1/interfaces/public/0/ipv4/address`.
It accepts that address as the additional HTTPS IP if it is public and
different from the Reserved IP. On other providers and for forwarded
addresses, use an explicit `FORTIS_HTTPS_ADDITIONAL_IP` setting. An explicit
primary IP skips metadata selection. Set the additional IP to an empty
value in first-boot settings to opt out of the second address.
[DigitalOcean interface metadata](https://docs.digitalocean.com/reference/api/metadata/network-interfaces/#get-public-interface-ipv4-address)

These probes read the address already associated with the VM. On AWS,
Google Cloud and Azure, the selected metadata fields report the address
without identifying its allocation as static or ephemeral. Public IPs
attached to a separate load balancer or NAT gateway need an explicit
`FORTIS_HTTPS_IP` when they forward the node's HTTPS and ACME traffic.
Use the same override for an address on a secondary interface when the
provider's selected metadata field refers to the primary interface.

## What operators can expect

For a new DigitalOcean Droplet, assign its Reserved IP before Node OS first
boot chooses the address if you want that IP to become the HTTPS URL
automatically. On other clouds, associate the desired public IP when
provisioning the VM. An existing installation keeps the address in
`/etc/fortis/node.env`; assigning or moving a cloud IP after provisioning
requires updating the host configuration and obtaining the matching
certificate. Node OS does not rebind HTTPS while a node is serving.

### Add a Reserved IP after first boot

Once the Reserved IP is attached and TCP ports 80 and 443 reach the
Droplet through it, sign in over SSH and add it as the additional address.
The original public IPv4 remains the primary address.

```sh
doas fortis ip list
doas fortis ip add ADDRESS
```

The command saves the address in the host's persistent settings. It
restarts a running node to request a certificate for both addresses and
restores the previous settings if the certificate request fails. Open both
addresses over HTTPS to verify them. Use `doas fortis ip remove ADDRESS`
to remove the additional address. The interactive `doas fortis` console
has the same commands under **IPs**. Press `0` to open the tab and Enter
to run a command.

Node OS orders one IP certificate covering both addresses, so direct
HTTPS works even when a client sends no TLS server name for a numeric IP.
Both public IPs must reach the listener and TCP port 80 for ACME. If the
second IP cannot be validated, the primary IP can continue using its own
certificate while Node OS retries. Both addresses require a Node binary
with support for the additional IP; the Node bundled with Node OS v0.4.0
supports only the primary IP. A registered DNS name uses a separate
certificate. [Register a domain](../README.md#register-a-domain-for-an-ip-based-node)

Metadata discovery and HTTPS certificate validation are separate checks.
A metadata response alone does not verify first-boot provisioning or
inbound access. See the [cloud boot checks](first-boot.md#checking-a-disk-image-on-a-test-vm)
and [cloud provider requirements](../CLOUD_PROVIDERS_REQUIREMENTS.md).

## HTTPS links in the landing-page footer

The left column on the node landing page shows the HTTPS endpoints
currently served by the node.

| Row | What it links to | When it appears |
| --- | --- | --- |
| **Public IP** | The public IPv4 address selected at first boot or configured as `FORTIS_HTTPS_IP`. This can be the VM's original public IP, a Reserved or Elastic IP, or a forwarded IP. | The node process is running, its IP certificate is within its validity period, and the certificate covers the configured public IPv4 address. |
| **Additional public IP** | The second configured or discovered public IPv4 address. | The certificate covers that address and the running node answers a verified HTTPS health check for it. |
| **Domain** | The single DNS hostname configured as `FORTIS_HTTPS_DOMAIN` or through `fortis domain add`. | The node process is running, its IP certificate is ready, and the selected hostname certificate is valid for that name. |

Each link uses HTTPS. Node OS omits the port for `443` and includes the
configured HTTPS listener port for other values. If forwarding through a
router or cloud service, arrange for that advertised IP and port to reach
the listener. The link labels and destinations come from the effective
HTTPS settings and their matching certificates.

During first boot, a restart, or a certificate failure, a row can be absent.
The **Domain** row disappears after `fortis domain remove`, while the
**Public IP** row can remain available. The footer reflects the host's
published state. Opening the links from another network is the check
that DNS, forwarding, firewall rules, and TLS work for visitors.

### Examples

- **Original public IP.** On a VM with no separate advertised address, let
  Node OS detect the public IPv4 address. When the node is serving with a
  matching certificate, the **Public IP** row links to that address.
- **Reserved or Elastic IP.** Associate it before first boot, or supply it as
  `FORTIS_HTTPS_IP` in first-boot settings. When that address is selected
  and certified, it is the **Public IP** link. The original VM address can
  appear as **Additional public IP** when also certified and served.
- **Forwarded IP.** Set `FORTIS_HTTPS_IP` to the public address through which
  clients reach the node. Forward TCP 80 for ACME HTTP-01 and the advertised
  HTTPS port to Node OS. Private interface addresses are outside the
  public footer.
- **DNS name.** Point the hostname at an address that reaches the node, then
  use [`fortis domain add`](operating.md#serve-a-dns-name-over-https) on an
  existing host or set `FORTIS_HTTPS_DOMAIN` in first-boot user data. Once
  Node OS issues and loads the domain certificate, the **Domain** link
  appears alongside the **Public IP** link.

### Check a missing or failing link

1. Open `/node.json` over a known working address. The `host.address` and
   `host.name` fields show the effective configuration. A configured
   hostname can appear there while certificate issuance is still pending.
2. Open `/health.json` and check the node's state and the orchestrator's
   **Certificate** check. The health check describes the IP certificate.
   For a hostname, use `fortis domain list` to confirm its configuration and
   check the orchestrator log for ACME validation errors.
3. From another machine, open the exact HTTPS URL shown in the footer.
   If packets reach the node through a second IP, the browser can still
   reject TLS or receive HTTP `421` when the requested address is outside
   the node's configured HTTPS names. If an active URL fails, check DNS
   and the cloud firewall or port forwarding from outside the host.

See [host status reports](operating.md#the-first-page-and-health) and
[host access and logs](operating.md#reaching-a-host-and-reading-its-logs).
