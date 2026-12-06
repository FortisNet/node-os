# Cloud public IPv4 detection

On its first boot as a machine, Node OS can discover a public IPv4 address
assigned by DigitalOcean, AWS, Google Cloud, or Azure. It uses that address
for the Node HTTPS URL, the IP certificate and the HTTP Host check. The
certificate authority still verifies that the address reaches the node.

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

The host selects one literal IPv4 address. An optional DNS name can also
serve the node. Serving both the original and Reserved IP as numeric HTTPS
URLs requires certificate coverage and request handling for both addresses.

Metadata discovery and HTTPS certificate validation are separate checks. After boot, open `https://ADDRESS/node.json` for the selected
address and `https://ADDRESS/health.json` for service health. A metadata
response alone does not verify first-boot provisioning or inbound access.
See the [cloud boot checks](first-boot.md#checking-a-disk-image-on-a-test-vm)
and [cloud provider requirements](../CLOUD_PROVIDERS_REQUIREMENTS.md).
