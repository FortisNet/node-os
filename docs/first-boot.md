# From a new machine to a running node

A machine created from the node host image prepares itself at first boot.
For the default `fortis-provision` VM, see [Fortis VM boot and provisioning](../OPERATING_SYSTEM.md#vm-boot-and-provisioning).
The diagram and service table below show the OpenRC fallback VM and
the Node controller stages it shares with the Fortis-owned boot path.

For the TLS version, hybrid key exchange, and checks to run after upgrading
the image and its bundled Node release, see the
[inbound HTTPS policy](https-policy.md).

```mermaid
flowchart TD
    A["Machine is created from the image"] --> B["Alpine boots<br/>OpenRC starts the services"]
    B --> C["Firewall is loaded<br/><i>image/files/nftables.nft</i>"]
    C --> D["tiny-cloud: network, SSH key,<br/>host name, disk growth"]
    D --> E["Service fortis-native starts<br/><i>image/files/fortis-native.openrc</i>"]
    E --> F{"/etc/fortis/orchestrator.conf<br/>exists?"}
    F -- "no: new host" --> G["start_pre runs<br/>native-controller first-boot<br/><i>orchestrator/first_boot.cpp</i>"]
    G --> H["Folders under /var/lib/fortis<br/>orchestrator.conf and node.env written"]
    F -- "yes: later boot" --> I
    H --> I["Supervisor starts<br/><i>image/files/run-native-service.sh</i><br/>native-controller supervise"]
    I --> J["Tick: page server shows the first page on port 80<br/><i>orchestrator/pages.cpp, page_server.cpp</i>"]
    J --> K{"Node installed?"}
    K -- "yes" --> R
    K -- "no" --> L["InstallBakedRelease<br/><i>orchestrator/native_update.cpp</i>"]
    L --> M{"Release in the image verifies?<br/>Clock set? Address public?"}
    M -- "no" --> W["Page says what the host waits for<br/>next tick tries again"]
    W --> J
    M -- "yes" --> N["Ask Let's Encrypt for a certificate<br/><i>orchestrator/acme_client.cpp</i>"]
    N -- "refused" --> X["Wait ten minutes<br/>the release is not blamed"]
    X --> J
    N -- "issued" --> S1{"Release store set, and<br/>a newer release this host can run?"}
    S1 -- "yes" --> S2["Download and verify it<br/>about a minute at most"]
    S2 -- "installed" --> R
    S2 -- "store silent, or the release<br/>does not hold" --> O
    S1 -- "no" --> O["Update: verify, preflight and<br/>install the release in the image"]
    O -- "fails" --> Y["Release quarantined<br/>page asks for an operator"]
    O -- "works" --> R["Keeper runs the node under crun<br/><i>orchestrator/node_keeper.cpp</i>"]
    R --> S["https://ADDRESS/ serves the first page<br/>supervisor keeps ticking: health,<br/>certificate renewal, restarts,<br/>newer releases from the store"]
```

| Step | What happens | Started by | Code |
| --- | --- | --- | --- |
| 1 | The firewall is loaded before the network comes up: only ports 22, 80 and 443 are reachable | OpenRC, `boot` runlevel, service `nftables` | [image/files/nftables.nft](../image/files/nftables.nft) |
| 2 | The root partition and ext4 filesystem grow to fill the VM disk. The guest gets a network address, host name and the operator's SSH key. | OpenRC, `fortis-grow-root` and the four `tiny-cloud` services | [fortis-grow-root.openrc](../image/files/fortis-grow-root.openrc) and Alpine's `tiny-cloud` package |
| 3 | The `fortis-native` service starts once the network, the clock service and the firewall are up | OpenRC, `default` runlevel | [image/files/fortis-native.openrc](../image/files/fortis-native.openrc), `depend()` |
| 4 | On a new host only: optional settings are taken from user data, then the host is laid out. Folders under `/var/lib/fortis`, then `/etc/fortis/node.env` and `/etc/fortis/orchestrator.conf`. The configuration file is written last, so an interrupted first boot runs again | `start_pre()` of the service, which runs `native-controller /etc/fortis/orchestrator.conf first-boot` | [orchestrator/first_boot.cpp](../orchestrator/first_boot.cpp), `FirstBoot` |
| 5 | The supervisor starts and stays for as long as the host is up. OpenRC restarts it if it ends | The service's `command` | [image/files/run-native-service.sh](../image/files/run-native-service.sh), then [image/files/manage-native-node.sh](../image/files/manage-native-node.sh), then `native-controller ... supervise` |
| 6 | Each tick with no node installed: the health and first pages are written and the page server shows them on port 80 | The supervisor's tick | `PublishHealth` and `ShowPagesWhileStopped` in [orchestrator/native_update.cpp](../orchestrator/native_update.cpp); [orchestrator/pages.cpp](../orchestrator/pages.cpp); [orchestrator/page_server.cpp](../orchestrator/page_server.cpp) |
| 7 | The release in the image is verified against the image's key. The host then waits until the clock is set and checks that its address is public | The same tick | `InstallBakedRelease` in [orchestrator/native_update.cpp](../orchestrator/native_update.cpp); `ClockSynchronised` and `PublicAddress` in [orchestrator/first_boot.cpp](../orchestrator/first_boot.cpp) |
| 8 | A certificate for the address is requested. The page server answers the authority's check on port 80. A refusal is retried after ten minutes | `InstallBakedRelease` calls `Certificates` | [orchestrator/acme_client.cpp](../orchestrator/acme_client.cpp), `Issue` |
| 9 | When a release store is configured and automatic updates are on, the host checks the signed release list. The default is the stable channel in `FortisNet/node`. If the store offers a newer compatible release, Node OS downloads, verifies and tries it. If the store is unavailable or the candidate fails its checks, step 10 follows | `InstallBakedRelease` calls `InstallNewestFromStore` | `InstallNewestFromStore`, `CheckReleases` and `InstallCandidate` in [orchestrator/native_update.cpp](../orchestrator/native_update.cpp); [releases.md](releases.md#automatic-updates) |
| 10 | The node release in the image is installed the same way any update is: verified, tried, then made current | `InstallBakedRelease` calls `Update` | `Update` in [orchestrator/native_update.cpp](../orchestrator/native_update.cpp) |
| 11 | The node runs in its own container and serves `https://ADDRESS/`. Later ticks watch its health, renew the certificate, restart it if it stops and, with a store, install newer releases | The keeper and the supervisor's tick | [orchestrator/node_keeper.cpp](../orchestrator/node_keeper.cpp); `RenewCertificates` and `AutomaticUpdate` in [orchestrator/native_update.cpp](../orchestrator/native_update.cpp) |

The same files are also packaged as a container image; there, steps 1 to 3
are done by Docker and the server. See [One build, three images](images.md).

Steps 7 to 10 are tried again at every tick until they succeed, and the first
page says in one sentence what the host is waiting for. Everything is logged
to `/var/log/fortis-orchestrator.log`. What can be set when the machine is
created is described in
[image/README.md](../image/README.md#settings-at-creation-when-wanted).

## How a host creates its identity

The supervisor starts `fortis-keyd` after configuring the host. On the
first start with an empty store, the service creates the node's identity
and publishes the DID and machine ID on the status page. It reopens the
same keys after restart. Docker labs keep the key store under
`/var/lib/fortis/keys`, in the volume mounted at `/var/lib/fortis`.
[Fortis DID](fortis-did.md#136-the-did-on-the-hosts-pages)

## How a host finds its public address

A certificate is issued for the address the world reaches the host at.
On first boot, Node OS checks cloud metadata for an assigned public IP,
including a DigitalOcean Reserved IP. When metadata is unavailable or the
machine runs in a container, Node OS uses its local route. That route may
have a private source address such as `172.17.0.2`.
[Cloud address selection](RESERVED_IP.md)

If the selected address is private, the orchestrator asks two public services over HTTPS,
"which address do you see me coming from?", and uses the answer when both
agree and it is a public address (`FindPublicAddress` in
[orchestrator/native_update.cpp](../orchestrator/native_update.cpp)). The
answer is not simply trusted: the certificate authority then connects to
that address itself, and only a host that really answers there gets a
certificate. A wrong answer therefore costs a failed request, nothing more.

| Setting | Meaning |
| --- | --- |
| `FORTIS_HTTPS_IP` | Give the address yourself; then nobody is asked |
| `FORTIS_NATIVE_ADDRESS_LOOKUP` | The services to ask, separated by spaces. Default `https://checkip.amazonaws.com https://icanhazip.com`. `off` asks nobody |

### Hosting country and region

On a VM, Node OS reads location metadata once at first boot and persists
it in the host configuration. The country code comes from a built-in
mapping of documented provider regions. Unknown region codes are saved
with an empty country. AWS Local and Wavelength Zones report the zone
and parent region with the country omitted because their locations can
differ. The probes use the provider's link-local metadata endpoint,
independently of the public IP selection.

| Provider | Metadata used |
| --- | --- |
| DigitalOcean | [Droplet region metadata](https://docs.digitalocean.com/reference/api/metadata/droplet-properties/#get-region) and [region list](https://docs.digitalocean.com/platform/regional-availability/) |
| AWS EC2 | [Region and availability zone via IMDSv2](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-instance-metadata.html) and [region list](https://docs.aws.amazon.com/global-infrastructure/latest/regions/aws-regions.html) |
| Google Compute Engine | [Instance zone](https://docs.cloud.google.com/compute/docs/metadata/predefined-metadata-keys) and [regions and zones](https://docs.cloud.google.com/compute/docs/regions-zones) |
| Microsoft Azure | [Compute location and zone](https://learn.microsoft.com/en-us/azure/virtual-machines/instance-metadata-service) and [region list](https://learn.microsoft.com/en-us/azure/reliability/regions-list) |
| Oracle Cloud Infrastructure | [Canonical region and availability domain via IMDSv2](https://docs.oracle.com/en-us/iaas/Content/Compute/Tasks/gettingmetadata.htm) and [region list](https://docs.oracle.com/en-us/iaas/Content/General/Concepts/regions.htm) |

To set a location yourself, add `FORTIS_NATIVE_LOCATION_COUNTRY` with an
uppercase ISO 3166-1 alpha-2 code such as `GB` to first-boot settings.
You can also set `FORTIS_NATIVE_LOCATION_PROVIDER`,
`FORTIS_NATIVE_LOCATION_REGION`, and `FORTIS_NATIVE_LOCATION_ZONE`.
Location settings take precedence as a group. For hosts already
provisioned, set the same fields in `/etc/fortis/orchestrator.conf`
with `FORTIS_NATIVE_LOCATION_SOURCE=operator`.

The landing page shows the host's country code beside its HTTPS IP
addresses. The location is reported as `host.location` in `/node.json`
and `orchestrator.location` in `/health.json`. Both use the same object
with `provider`, `region`, `zone`, `countryCode`, and `source`.
The Node worker can read those reports from its read-only
`/deployment` mount. Missing fields are `null`. An unavailable location
does not affect host readiness.

## Local Docker and HTTPS

`127.0.0.1` reaches only your own computer. The default certificate flow
requires a public address that the certificate authority can reach.
For local testing, run `./image/test-container.sh IMAGE --keep`. The
script starts a local certificate authority, and Node OS automatically
obtains a certificate during the first boot of its bundled node. Use the
printed HTTPS URL, including its port. A browser may warn until it trusts
the lab CA.

If you start Node OS with its bundled install disabled so you can add a
node by hand, run `fortis certificates` before the manual install. The
manual guide shows how to configure the local authority and verify HTTPS
with `curl --cacert`. [Manual Docker setup](https://github.com/FortisNet/node/blob/main/docs/manual-docker-test.md)

## Checking a disk image on a test VM

Use a disposable VM created from the exact, verified disk image you want
to release. Add your SSH key when creating the VM and confirm the server
key against the cloud console before saving it in `known_hosts`.
On DigitalOcean, custom images must boot using BIOS and satisfy its
first-boot provisioning requirements. The Node OS disk image uses
`tiny-cloud`, so confirm provisioning on the test VM before calling that
image supported. [DigitalOcean custom image requirements](https://docs.digitalocean.com/products/custom-images/how-to/upload/) · [Custom image limits](https://docs.digitalocean.com/products/custom-images/details/limits/)

Run these commands in the Node OS checkout on your computer. Substitute
the VM's actual public address and the full commit associated with the
verified image. SSH and HTTPS must both be reachable.

```sh
ADDRESS=203.0.113.10
COMMIT=0123456789abcdef0123456789abcdef01234567
python3 tools/check-cloud-boot.py "https://$ADDRESS" --ssh "alpine@$ADDRESS" \
  --expected-commit "$COMMIT" --report before-reboot.json
```

After confirming you are connected to the disposable test VM, reboot it
from the cloud console. Wait for SSH and HTTPS to return, then compare
the new boot with the original report.

```sh
python3 tools/check-cloud-boot.py "https://$ADDRESS" --ssh "alpine@$ADDRESS" \
  --expected-commit "$COMMIT" --previous before-reboot.json --report after-reboot.json
```

The first check verifies SSH key login, the installed image commit, and
the serving node over verified HTTPS. The second requires a different
boot ID and the same DID and machine ID. Save both reports with the image
test results. The script reads an existing VM, so creating and rebooting
the VM are separate operator steps.
