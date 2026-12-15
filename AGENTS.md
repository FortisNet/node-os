# FortisWire tasks

For VPN work, read the sibling guide at `../fortiswire/docs/FortisWire-agent-guide.md` (FortisWire repository, `main` branch). Start locally with the [kernel integration guide](docs/fortiswire-kernel-check.md), [provider matrix](CLOUD_PROVIDERS_REQUIREMENTS.md) and [gateway lab](tools/fortiswire/README.md).

The stock image starts no FortisWire gateway. Preserve generic TUN, UDP, routing, firewall and provider support. Distinguish container checks from guest boots. Keep testing isolated unless the current task authorizes a dedicated staging host. Verify cleanup after any staging run.
