# C++23 production code

Implement production code in C++23 only. This includes services, agents,
scheduled jobs and any program invoked by the system, even under tools/.
Use Python only for tests and offline helper tools. Never ship it as a
runtime dependency. Do not introduce Go sources or a Go toolchain.

For any other language or exception, first explain why C++23 is insufficient,
identify the affected files and scope, and wait for explicit user approval.
Existing code or a previous narrow exception does not grant general approval.
Continue independent C++23 work while waiting.

# FortisWire tasks

For VPN work, read the sibling guide at `../fortiswire/docs/FortisWire-agent-guide.md` (FortisWire repository, `main` branch). Start locally with the [kernel integration guide](docs/fortiswire-kernel-check.md), [provider matrix](CLOUD_PROVIDERS_REQUIREMENTS.md) and [gateway lab](tools/fortiswire/README.md).

The stock image starts no FortisWire gateway. Preserve generic TUN, UDP, routing, firewall and provider support. Distinguish container checks from guest boots. Keep testing isolated unless the current task authorizes a dedicated staging host. Verify cleanup after any staging run.
