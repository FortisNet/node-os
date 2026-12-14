# Provision a Node OS Droplet with a state volume

Use this Terraform configuration for a new x86-64 Droplet with a verified
`state-volume`, `no-apk`, or `no-apk-busybox` image. For an existing
single-disk node, follow the [migration and rollback runbook](../../docs/state-volume-rollout.md).

Upload the [verified QCOW2](../../docs/releasing.md) as a DigitalOcean custom
image in the intended region. Register the operator's SSH key and get the
numeric image and key IDs with `doctl compute image list` and
`doctl compute ssh-key list`. Authenticate the Terraform DigitalOcean
provider using `DIGITALOCEAN_TOKEN` in your shell.

From this directory, place your deployment values in `terraform.tfvars`.

```hcl
name           = "fortis-london"
region         = "lon1"
size           = "s-1vcpu-1gb"
image_id       = 12345
ssh_key_ids    = [67890]
state_size_gib = 10
```

Use a separate Terraform state for each Droplet. Store it securely. Review
the plan and apply it.

```sh
terraform init
terraform plan -out=node.tfplan
terraform apply node.tfplan
```

Terraform creates the volume in the Droplet's region, formats it as ext4
with the `fortis-state` label, and sends its ID in the Droplet create
request. Node OS mounts it at `/var/lib/fortis` before starting the Node.
Terraform protects the volume against deletion by a plan. Retain an
independent backup of the volume and keep the Terraform state.

Wait for `https://PUBLIC_IP/health.json` to return HTTP 200. Check the
SSH host-key fingerprint in the DigitalOcean Recovery Console before
connecting for the first time. Verify that `/var/lib/fortis` is mounted
and that the Node identity is present.
