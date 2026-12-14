mock_provider "digitalocean" {
  mock_resource "digitalocean_volume" {
    override_during = plan
    defaults = {
      id = "61455214-4d20-4610-b1d0-aa8f3d48cd20"
    }
  }
}

variables {
  name           = "node-qa"
  region         = "lon1"
  size           = "s-1vcpu-1gb"
  image_id       = 12345
  ssh_key_ids    = [56789]
  state_size_gib = 8
}

run "attach_formatted_volume_during_creation" {
  command = plan

  assert {
    condition = (
      digitalocean_volume.state.region == digitalocean_droplet.node.region &&
      digitalocean_volume.state.initial_filesystem_type == "ext4" &&
      digitalocean_volume.state.initial_filesystem_label == "fortis-state" &&
      one(digitalocean_droplet.node.volume_ids) == digitalocean_volume.state.id
    )
    error_message = "The Droplet must be created with its formatted state volume in the same region."
  }
}

run "require_an_operator_ssh_key" {
  command = plan

  variables {
    ssh_key_ids = []
  }

  expect_failures = [var.ssh_key_ids]
}
