terraform {
  required_version = ">= 1.7.0"

  required_providers {
    digitalocean = {
      source  = "digitalocean/digitalocean"
      version = "~> 2.0"
    }
  }
}

variable "name" {
  description = "Name for the new Node OS Droplet"
  type        = string

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{0,56}[a-z0-9]$", var.name))
    error_message = "Use a lowercase name of 2–58 letters, digits, or hyphens, starting with a letter and ending with a letter or digit."
  }
}

variable "region" {
  description = "DigitalOcean region where the imported image is available"
  type        = string
}

variable "size" {
  description = "DigitalOcean x86-64 Droplet size slug"
  type        = string
}

variable "image_id" {
  description = "DigitalOcean custom image ID for a verified Node OS state-volume QCOW2"
  type        = number

  validation {
    condition     = var.image_id > 0 && floor(var.image_id) == var.image_id
    error_message = "Provide a numeric custom image ID."
  }
}

variable "ssh_key_ids" {
  description = "IDs of operator SSH keys already registered with DigitalOcean"
  type        = list(number)

  validation {
    condition     = length(var.ssh_key_ids) > 0 && alltrue([for id in var.ssh_key_ids : id > 0 && floor(id) == id])
    error_message = "Provide at least one numeric DigitalOcean SSH key ID."
  }
}

variable "state_size_gib" {
  description = "Size of the persistent ext4 volume in GiB"
  type        = number

  validation {
    condition     = var.state_size_gib >= 1 && floor(var.state_size_gib) == var.state_size_gib
    error_message = "Specify a whole storage size in GiB of at least 1."
  }
}

resource "digitalocean_volume" "state" {
  name                     = "${var.name}-state"
  region                   = var.region
  size                     = var.state_size_gib
  initial_filesystem_type  = "ext4"
  initial_filesystem_label = "fortis-state"

  lifecycle {
    prevent_destroy = true
  }
}

resource "digitalocean_droplet" "node" {
  name          = var.name
  region        = var.region
  size          = var.size
  image         = tostring(var.image_id)
  ssh_keys      = [for id in var.ssh_key_ids : tostring(id)]
  volume_ids    = [digitalocean_volume.state.id]
  droplet_agent = false
}

output "ipv4_address" {
  description = "Public IPv4 address of the Node OS Droplet"
  value       = digitalocean_droplet.node.ipv4_address
}

output "state_volume_id" {
  description = "Persistent state volume ID"
  value       = digitalocean_volume.state.id
}
