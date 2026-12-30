# Which Terraform and which "providers" (plugins) this folder needs.
# A provider is the plugin that knows how to talk to one platform's API;
# azurerm is the one for Azure. `terraform init` downloads it into .terraform/.

terraform {
  required_version = ">= 1.6"

  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.0" # any 4.x, never a breaking 5.0 by surprise
    }
    # Generates the lab's passwords, so none are written in the code.
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6"
    }
  }
}

provider "azurerm" {
  # Required by azurerm, even when empty.
  features {}

  # Before Azure lets you create VMs, networks or disks, each service
  # ("resource provider") must be switched on for the subscription.
  # "core" tells Terraform to register the essential ones (Compute, Network,
  # Storage, ...) automatically on the first run.
  resource_provider_registrations = "core"

  # Which subscription to use is read from the ARM_SUBSCRIPTION_ID environment
  # variable, so the ID never has to be written into a file. Login comes from
  # `az login`.
}
