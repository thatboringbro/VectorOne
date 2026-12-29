# The things Terraform creates. Each `resource` block is one object in Azure.
# Format: resource "<type>" "<local name>" { settings }
# The local name ("lab") is only how this code refers to it, e.g.
# azurerm_resource_group.lab.name.

# A resource group is a folder for Azure resources. It is free. Every VM, disk and
# network of the lab will go inside it, so `terraform destroy` (or deleting this
# group in the portal) removes the whole lab at once.

resource "azurerm_resource_group" "lab" {
  name     = "${var.prefix}-rg"
  location = var.location

  # Tags are labels; they make the lab easy to spot in the portal and in cost reports.
  tags = {
    project    = "VectorOne"
    purpose    = "testing-lab"
    managed_by = "terraform"
  }
}
