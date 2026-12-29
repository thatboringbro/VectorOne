# The Brain VM: Ubuntu running the Brain, the Console and a Linux Agent.
# Notice how blocks refer to each other (azurerm_subnet.lab.id, ...). Terraform
# reads those references to work out the order to create things in.

# A public IP so you can SSH in. Standard SKU costs ~$3-4/month while it exists,
# so it is destroyed together with the lab.

resource "azurerm_public_ip" "brain" {
  name                = "${var.prefix}-brain-pip"
  location            = azurerm_resource_group.lab.location
  resource_group_name = azurerm_resource_group.lab.name
  allocation_method   = "Static"
  sku                 = "Standard"
  tags                = azurerm_resource_group.lab.tags
}

# The VM's network card: a fixed private IP in the subnet, plus the public IP.
resource "azurerm_network_interface" "brain" {
  name                = "${var.prefix}-brain-nic"
  location            = azurerm_resource_group.lab.location
  resource_group_name = azurerm_resource_group.lab.name
  tags                = azurerm_resource_group.lab.tags

  ip_configuration {
    name                          = "internal"
    subnet_id                     = azurerm_subnet.lab.id
    private_ip_address_allocation = "Static"
    private_ip_address            = var.brain_private_ip
    public_ip_address_id          = azurerm_public_ip.brain.id
  }
}

resource "azurerm_linux_virtual_machine" "brain" {
  name                  = "${var.prefix}-brain"
  computer_name         = "brain-vm"
  location              = azurerm_resource_group.lab.location
  resource_group_name   = azurerm_resource_group.lab.name
  size                  = var.brain_vm_size
  network_interface_ids = [azurerm_network_interface.brain.id]
  tags                  = azurerm_resource_group.lab.tags

  # Key-only login: password login is disabled by default when a key is given.
  admin_username = var.admin_username
  admin_ssh_key {
    username   = var.admin_username
    public_key = file(pathexpand(var.ssh_public_key_path))
  }

  os_disk {
    caching              = "ReadWrite"
    storage_account_type = "StandardSSD_LRS" # cheap, but fast enough for npm/dotnet builds
  }

  # Which OS image to start from: Ubuntu 24.04 LTS, latest patch.
  source_image_reference {
    publisher = "Canonical"
    offer     = "ubuntu-24_04-lts"
    sku       = "server"
    version   = "latest"
  }

  # cloud-init: a script the VM runs on its first boot. templatefile() fills the
  # ${...} placeholders in the file. It installs the tools and clones the repo.
  # It holds NO secrets: custom_data is stored in plain text in Terraform's state.
  custom_data = base64encode(templatefile("${path.module}/cloud-init/brain.yaml", {
    admin_username = var.admin_username
    repo_url       = var.repo_url
    repo_branch    = var.repo_branch
  }))

  # Enables the serial console in the portal: a way in even when the network is
  # broken (handy when testing host isolation). Empty block = Azure-managed storage.
  boot_diagnostics {}
}
