# The two endpoints VectorOne protects: one Windows, one Linux. Each runs only the
# Agent and reports to the Brain over the private network.

locals {
  agents = {
    windows = var.windows_agent_private_ip
    linux   = var.linux_agent_private_ip
  }
}

# for_each creates one copy per entry in local.agents.
# Azure gives new networks no internet access by default, so each endpoint needs a
# public IP to download its tools. The firewall still blocks everything inbound
# except SSH from your own IPs.
resource "azurerm_public_ip" "agent" {
  for_each            = local.agents
  name                = "${var.prefix}-${each.key}-agent-pip"
  location            = azurerm_resource_group.lab.location
  resource_group_name = azurerm_resource_group.lab.name
  allocation_method   = "Static"
  sku                 = "Standard"
  tags                = azurerm_resource_group.lab.tags
}

resource "azurerm_network_interface" "agent" {
  for_each            = local.agents
  name                = "${var.prefix}-${each.key}-agent-nic"
  location            = azurerm_resource_group.lab.location
  resource_group_name = azurerm_resource_group.lab.name
  tags                = azurerm_resource_group.lab.tags

  ip_configuration {
    name                          = "internal"
    subnet_id                     = azurerm_subnet.lab.id
    private_ip_address_allocation = "Static"
    private_ip_address            = each.value
    public_ip_address_id          = azurerm_public_ip.agent[each.key].id
  }
}

# --- Linux endpoint -----------------------------------------------------------

resource "azurerm_linux_virtual_machine" "agent" {
  name                  = "${var.prefix}-linux-agent"
  computer_name         = "linux-agent"
  location              = azurerm_resource_group.lab.location
  resource_group_name   = azurerm_resource_group.lab.name
  size                  = var.linux_agent_vm_size
  network_interface_ids = [azurerm_network_interface.agent["linux"].id]
  tags                  = azurerm_resource_group.lab.tags

  admin_username = var.admin_username
  admin_ssh_key {
    username   = var.admin_username
    public_key = file(pathexpand(var.ssh_public_key_path))
  }

  os_disk {
    caching              = "ReadWrite"
    storage_account_type = "StandardSSD_LRS"
  }

  source_image_reference {
    publisher = "Canonical"
    offer     = "ubuntu-24_04-lts"
    sku       = "server"
    version   = "latest"
  }

  custom_data = base64encode(templatefile("${path.module}/cloud-init/linux-agent.yaml", {
    settings = base64encode(join("", [for name, value in {
      ADMIN_USER  = var.admin_username
      REPO_URL    = var.repo_url
      REPO_BRANCH = var.repo_branch
      AGENT_TOKEN = random_password.agent_token.result
      BRAIN_IP    = var.brain_private_ip
    } : "${name}='${value}'\n"]))
    setup_script = local.lab_files["scripts/linux-agent-setup.sh"]
  }))

  boot_diagnostics {}
}

# --- Windows endpoint ---------------------------------------------------------

resource "azurerm_windows_virtual_machine" "agent" {
  name                  = "${var.prefix}-windows-agent"
  computer_name         = "windows-agent" # Windows allows at most 15 characters
  location              = azurerm_resource_group.lab.location
  resource_group_name   = azurerm_resource_group.lab.name
  size                  = var.windows_agent_vm_size
  network_interface_ids = [azurerm_network_interface.agent["windows"].id]
  tags                  = azurerm_resource_group.lab.tags

  admin_username = var.admin_username
  admin_password = random_password.windows_admin.result

  os_disk {
    caching              = "ReadWrite"
    storage_account_type = "StandardSSD_LRS"
    disk_size_gb         = 64
  }

  # "smalldisk" images fit a 64 GB disk; the normal ones need (and bill) 127 GB.
  source_image_reference {
    publisher = "MicrosoftWindowsServer"
    offer     = "WindowsServer"
    sku       = "2022-datacenter-azure-edition-smalldisk"
    version   = "latest"
  }

  # Windows has no cloud-init: Azure only saves this to C:\AzureData\CustomData.bin.
  # The extension below runs it.
  custom_data = base64encode(templatefile("${path.module}/scripts/windows-agent-setup.ps1.tftpl", {
    archive_url    = "${trimsuffix(var.repo_url, ".git")}/archive/refs/heads/${var.repo_branch}.zip"
    agent_token    = random_password.agent_token.result
    brain_ip       = var.brain_private_ip
    admin_username = var.admin_username
    admin_password = random_password.windows_admin.result
  }))

  boot_diagnostics {}
}

# Runs the setup script. Unlike cloud-init, Terraform waits for it, so `apply`
# takes several minutes here.
resource "azurerm_virtual_machine_extension" "windows_setup" {
  name                 = "vectorone-setup"
  virtual_machine_id   = azurerm_windows_virtual_machine.agent.id
  publisher            = "Microsoft.Compute"
  type                 = "CustomScriptExtension"
  type_handler_version = "1.10"
  tags                 = azurerm_resource_group.lab.tags

  protected_settings = jsonencode({
    commandToExecute = "copy /y C:\\AzureData\\CustomData.bin C:\\AzureData\\setup.ps1 && powershell -NoProfile -ExecutionPolicy Bypass -File C:\\AzureData\\setup.ps1"
  })
}
