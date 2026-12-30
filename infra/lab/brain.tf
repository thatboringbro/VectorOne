# The Brain VM: Ubuntu running the Brain, the Console and (optionally) Wazuh.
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
    storage_account_type = "StandardSSD_LRS" # cheap, but fast enough for npm and Wazuh
    disk_size_gb         = 64                # Wazuh's packages and indexes need more than the default 30
  }

  # Which OS image to start from: Ubuntu 24.04 LTS, latest patch.
  source_image_reference {
    publisher = "Canonical"
    offer     = "ubuntu-24_04-lts"
    sku       = "server"
    version   = "latest"
  }

  # cloud-init: a script the VM runs on its first boot. templatefile() fills the
  # placeholders in the file. It installs everything and starts it.
  # It carries the lab's generated passwords (secrets.tf). They are also in
  # Terraform's state in plain text, which is why state is ignored by git. Never put
  # a real secret, such as your VirusTotal key, here: add those on the VM.
  # Changing anything in here makes Terraform rebuild the VM.
  custom_data = base64encode(templatefile("${path.module}/cloud-init/brain.yaml", {
    settings = base64encode(join("", [for name, value in {
      ADMIN_USER       = var.admin_username
      REPO_URL         = var.repo_url
      REPO_BRANCH      = var.repo_branch
      AGENT_TOKEN      = random_password.agent_token.result
      ANALYST_EMAIL    = var.analyst_email
      ANALYST_PASSWORD = random_password.analyst.result
      ENABLE_WAZUH     = var.enable_wazuh
      WAZUH_VERSION    = var.wazuh_version
    } : "${name}='${value}'\n"]))
    files = {
      "/opt/vectorone-lab/brain-setup.sh"         = local.lab_files["scripts/brain-setup.sh"]
      "/opt/vectorone-lab/wazuh-setup.sh"         = local.lab_files["scripts/wazuh-setup.sh"]
      "/opt/vectorone-lab/vectorone_decoders.xml" = local.lab_files["wazuh/vectorone_decoders.xml"]
      "/opt/vectorone-lab/vectorone_rules.xml"    = local.lab_files["wazuh/vectorone_rules.xml"]
      "/opt/vectorone-lab/patch_pipeline.py"      = local.lab_files["wazuh/patch_pipeline.py"]
      "/usr/local/bin/lab-check"                  = local.lab_files["scripts/lab-check.sh"]
    }
  }))

  # Enables the serial console in the portal: a way in even when the network is
  # broken (handy when testing host isolation). Empty block = Azure-managed storage.
  boot_diagnostics {}
}
