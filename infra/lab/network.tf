# The lab's private network and its firewall.
#
#   Internet ──(only your IPs, only port 22)──► NSG ──► subnet 10.10.1.0/24
#                                                        ├── brain-vm 10.10.1.10
#                                                        ├── windows-agent 10.10.1.20
#                                                        └── linux-agent 10.10.1.21
#
# Machines inside the subnet can talk to each other freely (Azure allows traffic
# within a virtual network by default), which is how Agents will reach the Brain.

# A virtual network (VNet) is your own private address space in Azure.
resource "azurerm_virtual_network" "lab" {
  name                = "${var.prefix}-vnet"
  location            = azurerm_resource_group.lab.location
  resource_group_name = azurerm_resource_group.lab.name
  address_space       = ["10.10.0.0/16"]
  tags                = azurerm_resource_group.lab.tags
}

# A subnet is a slice of the VNet that VMs plug into.
resource "azurerm_subnet" "lab" {
  name                 = "${var.prefix}-subnet"
  resource_group_name  = azurerm_resource_group.lab.name
  virtual_network_name = azurerm_virtual_network.lab.name
  address_prefixes     = ["10.10.1.0/24"]
}

# A network security group (NSG) is Azure's firewall. Rules are checked in
# priority order (lowest number first). Azure appends hidden defaults at the end,
# including "deny all inbound from the internet", so anything not allowed here is
# blocked.
resource "azurerm_network_security_group" "lab" {
  name                = "${var.prefix}-nsg"
  location            = azurerm_resource_group.lab.location
  resource_group_name = azurerm_resource_group.lab.name
  tags                = azurerm_resource_group.lab.tags

  security_rule {
    name                       = "allow-ssh-from-allowed-ips"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "22"
    source_address_prefixes    = var.allowed_ips
    destination_address_prefix = "*"
  }

  # The Console (5173), Brain API (8000), Wazuh (443) and Windows remote desktop
  # (3389) are NOT opened: you reach them through an SSH tunnel (see the outputs),
  # so they never face the internet.
}

# Attach the firewall to the subnet, so it protects every VM in it.
resource "azurerm_subnet_network_security_group_association" "lab" {
  subnet_id                 = azurerm_subnet.lab.id
  network_security_group_id = azurerm_network_security_group.lab.id
}
