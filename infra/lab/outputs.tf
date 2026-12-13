# Values Terraform prints after `apply` (and on demand with `terraform output`).

output "resource_group" {
  value = azurerm_resource_group.lab.name
}

output "location" {
  value = azurerm_resource_group.lab.location
}

output "brain_public_ip" {
  value = azurerm_public_ip.brain.ip_address
}

output "brain_private_ip" {
  description = "Agents on other lab VMs use this address."
  value       = azurerm_network_interface.brain.private_ip_address
}

output "ssh_brain" {
  description = "Log in to the Brain VM."
  value       = "ssh -i ~/.ssh/vectorone_lab ${var.admin_username}@${azurerm_public_ip.brain.ip_address}"
}

output "ssh_tunnel_console" {
  description = "Run this, then open http://localhost:5173 in your browser."
  value       = "ssh -i ~/.ssh/vectorone_lab -N -L 5173:127.0.0.1:5173 -L 8000:127.0.0.1:8000 ${var.admin_username}@${azurerm_public_ip.brain.ip_address}"
}
