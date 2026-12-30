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

locals {
  ssh_key = trimsuffix(var.ssh_public_key_path, ".pub")
  brain   = "${var.admin_username}@${azurerm_public_ip.brain.ip_address}"
}

output "ssh_brain" {
  description = "Log in to the Brain VM. Then `sudo lab-check` tests the whole lab."
  value       = "ssh -i ${local.ssh_key} ${local.brain}"
}

output "ssh_linux_agent" {
  description = "Log in to the Linux endpoint."
  value       = "ssh -i ${local.ssh_key} ${var.admin_username}@${azurerm_public_ip.agent["linux"].ip_address}"
}

output "ssh_tunnel" {
  description = "Keep this running, then open the Console at http://localhost:5173, Wazuh at https://localhost:8443, and remote desktop to localhost:33389."
  value       = "ssh -i ${local.ssh_key} -N -L 5173:localhost:5173 -L 8000:127.0.0.1:8000 -L 8443:127.0.0.1:443 -L 33389:${var.windows_agent_private_ip}:3389 ${local.brain}"
}

output "console_login" {
  value = var.analyst_email
}

# Hidden in normal output. Print one with, for example:
#   terraform output -raw console_password
output "console_password" {
  value     = random_password.analyst.result
  sensitive = true
}

output "windows_password" {
  description = "Remote desktop password for the Windows endpoint. The user name is admin_username."
  value       = random_password.windows_admin.result
  sensitive   = true
}
