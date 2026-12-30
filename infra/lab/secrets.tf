# Passwords made up by Terraform for this lab only. They live in the state file
# and disappear with `terraform destroy`.

# Shared by the Brain and the Agents, so the Brain knows who is reporting.
resource "random_password" "agent_token" {
  length  = 64
  special = false
}

# Login for the VectorOne Console.
resource "random_password" "analyst" {
  length  = 20
  special = false
}

# Windows insists on several kinds of characters. Only - and _ are used as symbols
# because the password also passes through a PowerShell script.
resource "random_password" "windows_admin" {
  length           = 24
  override_special = "-_"
  min_lower        = 2
  min_upper        = 2
  min_numeric      = 2
  min_special      = 2
}

# Setup files are sent to the VMs base64-encoded. Windows checkouts of this repo may
# use CRLF line endings, which break Linux scripts, so those are removed first.
locals {
  lab_files = {
    for name in concat(tolist(fileset(path.module, "scripts/*.sh")), tolist(fileset(path.module, "wazuh/*"))) :
    name => base64encode(replace(file("${path.module}/${name}"), "\r\n", "\n"))
  }
}
