# Inputs: values you can change without editing the rest of the code.
# Override one on the command line (-var="location=francecentral") or in a
# terraform.tfvars file, which is ignored by git.

variable "location" {
  description = "Azure region. Your student subscription only allows: germanywestcentral, francecentral, italynorth, spaincentral, austriaeast."
  type        = string
  default     = "spaincentral" # germanywestcentral, francecentral and italynorth offer no B-series sizes to student subscriptions

  # Fails at `plan` time, before anything is sent to Azure.
  validation {
    condition     = contains(["germanywestcentral", "francecentral", "italynorth", "spaincentral", "austriaeast"], var.location)
    error_message = "That region is blocked by your subscription's policy."
  }
}

variable "prefix" {
  description = "Short name used at the start of every resource name."
  type        = string
  default     = "vectorone-lab"
}

variable "allowed_ips" {
  description = "Public IP ranges (CIDR, e.g. \"203.0.113.5/32\") allowed to reach the lab. Set your own in terraform.tfvars."
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for ip in var.allowed_ips : can(cidrhost(ip, 0))])
    error_message = "Each entry must be a valid CIDR range, e.g. \"203.0.113.5/32\"."
  }
}

# --- Access -------------------------------------------------------------------

variable "admin_username" {
  description = "Login name on the Linux VMs."
  type        = string
  default     = "vectorone"
}

variable "ssh_public_key_path" {
  description = "Public half of the SSH key Azure installs on Linux VMs (RSA or Ed25519 only)."
  type        = string
  default     = "~/.ssh/vectorone_lab.pub"
}

# --- Brain VM -----------------------------------------------------------------

variable "brain_vm_size" {
  description = "VM size for the Brain. B2als_v2 = 2 vCPU, 4 GiB. Your quota is 6 vCPUs per region in total."
  type        = string
  default     = "Standard_B2als_v2"
}

variable "brain_private_ip" {
  description = "Fixed private IP of the Brain. Agents and host isolation need an IP, not a hostname."
  type        = string
  default     = "10.10.1.10"
}

# --- Code to test -------------------------------------------------------------

variable "repo_url" {
  description = "Git repository the VMs clone."
  type        = string
  default     = "https://github.com/thatboringbro/VectorOne.git"
}

variable "repo_branch" {
  description = "Branch to test. Change it to try a feature branch: -var=\"repo_branch=feature/x\"."
  type        = string
  default     = "release/v1.2"
}
