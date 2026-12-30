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
    condition     = length(var.allowed_ips) > 0 && alltrue([for ip in var.allowed_ips : can(cidrhost(ip, 0))])
    error_message = "Set at least one valid CIDR range, e.g. \"203.0.113.5/32\". Without it you could not log in to the lab."
  }
}

# --- Access -------------------------------------------------------------------

variable "admin_username" {
  description = "Login name on all three VMs."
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
  description = "VM size for the Brain. E2_v4 = 2 vCPU, 16 GiB, so Wazuh has room. Student subscriptions have no quota for the newer 16 GiB sizes. If Azure is out of capacity, use Standard_B2as_v2 (8 GiB). Your quota is 6 vCPUs per region in total."
  type        = string
  default     = "Standard_E2_v4"
}

variable "brain_private_ip" {
  description = "Fixed private IP of the Brain. Agents and host isolation need an IP, not a hostname."
  type        = string
  default     = "10.10.1.10"
}

# --- Wazuh (SIEM) -------------------------------------------------------------

variable "enable_wazuh" {
  description = "Install Wazuh on the Brain VM and forward VectorOne's alerts to it. Set to false for a quicker start."
  type        = bool
  default     = true
}

variable "wazuh_version" {
  description = "Wazuh release series to install."
  type        = string
  default     = "4.14"
}

variable "analyst_email" {
  description = "Login for the VectorOne Console. It does not need to be a real address."
  type        = string
  default     = "analyst@vectorone.lab"
}

# --- Endpoints ----------------------------------------------------------------

variable "windows_agent_vm_size" {
  description = "VM size for the Windows endpoint. B2als_v2 = 2 vCPU, 4 GiB."
  type        = string
  default     = "Standard_B2als_v2"
}

variable "linux_agent_vm_size" {
  description = "VM size for the Linux endpoint. B2ats_v2 = 2 vCPU, 1 GiB: it runs nothing but the Agent."
  type        = string
  default     = "Standard_B2ats_v2"
}

variable "windows_agent_private_ip" {
  description = "Fixed private IP of the Windows endpoint."
  type        = string
  default     = "10.10.1.20"
}

variable "linux_agent_private_ip" {
  description = "Fixed private IP of the Linux endpoint."
  type        = string
  default     = "10.10.1.21"
}

# --- Budget -------------------------------------------------------------------

variable "budget_alert_email" {
  description = "Where Azure emails spending alerts. Leave empty for no alerts. Alerts never stop or delete anything."
  type        = string
  default     = ""
}

variable "monthly_budget" {
  description = "Monthly amount, in your subscription's currency, that the alerts are a percentage of."
  type        = number
  default     = 50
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
  default     = "feature/azure-lab"
}
