# VectorOne test lab

Terraform code that builds three VMs in Azure:

| VM | Runs | Size |
| --- | --- | --- |
| Brain | Brain, Console, Wazuh | 2 vCPU, 16 GB |
| Windows endpoint | Agent, on Windows Server 2022 | 2 vCPU, 4 GB |
| Linux endpoint | Agent, on Ubuntu 24.04 | 2 vCPU, 1 GB |

It uses 6 vCPUs, the whole regional quota of a student subscription, and costs roughly $0.25 per hour while it exists. **Nothing shuts down on its own: run `terraform destroy` when you are done.**

## One-time setup

On Windows, in PowerShell:

```powershell
winget install Hashicorp.Terraform Microsoft.AzureCLI
ssh-keygen -t ed25519 -f "$HOME\.ssh\vectorone_lab"
cd infra\lab
Copy-Item terraform.tfvars.example terraform.tfvars   # then put your IP in it
terraform init
```

The default sizes fit a student subscription's limits in `spaincentral`. For another region or size, check both of these first; the size's family and "Total Regional vCPUs" each need room:

```powershell
az login
az vm list-skus --location spaincentral --size Standard_E2_v4 --output table   # Restrictions should be "None"
az vm list-usage --location spaincentral --output table                        # E2_v4 is in the "Ev4" family
```

If Azure has no capacity for the Brain's size, add `brain_vm_size = "Standard_B2as_v2"` (8 GB) to `terraform.tfvars`.

## Start

The VMs download the code from GitHub, so **push the branch you want to test first**. It is set by `repo_branch` (default `feature/azure-lab`).

```powershell
az login
$env:ARM_SUBSCRIPTION_ID = az account show --query id -o tsv
terraform apply
```

`apply` waits for the Windows endpoint. The Linux VMs keep installing after it returns, and Wazuh is the slowest part. To follow along, use the `ssh_brain` command it prints, then:

```bash
tail -f /var/log/cloud-init-output.log   # ends with "Brain setup finished"
sudo lab-check                           # tests the Brain, Console, Agents and Wazuh
```

## Use

Run the printed `ssh_tunnel` command and leave it open:

| What | Where | Login |
| --- | --- | --- |
| Console | <http://localhost:5173> | `console_login`, and `terraform output -raw console_password` |
| Wazuh | <https://localhost:8443> (accept the certificate warning) | `cat ~/wazuh-login.txt` on the Brain |
| Windows desktop | Remote Desktop to `localhost:33389` | `vectorone`, and `terraform output -raw windows_password` |

VectorOne alerts in Wazuh: **Threat Hunting**, filter `rule.groups: vectorone`. The original fields are under `data.ecs`.

- **Trigger a detection:** put a test file in `Downloads` or `Documents` of the `vectorone` user. On Windows, Microsoft Defender may remove well-known test files such as EICAR before the Agent sees them.
- **VirusTotal and abuse.ch keys:** add them to `~/VectorOne/Brain/VectorOneBackend/.env` on the Brain, then `sudo systemctl restart vectorone`. Do not put them in Terraform.
- **An isolated endpoint** accepts connections only from the Brain. Remote Desktop still works because the tunnel goes through the Brain. For the Linux endpoint, use the Azure serial console, or release it from the Console.
- **Your IP changed:** update `allowed_ips` and run `terraform apply`.

## Stop

```powershell
terraform destroy
```

Keep `terraform.tfstate` until this finishes: it is how Terraform knows what to delete. If it is ever lost, delete the `vectorone-lab-rg` resource group in the Azure portal.

## If something fails

| Machine | Log |
| --- | --- |
| Brain, Linux endpoint | `/var/log/cloud-init-output.log`, then `journalctl -u vectorone` |
| Windows endpoint | `C:\VectorOne-setup.log`, then `C:\VectorOne-agent.log` |
