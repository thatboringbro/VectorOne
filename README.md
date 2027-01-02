# VectorOne

[![Release](https://img.shields.io/badge/release-v1.2.0-blue)](https://github.com/thatboringbro/VectorOne/releases)
[![CI](https://github.com/thatboringbro/VectorOne/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/thatboringbro/VectorOne/actions/workflows/ci.yml)
[![.NET 8](https://img.shields.io/badge/.NET-8.0-512BD4?logo=dotnet&logoColor=white)](https://dotnet.microsoft.com/)
[![FastAPI](https://img.shields.io/badge/API-FastAPI-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![React](https://img.shields.io/badge/UI-React-149ECA?logo=react&logoColor=white)](https://react.dev/)
[![Vite](https://img.shields.io/badge/build-Vite-646CFF?logo=vite&logoColor=white)](https://vite.dev/)
[![SQLite](https://img.shields.io/badge/storage-SQLite-003B57?logo=sqlite&logoColor=white)](https://sqlite.org/)

VectorOne is an open-source learning platform for exploring how endpoint agents, a security control plane, and threat-intelligence services work together. It is built for blue-teamers, SOC analysts, and security students who want a practical lab without enterprise licenses or a hosted cloud stack.

Many security labs teach log analysis well, but stop short of showing how endpoint telemetry is collected, evaluated, presented to analysts, and turned into a response action. VectorOne aims to bridge that gap: from static SSH or Wazuh exercises to hands-on, systems-level EDR engineering.

> “The community progresses when elders plant trees whose shade they won't sit under.”


![VectorOne Console listing detections from a Windows and a Linux endpoint](/img/v2/console_detections.png)


## What VectorOne does

- Watches selected high-risk filesystem locations and reports new-file metadata, SHA-256 hashes, and a bounded 256 KB content preview for local inspection.
- Monitors processes: which program ran, what started it, and its command line. The Console shows each one as a process tree.
- Puts file, process, and response activity on one attack timeline.
- Responds to threats by killing a process or isolating an endpoint from the network.
- Collects Microsoft Defender detections from Windows endpoints and shows whether each threat was removed.
- Ships with more than 600 detection rules mapped to MITRE ATT&CK, most of them from the [SigmaHQ](https://github.com/SigmaHQ/sigma) community, and tests every Sigma rule automatically.
- Evaluates local YARA payload rules and Sigma telemetry rules, preserving explainable match evidence alongside enriched MITRE ATT&CK tactics and techniques (via VirusTotal sandbox trees and local metadata heuristics).
- Isolates flagged files non-destructively into an AES-256-GCM encrypted vault on the endpoint, supporting full chain-of-custody audit logs and safe analyst restore or purge workflows.
- Looks up file hashes with VirusTotal and Abuse.ch MalwareBazaar when credentials are configured, then caches results locally in SQLite.
- Normalizes alerts and quarantine actions to ECS 8.11.0 and ships telemetry asynchronously to Splunk HEC, HTTP webhooks, or Syslog.
- Registers agents, tracks endpoint heartbeats (marking agents offline after 180 seconds), and presents fleet health, rule inspection, and response history in a local SOC console.

> **Lab safety:** VectorOne is an educational project, not a hardened production EDR. `quarantine` encrypts the file into a local vault and requires an explicit analyst restore or purge action; purge permanently removes the vault artifact. Run it only on systems and files you are authorized to monitor, preferably in a disposable VM with test data.

## Architecture

VectorOne is a decoupled, three-tier monorepo. The Brain and Console communicate over HTTP; the Agent reports to the Brain and polls it for commands.

| Component | Path | Technology | Responsibility |
| --- | --- | --- | --- |
| **Agent** | [`Agent/VectorOne/`](./Agent/VectorOne/) | C# / .NET 8 Worker Service | Cross-platform background worker for Windows and Linux. Monitors processes and watches the top level of the current user's Downloads and Documents directories, temporary directories, and available startup-related locations; computes SHA-256 and a 256 KB content preview for newly created files; sends telemetry and 60-second heartbeats; polls for analyst commands every 10 seconds; manages encrypted quarantine, process termination, and host isolation. |
| **Brain** | [`Brain/VectorOneBackend/`](./Brain/VectorOneBackend/) | Python / FastAPI / SQLite | Local control plane and REST API. Maintains agent and analyst registries, event and command data, cached threat intelligence, local YARA/Sigma rules, quarantine audit history, structured JSONL operational logs (`Brain/logs/vectorone.jsonl`), and asynchronous ECS SIEM forwarding. |
| **SOC Console** | [`Console/`](./Console/) | React 19 / TypeScript / Vite | Analyst interface, in light (default) or dark mode, for detection events, process trees, the attack timeline, explainable rule matches, live rule inspection, quarantine vault management, SIEM delivery status, endpoint fleet status, and response history. Styling is implemented in the project's CSS files; Tailwind is not currently configured. |

The Agent skips common partial-download and temporary files, hidden dotfiles, and selected development/cache directories. File response commands are accepted only for paths under the agent's watched locations. The Console and Brain refresh event, fleet, and history views periodically.

### Data and response flow

1. The Agent detects a new file in a watched directory and reports its path, metadata, device identity, SHA-256 hash, and bounded 256 KB content preview to the Brain. It also reports process starts and exits with the program path, parent process, command line, and user.
2. The Brain evaluates the file preview against local YARA rules and file and process telemetry against Sigma rules, queries configured threat-intelligence providers for file hashes, enriches MITRE ATT&CK context, stores results in SQLite, and queues ECS-formatted telemetry for any configured SIEM sink.
3. An authenticated analyst reviews events, process trees, the attack timeline, explainable rule evidence, active rule packs, and fleet health in the Console.
4. An analyst can queue a response: quarantine, restore, or purge a file; kill a process; or isolate an endpoint from the network and release it. The Agent polls for the command, verifies target safety (protected system processes and the Agent itself cannot be killed), carries it out, and logs completion back to the audit trail.

Rule packs are shipped under [`Brain/rules/`](./Brain/rules/) and can be reloaded, inspected, or tested directly through the authenticated API and Console. Add your own rules there; the [`sigmahq`](./Brain/rules/sigma/sigmahq/) folder is generated by `tools/import_sigmahq.py`.

**Investigate:** each detection shows the endpoint, file hash, MITRE ATT&CK techniques, and the exact rule that matched. Threat-intelligence lookups are optional; here the EICAR test file is caught by a local YARA rule alone.

![Detection details for the EICAR test file with the matching YARA rule](/img/v2/console_detection_details.png)

**Respond:** the analyst approves the quarantine, and the Agent moves the file into its encrypted vault.

![Detection list with the EICAR file on the Windows endpoint isolated](/img/v2/console_detection_isolated.png)

### Process monitoring and response

Process monitoring works without administrator rights. The Agent checks the process list every 250 ms, so programs that finish faster than that can be missed. Administrator (or root) rights add two things:

- **Host isolation** on Windows and Linux, which changes the firewall.
- **Short-lived programs on Windows**, which the Agent then catches from kernel process events (ETW). Linux always uses the 250 ms check.

Start VectorOne from an administrator terminal (or with `sudo` on Linux) to enable them.

Try it safely: each command below only sleeps for 90 seconds, but its command line matches a detection rule. Open **Processes**, follow the tree, and kill it.

- Windows: `powershell -EncodedCommand UwB0AGEAcgB0AC0AUwBsAGUAZQBwACAAOQAwAA==` (flagged as an encoded PowerShell command)
- Linux: `bash -c 'sleep 90; true /dev/tcp/127.0.0.1/4444'` (flagged as a reverse shell; it connects nowhere)

If an isolated endpoint loses its Brain, restore its network from an administrator terminal:

```bash
dotnet run --project Agent/VectorOne -- --release-isolation
```

> Process command lines can contain passwords, and the Brain stores them unencrypted. Monitor only systems you are authorized to monitor.

See [the v1.2 design](./docs/v1.2-design.md) for how this works and its known limits.

## API keys and local configuration

API credentials and the shared agent token are configured locally in `Brain/VectorOneBackend/.env`. The repository `.gitignore` excludes `.env`; **do not commit real credentials**. The provided template is [`Brain/VectorOneBackend/.env.example`](./Brain/VectorOneBackend/.env.example).

Run `python configure.py` from the repository root to create the local `.env` file. The setup script generates a secure agent token and prompts for optional provider credentials; leave either prompt blank to skip that provider.

`ABUSE_CH_API_KEY` is sent as the MalwareBazaar `Auth-Key` header. The Brain and Agent read `VECTORONE_AGENT_TOKEN` from the same file; they will not accept agent traffic if it is missing. If a threat-intelligence key is not configured, that provider's lookup is unavailable; the backend can still run, but results will not include that source.

> Keep `.env.example` as a template with placeholders. The `.env` file is the local, ignored configuration file. Restart the Brain and Agent after changing credentials so both processes reload the file.

## SIEM integration (Splunk HEC, HTTP webhook, and syslog)

The Brain normalizes detection and quarantine telemetry to ECS 8.11.0 and ships it through a bounded asynchronous queue, so sink latency does not block Agent ingestion. By default, only malicious/suspicious detections and completed quarantine actions are forwarded. Delivery counters and recent errors are available in the Console's **SIEM & telemetry** view and the authenticated `/api/siem/status` endpoint.

Configure SIEM settings in `Brain/VectorOneBackend/.env`. For Splunk HEC:

```dotenv
SIEM_ENABLED=true
SIEM_TYPE=splunk_hec
SIEM_ENDPOINT_URL=https://localhost:8088/services/collector/event
SIEM_AUTH_TOKEN=your-hec-token
SIEM_INDEX=main
SIEM_VERIFY_TLS=false
SIEM_FORWARD_CLEAN_EVENTS=false
```

- Set `SIEM_VERIFY_TLS=true` for a certificate trusted by the Brain. Disabling verification is intended only for isolated labs using a self-signed Splunk certificate.
- For a generic HTTP/JSON webhook, set `SIEM_TYPE=http_webhook` and `SIEM_ENDPOINT_URL`; `SIEM_AUTH_TOKEN` is optional and, when provided, is sent as a Bearer token.
- For syslog, set `SIEM_TYPE=syslog`, `SIEM_SYSLOG_HOST`, and `SIEM_SYSLOG_PORT` (default `514`); `SIEM_SYSLOG_PROTOCOL` accepts `udp` or `tcp`.
- Set `SIEM_FORWARD_CLEAN_EVENTS=true` to include clean detections and heartbeats as well.

The Console's **Send Test Event** control and authenticated `POST /api/siem/test` endpoint dispatch a synthetic event immediately. Detection details also expose the normalized document through `GET /api/detections/{event_id}/ecs`:

```json
{
  "@timestamp": "2026-01-15T12:30:00Z",
  "ecs": { "version": "8.11.0" },
  "event": { "kind": "alert", "category": ["file", "malware"], "action": "file-detected", "severity": 73, "risk_score": 90 },
  "host": { "name": "lab-host", "id": "agent-01" },
  "file": { "name": "sample.exe", "path": "C:\\Users\\student\\Downloads\\sample.exe", "hash": { "sha256": "..." } },
  "threat": { "technique": { "id": ["T1059"], "name": ["Command and Scripting Interpreter"] }, "tactic": { "name": ["Execution"] } },
  "vectorone": { "event_id": 42, "verdict": "malicious", "vt_stats": {}, "quarantine_id": null, "rule_matches": [] }
}
```

Both EICAR detections from the screenshots above, received by Wazuh over syslog in the [Azure test lab](./infra/lab/README.md):

![Wazuh showing the VectorOne detections from both endpoints](/img/v2/wazuh_siem_logs.png)

## Quick start

### Prerequisites

- Python 3.10 or newer
- [Node.js LTS](https://nodejs.org/) (includes npm; ensure **Add to PATH** is checked during installation)
- .NET 8 SDK (v8.0.428)
  - Windows: [Download the x64 installer](https://builds.dotnet.microsoft.com/dotnet/Sdk/8.0.428/dotnet-sdk-8.0.428-win-x64.exe)
  - Linux / macOS: use the official [Microsoft .NET Install Scripts](https://dotnet.microsoft.com/en-us/download/dotnet/scripts) and add `$HOME/.dotnet` to your `PATH`:
```bash
curl -sSL https://builds.dotnet.microsoft.com/dotnet/scripts/v1/dotnet-install.sh | bash -s -- --channel 8.0
echo 'export DOTNET_ROOT=$HOME/.dotnet' >> ~/.bashrc
echo 'export PATH=$PATH:$DOTNET_ROOT:$DOTNET_ROOT/tools' >> ~/.bashrc
source ~/.bashrc
```
- Optional: API credentials for VirusTotal and Abuse.ch MalwareBazaar
- For safely testing response actions: a disposable VM or test machine with nonessential sample files

### 1. Configure VectorOne

```bash
python configure.py
```

The script creates the Brain virtual environment, installs Brain and Console dependencies, restores Agent packages, writes `Brain/VectorOneBackend/.env`, and can create your first analyst account immediately. It requires Python 3.10+, Node.js/npm, and the .NET 8 SDK.

### 2. Start the platform

```bash
python vector_one.py start
```

The controller launches the Brain, Console, and Agent together. Press Ctrl+C or run `python vector_one.py stop` when done. The Console URL is typically [http://localhost:5173](http://localhost:5173), and the Brain API documentation is at [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs).

To spread the components over several machines, choose what each one runs. `0.0.0.0` makes the Brain accept unencrypted connections from other machines, so use it only on a trusted private network:

```bash
python vector_one.py start --only brain console --brain-host 0.0.0.0
python vector_one.py start --only agent
```

[infra/lab](infra/lab/README.md) builds such a setup in Azure, with a Windows and a Linux endpoint and Wazuh.

If you skip the prompted analyst setup during `python configure.py`, you can create one later from another terminal while the platform is running:

```bash
cd Brain/VectorOneBackend
python create_analyst.py
```

Then sign in to the Console. The Agent connects to `http://127.0.0.1:8000` by default; to use another Brain address, add `VECTORONE_API_URL` with the full telemetry endpoint to `Brain/VectorOneBackend/.env`.

> If you plan to isolate that endpoint, write the Brain's address as an IPv4 address (for example `http://10.0.0.5:8000/api/telemetry`), not a hostname. Isolation blocks DNS, so the Agent refuses to isolate a host whose Brain it could only reach by name.

### Optional build and test commands

Run the Agent commands from the repository root:

```bash
# Build the Agent and its tests
dotnet build Agent/VectorOne.sln
dotnet test Agent/VectorOne.sln
```

Run the Console checks from `Console/`:

```bash
cd Console
npm run build
npm run lint
```

Run the Brain tests from `Brain/VectorOneBackend/` with its virtual environment activated:

```bash
cd Brain/VectorOneBackend
source venv/bin/activate
python -m unittest discover -s tests
```

## Design philosophy

### Deterministic path targeting

VectorOne favors transparent, reproducible collection over complex AI/ML scoring. The Agent watches known locations such as Downloads, temporary directories, and available startup-related directories. This keeps the learning loop approachable: analysts can see which file activity produced an event and trace its hash through the system.

### A simple, observable control plane

The Brain is local-first. SQLite keeps event, endpoint, analyst-session, command, quarantine audit, and threat-intelligence data in a single file, making the system easier to run and inspect without provisioning a cloud database.

### Rate-conscious threat intelligence

Hash lookups are made against VirusTotal and MalwareBazaar when their API keys are configured. Results and sandbox MITRE context are cached by file hash in the local database, limiting repeat provider calls and making free-tier API usage more practical.

### Clear fleet liveness

Agents send heartbeats every 60 seconds. The Brain and Console use a 180-second timeout to classify a registered agent as offline, giving the UI a clear and understandable liveness rule.

## Roadmap

Planned directions for future releases and community contributions:

- Pluggable multi-provider threat intelligence consensus (e.g., AlienVault OTX, custom offline IOC lists) and verdict-aware cache TTL expiration policies.
- Network connection telemetry.
- Containerized deployment (`docker-compose`) for one-command Brain + Console evaluation.

## Contributing

Contributions that improve portability, detection transparency, safe response workflows, documentation, or tests are welcome. Please open an issue to discuss a larger feature before starting implementation. When contributing, include the steps needed to reproduce behavior and tests for changes where practical.

## License

Copyright © 2026 Gbolahan Joel Adeoye (thatboringbro)

VectorOne is licensed under the [GNU General Public License v3.0](./LICENSE). You may use, study, change, and share it, including commercially. If you distribute a modified version, you must share its source code under the same license.

The rules in [`Brain/rules/sigma/sigmahq/`](./Brain/rules/sigma/sigmahq/) belong to their authors and use the [Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License). Technique names come from MITRE ATT&CK®. © The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.

## Contact

You can also reach me via the following social media pages:

[X (formerly Twitter)](https://x.com/thatboringbro)

[LinkedIn](https://www.linkedin.com/in/gbolahan-joel-adeoye-0551bb2a1/)