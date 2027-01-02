# Changelog

## 2.0.0 (unreleased)

### Added

- 626 community detection rules from [SigmaHQ](https://github.com/SigmaHQ/sigma) for Windows and Linux, each mapped to MITRE ATT&CK. Every alert names the rule's author.
- Microsoft Defender detections from Windows endpoints, with their outcome, in the Console, the attack timeline, and the SIEM. Turning Defender's protection off is reported too.
- Renamed Windows programs are recognized by the original name stored inside them.
- Names and tactics for all MITRE ATT&CK techniques, instead of ten.
- Search, filters, and rule authors on the Detection rules page.
- Continuous integration checks that every Sigma rule works, that everyday activity raises no alert, and that recorded attacks are caught.
- Light mode for the Console, now the default, with a switch in the top bar and on the sign-in page.

### Changed

- The starter rules raise fewer false alarms. Ordinary scripts, notes, and disk images in Downloads are no longer malicious, and running `whoami` alone no longer raises an alert.
- Rules that need data the Agent does not collect are marked as not active, with the reason.
- Checking a process against a rule is much faster, and the database stays available while rules run.

### Fixed

- Rules could not match some Windows programs that exited before the Agent could inspect them.

## 1.2.0 (unreleased)

### Added

- Process monitoring on Windows and Linux, with eight starter Sigma process rules.
- Process tree and attack timeline views in the Console.
- Response actions: kill a process, isolate an endpoint, and release it.
- GNU GPLv3 license.
- Continuous integration for the Brain, Agent, and Console.
- `vector_one.py start --only` runs selected components, and `--brain-host` lets the Brain accept Agents on other machines.
- Terraform test lab in Azure with a Windows and a Linux endpoint and Wazuh.

### Fixed

**Agent**

- Files that arrive by rename, including browser downloads, were never reported.
- Files still being written could be skipped or hashed too early.
- Events were lost while the Brain was unavailable.
- File contents were written to the Agent log.
- A restore command could write outside the watched folders.
- File events named the account running the Agent instead of the file's owner.

**Brain**

- Several Sigma features were ignored or evaluated incorrectly. Unsupported rules are now reported instead of silently never matching.
- A file unknown to VirusTotal was treated as a failed lookup.
- `create_analyst.py` crashed after creating the account.

**Console**

- Long MITRE ATT&CK lists stretched the event table and details.
- Timestamps mixed time zones; they are now local time.
- A brief network failure signed the analyst out, while an expired session did not.
- Response history never counted completed actions.
- "Brain link active" was shown even when the Brain was unreachable.
- The SIEM page claimed TLS verification for unencrypted connections and showed two conflicting queue counts.

**Launcher and tests**

- After a crash, `vector_one.py` refused to start again on Windows.
- `dotnet test Agent/VectorOne.sln` ran no tests.

### Security

- The Brain database is no longer tracked by Git.
