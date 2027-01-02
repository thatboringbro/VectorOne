# SigmaHQ rules

626 detection rules from [SigmaHQ](https://github.com/SigmaHQ/sigma), release r2026-07-01, unmodified.
They are written by the authors named in each file and licensed under the
[Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License), not VectorOne's GPLv3.

Do not edit these files: `python -m tools.import_sigmahq` (run from `Brain/VectorOneBackend`) replaces
them. Put your own rules in `Brain/rules/sigma/`. To drop a noisy rule, add it to `EXCLUDED` in
`tools/import_sigmahq.py`.
