# Security policy

## Reporting a vulnerability

Use the private GitHub Security Advisory form at [Report a vulnerability](https://github.com/draarivpatel-ui/blast-radius-zero/security/advisories/new). Do not open a public issue, pull request or discussion with exploit details.

Never include a live secret, token, cookie, private key, victim hostname or proprietary payload in a report. Use synthetic values and redacted transcripts.

## Supported versions

| Version | Status |
| --- | --- |
| latest `main` | Supported |

Security fixes are applied to the latest state of the default branch.

## Scope

This policy covers the static Blast Radius Zero browser application, its policy-engine and manifest-gate JavaScript, remediation workflow, telemetry handling, and the Python validation helpers in this repository.

In scope:

- A cross-site scripting or HTML injection path through scenario data, policy output, remediation state, telemetry output, imports or report rendering.
- A policy-engine or manifest-gate bypass that marks a prohibited action, unsafe permission or excessive blast radius as allowed.
- A graph, containment or remediation calculation flaw that causes misleading safety output or hides a required control.
- A telemetry or export flaw that sends local data off the device, injects spreadsheet or markup control characters, or misrepresents user consent.
- A validation-helper flaw that makes the repository test harness execute attacker-controlled code outside its documented local test boundary.

Out of scope:

- Browser vulnerabilities, operating system compromise or physical access to the machine.
- Damage caused by modified copies of the static application that do not come from this repository.
- Demonstration scenarios that are intentionally insecure input fixtures, unless a report shows the application failing to isolate or label them.

## Coordinated disclosure

- Acknowledgment: within 3 business days.
- Initial triage: within 14 calendar days.
- Fix or mitigation target: within 90 calendar days for confirmed reports.
- Coordinated public disclosure: up to 90 days by default, adjusted by mutual agreement when exploitation or user risk requires a different date.
