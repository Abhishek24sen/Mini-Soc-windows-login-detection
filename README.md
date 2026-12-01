# Mini SOC: Windows Login Detection

![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)
![Platform: Windows](https://img.shields.io/badge/Platform-Windows-0078D4)
![Python](https://img.shields.io/badge/Python-3.9+-3776AB)

A defensive security learning project that collects Windows Security event logs, analyzes authentication activity, identifies repeated failed logons, and generates a concise investigation report.

> This project is a learning tool and investigation aid, not an enterprise SIEM or evidence of compromise.

## Overview

The workflow has two stages:

1. **Collect** relevant Windows Security events with PowerShell.
2. **Analyze** the exported CSV with Python and summarize failed-login sources.

The analyzer uses only the Python standard library and does not require third-party packages.

## Detected Event IDs

| Event ID | Meaning |
|---:|---|
| 4624 | Successful account logon |
| 4625 | Failed account logon |
| 4740 | Account lockout |
| 4634 | Account logoff |

## Requirements

- Windows 10 or Windows 11
- PowerShell
- Python 3.9 or later
- An account authorized to read the Windows Security log

Run PowerShell as Administrator if the collector cannot access the Security log.

## Quick Start

Allow script execution for the current PowerShell process:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

Collect events from the last seven days and analyze the generated CSV:

```powershell
.\scripts\collect_logs.ps1
python .\scripts\analyzer.py
```

Change the collection window by passing a different number of days:

```powershell
.\scripts\collect_logs.ps1 -DaysBack 30
```

Use a custom input, output, or repeated-failure threshold:

```powershell
python .\scripts\analyzer.py `
  --input .\logs\security_events.csv `
  --output .\reports\security_report.txt `
  --threshold 10
```

## Synthetic Demo

The included sample data is fabricated and uses the documentation-only address `192.0.2.10`.

```powershell
python .\scripts\analyzer.py `
  --input .\logs\sample_security_events.csv `
  --output .\reports\sample_report.txt
```

Run the unit tests:

```powershell
python -m unittest discover -s tests -v
```

## Project Structure

```text
mini-soc-windows-login-detection/
|-- scripts/
|   |-- collect_logs.ps1       # Collect Windows Security events
|   `-- analyzer.py            # Parse CSV and generate a text report
|-- logs/
|   `-- sample_security_events.csv
|-- reports/
|   |-- .gitkeep
|   `-- sample_report.txt
|-- tests/
|   `-- test_analyzer.py
|-- .gitignore
|-- LICENSE
`-- README.md
```

## Privacy and Safe Use

- Never publish real Security logs or reports containing real usernames, hostnames, domains, machine names, or internal addresses.
- Use the synthetic sample for public demonstrations.
- Confirm account, host, logon type, time window, and source against other evidence before escalation.
- Run the collector only on systems you own or are explicitly authorized to administer.
- Repeated failures are an investigation lead, not proof of an attack.

## Example Analyst Workflow

1. Validate whether the activity is expected, such as a typo, service account, or scheduled task.
2. Review related events and affected accounts with an authorized administrator.
3. Check account lockout policy and MFA coverage.
4. Preserve relevant evidence and follow the applicable incident-response process.

## License

This project is licensed under the [MIT License](LICENSE).

## Author

**Abhishek Sen** - Cybersecurity and SOC learning project
