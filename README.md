# SOC Log Analyzer

![CI](https://github.com/harsh-bhadriraju/soc-log-analyzer/actions/workflows/ci.yml/badge.svg)

Finds attacks in Linux login logs and maps them to MITRE ATT&CK.

**[Open the live tool](https://harsh-bhadriraju.github.io/soc-log-analyzer/)** and choose "Load sample attack".

Logs are analyzed in the browser and are never uploaded.

**Category:** SOC Analyst Tools

## Problem

Login logs are long, and the few lines that show a break-in are easy to miss.

## Key features

- Finds attacks and ranks them by severity
- Links a successful login to the failures before it
- Suggests a next step for every finding
- Exports findings as CSV

## Technologies

JavaScript, HTML and CSS without libraries. Tested with the Node.js test runner.

## Architecture

```mermaid
flowchart LR
  A[Pasted or opened log] --> B[parseLine]
  B --> C[Detection rules]
  C --> D[Ranked findings]
  D --> E[Table and CSV report]
```

## Installation

Nothing to install. Use the live tool, or run it locally:

```
git clone https://github.com/harsh-bhadriraju/soc-log-analyzer.git
cd soc-log-analyzer
python -m http.server 8000
```

Then open http://localhost:8000.

## Screenshot

![Findings from the sample log](screenshots/findings.png)

## Detection rules

| Finding | Rule | ATT&CK |
|---|---|---|
| Brute force | 5 or more failures from one address in 10 minutes | T1110.001 |
| Password spraying | The same, across 4 or more accounts | T1110.003 |
| Login after repeated failures | Success from an address with 5 or more failures in the hour before | T1078 |
| Direct root login | Any accepted root login | T1078.003 |
| New account created | `useradd` entry | T1136.001 |
| Root shell through sudo | `sudo` starting a shell | T1548.003 |

## Limitations

- Reads OpenSSH, sudo and useradd entries in auth.log or secure format only.
- Attackers who go slowly or use many addresses can stay below the limits.
- Administrators can trigger the last three rules during normal work.
- Logs that cross from December to January without a year may be ordered wrongly.
- The sample log is made up.

## Tests

Needs Node.js 18 or newer: `node --test`

## Interview preparation

A beginner-friendly explanation of the code is in [INTERVIEW_PREPARATION.md](INTERVIEW_PREPARATION.md).

## Ethical and legal notice

For education and defense only. Analyze only logs, links and data that you own or have permission to use.

## License

[MIT](LICENSE)
