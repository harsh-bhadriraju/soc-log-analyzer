# SOC Log Analyzer

Finds attacks in Linux login logs and maps them to MITRE ATT&CK.

**[Open the live tool](https://harsh-bhadriraju.github.io/soc-log-analyzer/)** and choose "Load sample attack".

Logs are analyzed in the browser and are never uploaded.

## Detection rules

| Finding | Rule | ATT&CK |
|---|---|---|
| Brute force | 5 or more failures from one address in 10 minutes | T1110.001 |
| Password spraying | The same, across 4 or more accounts | T1110.003 |
| Login after repeated failures | Success from that address within 1 hour | T1078 |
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
