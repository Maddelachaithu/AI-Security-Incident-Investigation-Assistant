# Detection Rules

The detector evaluates normalized events and emits structured alerts with rule IDs, evidence, severity, and confidence.

- SSH brute force: repeated failed SSH logins from one source against one host.
- Successful access after failures: a successful SSH login following failed attempts from the same source and host.
- Suspicious PowerShell: PowerShell execution containing an encoded-command marker.
- Suspicious account creation: a newly observed user creation event.
- Network reconnaissance: repeated connection attempts from one source to multiple ports on one destination.

Alerts are correlated using related event context into incidents. Rules describe observed patterns; they do not prove malicious intent.
