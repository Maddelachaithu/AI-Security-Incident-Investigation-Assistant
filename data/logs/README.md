# Simulated security logs

All files in this directory contain **synthetic, educational data**. They do not originate from real systems and must not be treated as evidence of a real incident. The addresses use private ranges or documentation-only TEST-NET ranges, and hostnames are fictional.

Each `.log` file uses one JSON object per line (JSON Lines). The `event_type`, `outcome`, and `message` fields are intentionally simple so a later parser can normalize them.

## Files

- `ssh_auth.log` — simulated Linux SSH authentication and session events for `server-01.lab.example`.
- `windows_security.log` — simulated Windows authentication, PowerShell, account-management, and privilege events for `workstation-07.lab.example`.
- `network.log` — simulated firewall/network telemetry for `sensor-01.lab.example`.
- `application.log` — simulated web-application authentication, request, and error events for `portal-01.lab.example`.

## Included scenarios

1. **INC-SIM-001** — repeated SSH authentication failures from `192.168.50.23`, then a successful login and privileged activity on `server-01`.
2. **INC-SIM-002** — a suspicious, explicitly non-executable encoded-PowerShell marker, followed by simulated new-user creation on `workstation-07`.
3. **INC-SIM-003** — port-scanning-like connection attempts from `198.51.100.77`, followed by an unusual outbound connection from `server-01` to `203.0.113.200`.

Other entries provide normal background activity and benign application failures for realistic development and testing.
