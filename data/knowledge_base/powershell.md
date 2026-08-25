# Suspicious PowerShell activity investigation

Topic: Suspicious PowerShell activity investigation

Description: PowerShell is a legitimate administrative tool. Encoded command markers or unusual execution can be suspicious indicators, but their meaning must be evaluated using the recorded command, user, host, and surrounding events.

Indicators: Encoded-command markers, unexpected PowerShell execution, download-related terms, process creation records, and execution near other account or privilege changes.

Investigation considerations: Preserve PowerShell operational logs and process telemetry, identify the initiating user and host, confirm whether an approved administrative task explains the activity, and review nearby events.

Defensive recommendations: Restrict administrative scripting appropriately, apply logging, review access permissions, and use approved incident-response procedures before changing systems.
