# Suspicious outbound connection investigation

Topic: Suspicious outbound connection investigation

Description: An unusual outbound connection can merit review, particularly when it repeats or is explicitly labelled suspicious by available telemetry. A connection record alone does not prove a destination is malicious.

Indicators: Repeated outbound connections, uncommon destination ports, unusual destination addresses, and alerts with explicit source context.

Investigation considerations: Preserve connection telemetry, validate the process and business purpose, identify the destination from approved records, and review relevant host logs.

Defensive recommendations: Confirm egress controls, use approved containment procedures when justified, and avoid blocking destinations automatically based only on a single alert.
