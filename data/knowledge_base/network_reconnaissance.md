# Network reconnaissance investigation

Topic: Network reconnaissance investigation

Description: A source contacting many destination ports on one host in a short time can be consistent with port-scanning-like reconnaissance. The pattern alone does not identify intent or an attacker.

Indicators: One source IP, several distinct destination ports, a short time window, repeated blocked attempts, and a focused destination host.

Investigation considerations: Preserve firewall and sensor logs, identify the source owner, validate approved scanning activity, compare the timing with changes, and review affected host exposure.

Defensive recommendations: Confirm network segmentation and access controls, tune alert thresholds based on approved scanning, and document validated findings.
