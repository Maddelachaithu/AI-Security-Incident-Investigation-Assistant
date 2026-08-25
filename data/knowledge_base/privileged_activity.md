# Privileged activity investigation

Topic: Privileged activity investigation

Description: Privileged commands are often legitimate, but commands following unusual authentication activity deserve timely review because they can expand the effect of an account session.

Indicators: Sudo or administrator commands after repeated login failures, unexpected use of elevated privileges, and privileged commands outside an expected maintenance window.

Investigation considerations: Review the exact recorded command, account, host, login source, and authorization context. Compare the activity with approved changes and preserve audit records.

Defensive recommendations: Verify least-privilege assignments, review approval records, rotate credentials if approved investigation procedures require it, and avoid destructive changes until evidence is reviewed.
