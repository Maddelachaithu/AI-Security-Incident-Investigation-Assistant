# Account creation and persistence investigation

Topic: Account creation and persistence investigation

Description: New user accounts may be legitimate onboarding or administration activity. A new account created shortly after suspicious execution or authentication activity can warrant investigation for possible persistence.

Indicators: New local or domain accounts, group membership changes, administrator-group additions, and account creation near suspicious PowerShell or remote logons.

Investigation considerations: Confirm the account owner and change request, review creator identity, host, time, assigned groups, and subsequent account use. Preserve account-management audit logs.

Defensive recommendations: Disable or remove accounts only through approved response procedures, validate privileged group membership, and improve account creation monitoring.
