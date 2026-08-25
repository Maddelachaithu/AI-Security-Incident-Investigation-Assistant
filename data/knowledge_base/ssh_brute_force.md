# SSH authentication and brute-force investigation

Topic: SSH authentication and brute-force investigation

Description: Repeated failed SSH authentication attempts from one source can be consistent with password guessing. A successful login after those failures increases the need for investigation but does not alone prove unauthorized access.

Indicators: Multiple failures from the same source IP, attempts against several usernames, a later successful login, and privileged activity in the resulting session.

Investigation considerations: Preserve SSH authentication logs, compare the source IP and username across events, review the session timeline, and verify whether the account owner expected the login.

Defensive recommendations: Validate account access, review authentication controls, rotate credentials when warranted by approved procedures, and retain logs for review.
