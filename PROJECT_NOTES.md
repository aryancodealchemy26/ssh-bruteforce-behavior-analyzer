
# Project Defense Notes

## One-line explanation
"An authorized SSH log analysis system that detects brute-force, password-spraying, invalid-user probing, and suspicious successful-login patterns using transparent behavioral heuristics."

## Why not just count failed logins?
Because a useful detector combines:
- source IP behavior
- target account behavior
- time proximity
- invalid usernames
- success-after-failure sequences
- multi-account targeting

## Main limitation
A heuristic cannot prove that an IP is malicious. Legitimate users can mistype passwords repeatedly. The system therefore reports "candidate" or "possible" behavior and provides evidence rather than claiming certainty.

## Interview questions you should be ready for
1. What is SSH?
2. Difference between brute force and password spraying?
3. Why can a failed-login threshold produce false positives?
4. What is log normalization?
5. Why correlate events by IP and time?
6. What is a SIEM?
7. How would you reduce false positives?
8. How would you scale this to millions of events?
9. How would you store historical events?
10. How could ML complement the rules?

## Suggested next version
Keep the current rule engine as the baseline. Add a small anomaly-detection model and compare precision/recall against the rules on a synthetic labeled dataset.
