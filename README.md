
# SSH Brute-Force Behavior Analyzer

A safe, college-level cybersecurity project that analyzes **authorized SSH authentication logs** and identifies suspicious authentication behavior using transparent heuristics.

## What it detects

- Repeated failed SSH authentication from one IP
- Repeated failures against one account
- Invalid-user probing
- Successful login after repeated failures
- Possible password spraying against multiple usernames

## Architecture

```text
SSH auth.log / synthetic log
          |
          v
     Log Parser
          |
          v
 Normalized Events
          |
          v
 Rule-Based Detection
          |
          v
 Security Alerts
          |
          v
 FastAPI + Web Dashboard
```

## Why this is a good college project

- No paid APIs
- No cloud infrastructure required
- No offensive functionality
- Works with synthetic data
- Can be extended with ML later
- Detection logic is explainable and defendable in a viva

## Requirements

- Python 3.10+
- pip

## Run

Windows:

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --reload
```

Linux/macOS:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload
```

Open:

```text
http://127.0.0.1:8000
```

Click **Analyze Safe Demo Data** or upload `data/sample_auth.log`.

## Test

```bash
pytest
```

## Detection logic

### Brute-force candidate
Triggers when one source IP has at least 5 failed authentication events.

### Targeted account activity
Triggers when one username has at least 5 failed authentication events.

### Invalid-user probing
Triggers when one source IP has at least 3 attempts against invalid usernames.

### Success after repeated failures
Triggers when a successful login follows at least 3 failures from the same source IP within 10 minutes.

### Password spraying
Triggers when one source IP attempts at least 5 failures against at least 4 distinct usernames.

These thresholds are educational heuristics, not proof of malicious activity.

## Safe-use boundary

Only analyze logs you own or are explicitly authorized to inspect. The project does not perform password guessing, scanning, exploitation, credential attacks, or automated blocking.

## Possible future extensions

1. Add a SQLite database for historical events.
2. Add IP/user trend charts.
3. Add configurable thresholds.
4. Add CSV export.
5. Add Linux `/var/log/auth.log` and `/var/log/secure` parsing variations.
6. Add a simple ML anomaly detector as a comparison against the rule-based approach.
7. Add MITRE ATT&CK defensive mappings.
