# KubeGuard: K8s Audit Log Forensic Triage

KubeGuard is a SOC-focused tool for analyzing Kubernetes Audit logs at scale. It transforms massive JSON-line audit files into actionable security intelligence by identifying anomalies in user behavior and resource access.

## Features
- **Rule-Based Detection**: Detects `exec` into pods, secret exfiltration, and RBAC tampering.
- **Risk Scoring**: Calculates a cumulative risk score per user/service-account.
- **Forensic Timeline**: Generates a chronological view of suspicious events.
- **Multi-Source Support**: Processes local files or streams from stdin.

## Setup
1. `pip install -r requirements.txt`
2. Copy `config.example.yaml` to `config.yaml` and customize your thresholds.
3. Run: `python src/cli.py analyze --file audit.log`

## Usage Examples
```bash
# Analyze a specific audit log file
python src/cli.py analyze --file /var/log/kubernetes/audit.log --min-risk 5

# Run in summary mode for a high-level overview
python src/cli.py summary --dir logs/cluster-a/
```