# AWS Security Misconfiguration Scanner

A Python CLI tool that scans an AWS account for common security misconfigurations and maps every finding to the **CIS AWS Foundations Benchmark v1.5**.

[![Python](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![CI](https://github.com/yourusername/aws-security-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/yourusername/aws-security-scanner/actions/workflows/ci.yml)

---

## Why This Exists

I built this to learn AWS cloud security hands-on: I deliberately misconfigured a free-tier AWS account (public S3 buckets, open security groups, unrotated keys), then wrote a scanner to detect those exact issues. Mapping each finding to a CIS control forced me to understand *why* each configuration matters, not just that it's wrong. The result is a tool that produces actionable, audit-ready output — the kind a security team actually uses.

---

## Features

### S3
- **S3-001** — Bucket allows public access (Public Access Block not fully enabled or public ACL grant)
- **S3-002** — Bucket has no default server-side encryption (SSE-S3 or SSE-KMS)
- **S3-003** — Bucket versioning is disabled or suspended
- **S3-004** — Bucket server access logging is not enabled

### IAM
- **IAM-001** — Customer-managed policy grants `Action:*` + `Resource:*` (full admin wildcard)
- **IAM-002** — Root account does not have MFA enabled
- **IAM-003** — IAM user with console access has no MFA configured
- **IAM-004** — Active access key not rotated in over 90 days
- **IAM-005** — Account password policy weaker than CIS recommendations (length, complexity, rotation, reuse)

### EC2 (Security Groups)
- **EC2-001** — Security group allows SSH (port 22) from `0.0.0.0/0`
- **EC2-002** — Security group allows RDP (port 3389) from `0.0.0.0/0`
- **EC2-003** — Security group allows all traffic (protocol `-1`) from `0.0.0.0/0`
- **EC2-004** — Default VPC security group has inbound or outbound rules

### EBS
- **EBS-001** — EBS volume is not encrypted at rest
- **EBS-002** — EBS snapshot is publicly accessible (createVolumePermission granted to `all`)

---

## Quick Start

```bash
# 1. Clone the repo
git clone https://github.com/yourusername/aws-security-scanner.git
cd aws-security-scanner

# 2. Create a virtual environment and install dependencies
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt

# 3. Configure AWS credentials (see docs/setup-aws.md)
#    The scanner needs a read-only IAM user — never use root or admin keys.

# 4. Run a full scan
python -m scanner scan --profile your-profile-name

# 5. Run a targeted scan with file output
python -m scanner scan --services s3,iam --min-severity HIGH \
    --output-json report.json --output-md report.md
```

---

## CLI Reference

```
Usage: python -m scanner scan [OPTIONS]

Options:
  --services TEXT            Comma-separated services: s3,iam,ec2,ebs
                             [default: s3,iam,ec2,ebs]
  --profile TEXT             AWS named profile from ~/.aws/credentials
  --region TEXT              AWS region override
  --min-severity [CRITICAL|HIGH|MEDIUM|LOW]
                             Only show findings at or above this severity
                             [default: LOW]
  --output-json FILE         Write findings to a JSON file
  --output-md FILE           Write findings to a Markdown file
  -v, --verbose              Enable debug logging
  --help                     Show this message and exit.
```

Exit code `2` is returned when CRITICAL or HIGH findings are present — useful for CI pipelines.

---

## Sample Output

```
────────────────── AWS Security Scanner ──────────────────
  Services : S3, IAM, EC2, EBS
  Profile  : my-profile
  Region   : us-east-1
  Min sev  : LOW

Found 8 issue(s):

  [CRITICAL] EBS-002 — EBS snapshot is publicly accessible
    Resource : arn:aws:ec2:us-east-1:123456789012:snapshot/snap-0abc1234def56789a
    CIS      : 2.2.2

  [CRITICAL] IAM-001 — IAM policy grants unrestricted admin privileges (Action:* Resource:*)
    Resource : arn:aws:iam::123456789012:policy/DevTeamFullAccess
    CIS      : 1.16

  [HIGH] EC2-001 — Security group allows unrestricted SSH access (port 22, 0.0.0.0/0)
    Resource : arn:aws:ec2:us-east-1:123456789012:security-group/sg-0a1b2c3d4e5f67890
    CIS      : 5.2

╭──────────────────────┬───────╮
│ Severity             │ Count │
├──────────────────────┼───────┤
│ CRITICAL             │     2 │
│ HIGH                 │     3 │
│ MEDIUM               │     2 │
│ LOW                  │     1 │
╰──────────────────────┴───────╯
```

See [`docs/sample-report.md`](docs/sample-report.md) for a full rendered Markdown report and [`examples/sample_findings.json`](examples/sample_findings.json) for sample JSON output.

---

## CIS AWS Foundations Benchmark v1.5 Mapping

| Check ID | CIS Control | Section | Title |
|----------|-------------|---------|-------|
| IAM-002 | 1.5 | Identity & Access Management | MFA enabled for root account |
| IAM-005 | 1.8 | Identity & Access Management | Password policy minimum length ≥ 14 |
| IAM-003 | 1.10 | Identity & Access Management | MFA enabled for all IAM users with console access |
| IAM-004 | 1.14 | Identity & Access Management | Access keys rotated every 90 days or less |
| IAM-001 | 1.16 | Identity & Access Management | No IAM policy allows full `*:*` admin privileges |
| S3-002 | 2.1.1 | Storage — S3 | S3 buckets encrypted at rest |
| S3-003 | 2.1.3 | Storage — S3 | S3 bucket versioning enabled |
| S3-004 | 2.1.4 | Storage — S3 | S3 server access logging enabled |
| S3-001 | 2.1.5 | Storage — S3 | S3 bucket Block Public Access enabled |
| EBS-001 | 2.2.1 | Storage — EBS | EBS volume encryption enabled |
| EBS-002 | 2.2.2 | Storage — EBS | EBS snapshots not publicly restorable |
| EC2-003 | 5.1 | Networking | No security group allows all-port ingress from `0.0.0.0/0` |
| EC2-001 | 5.2 | Networking | No security group allows SSH from `0.0.0.0/0` |
| EC2-002 | 5.3 | Networking | No security group allows RDP from `0.0.0.0/0` |
| EC2-004 | 5.4 | Networking | Default security group has no rules |

---

## AWS Permissions Required

The scanner is read-only. Create an IAM user with **only** the following policy
(full instructions in [`docs/setup-aws.md`](docs/setup-aws.md)):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "S3ReadOnly",
      "Effect": "Allow",
      "Action": [
        "s3:ListAllMyBuckets",
        "s3:GetBucketLocation",
        "s3:GetBucketAcl",
        "s3:GetBucketEncryption",
        "s3:GetBucketVersioning",
        "s3:GetBucketLogging",
        "s3:GetPublicAccessBlock"
      ],
      "Resource": "*"
    },
    {
      "Sid": "IAMReadOnly",
      "Effect": "Allow",
      "Action": [
        "iam:ListPolicies",
        "iam:GetPolicyVersion",
        "iam:GenerateCredentialReport",
        "iam:GetCredentialReport",
        "iam:GetAccountPasswordPolicy"
      ],
      "Resource": "*"
    },
    {
      "Sid": "EC2EBSReadOnly",
      "Effect": "Allow",
      "Action": [
        "ec2:DescribeSecurityGroups",
        "ec2:DescribeVolumes",
        "ec2:DescribeSnapshots",
        "ec2:DescribeSnapshotAttribute"
      ],
      "Resource": "*"
    }
  ]
}
```

---

## Architecture

The scanner follows a **BaseCheck → Reporter** pattern that keeps each concern isolated and testable.

```
aws-security-scanner/
├── scanner/
│   ├── cli.py              # click CLI — parses flags, renders rich output
│   ├── core.py             # Scanner class — builds boto3 session, runs checks, aggregates
│   ├── cis_mapping.py      # CIS control metadata registry
│   ├── checks/
│   │   ├── base.py         # BaseCheck ABC + Finding dataclass + Severity enum
│   │   ├── s3_checks.py    # 4 S3 checks, each a BaseCheck subclass
│   │   ├── iam_checks.py   # 5 IAM checks
│   │   ├── ec2_checks.py   # 4 EC2/SG checks
│   │   └── ebs_checks.py   # 2 EBS checks
│   └── reporters/
│       ├── json_reporter.py      # Serialises findings to JSON
│       └── markdown_reporter.py  # Renders findings as GitHub-flavoured Markdown
└── tests/
    ├── test_s3_checks.py   # moto-mocked S3 tests
    ├── test_iam_checks.py  # moto-mocked IAM tests
    ├── test_ec2_checks.py  # moto-mocked EC2 tests
    └── test_ebs_checks.py  # moto-mocked EBS tests
```

Every check receives a `boto3.Session` at runtime — it never creates one internally. This makes checks trivially testable with `moto`'s `@mock_aws` decorator without touching real AWS.

---

## Development

```bash
# Install dev dependencies (includes moto, pytest, ruff)
pip install -r requirements-dev.txt

# Run tests
pytest tests/ -v --cov=scanner

# Lint
ruff check .
```

---

## Roadmap

- [ ] **GCP support** — equivalent checks for GCS, IAM, and Compute Engine using `google-cloud-*` SDKs
- [ ] **AWS Config integration** — pull existing Config rule evaluations alongside scanner findings
- [ ] **HTML report** — styled self-contained HTML report with sortable findings table
- [ ] **Slack notifications** — post severity summary to a Slack webhook after each scan
- [ ] **ISO 27001 mapping** — add ISO 27001:2022 control references alongside CIS controls

---

## Disclaimer

This is a learning project built to demonstrate practical cloud security knowledge. It is **not** a replacement for AWS Security Hub, Prowler, ScoutSuite, or commercial CSPM products. It covers a subset of the CIS benchmark and may produce false positives or miss context-dependent issues. Always validate findings against your environment before taking remediation action.

---

## License

[MIT](LICENSE) © 2026 Ronit
