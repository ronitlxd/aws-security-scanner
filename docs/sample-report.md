# AWS Security Scan Report

**Generated:** 2026-05-22 14:30:00 UTC
**Total Findings:** 8

## Summary

| Severity | Count |
|----------|-------|
| :red_circle: CRITICAL | 2 |
| :orange_circle: HIGH | 3 |
| :yellow_circle: MEDIUM | 2 |
| :blue_circle: LOW | 1 |

---

## Findings

### :red_circle: CRITICAL (2)

#### [EBS-002] EBS snapshot is publicly accessible

| Field | Value |
|-------|-------|
| **Resource** | `arn:aws:ec2:us-east-1:123456789012:snapshot/snap-0abc1234def56789a` |
| **Region** | `us-east-1` |
| **CIS Control** | 2.2.2 |
| **Detected At** | 2026-05-22T14:30:00Z |

**Description**

EBS snapshot 'snap-0abc1234def56789a' (volume: vol-0123456789abcdef0, 100 GiB) is publicly
accessible. Any AWS account can use this snapshot to create a volume and read your data.

**Remediation**

Remove the public permission: EC2 → Snapshots → select the snapshot → Modify permissions → Private.
If sharing is required, specify exact AWS account IDs rather than making the snapshot public.

---

#### [IAM-001] IAM policy grants unrestricted admin privileges (Action:* Resource:*)

| Field | Value |
|-------|-------|
| **Resource** | `arn:aws:iam::123456789012:policy/DevTeamFullAccess` |
| **Region** | `global` |
| **CIS Control** | 1.16 |
| **Detected At** | 2026-05-22T14:30:01Z |

**Description**

Policy 'DevTeamFullAccess' contains a statement with Action:'*' and Resource:'*', granting full
administrative access to all AWS services and resources.

**Remediation**

Replace the wildcard policy with least-privilege statements that grant only the specific actions
required. Use the IAM Access Analyzer policy generation feature to derive minimum-required
permissions from CloudTrail activity.

---

### :orange_circle: HIGH (3)

#### [EC2-001] Security group allows unrestricted SSH access (port 22, 0.0.0.0/0)

| Field | Value |
|-------|-------|
| **Resource** | `arn:aws:ec2:us-east-1:123456789012:security-group/sg-0a1b2c3d4e5f67890` |
| **Region** | `us-east-1` |
| **CIS Control** | 5.2 |
| **Detected At** | 2026-05-22T14:30:02Z |

**Description**

Security group 'web-server-sg' (sg-0a1b2c3d4e5f67890) in VPC vpc-0123456789abcdef0 allows
inbound SSH (TCP/22) from 0.0.0.0/0 or ::/0. This exposes instances to brute-force and
credential stuffing attacks from the entire internet.

**Remediation**

Remove the unrestricted inbound rule for port 22. Replace it with a rule that restricts SSH to
your corporate IP range, a bastion host IP, or use AWS Systems Manager Session Manager to
eliminate the need for SSH entirely.

---

#### [IAM-003] IAM user with console access does not have MFA enabled

| Field | Value |
|-------|-------|
| **Resource** | `arn:aws:iam::123456789012:user/alice` |
| **Region** | `global` |
| **CIS Control** | 1.10 |
| **Detected At** | 2026-05-22T14:30:03Z |

**Description**

IAM user 'alice' has console (password) access enabled but has not configured MFA. Without MFA,
a compromised password grants full console access.

**Remediation**

Require MFA for console access by attaching an IAM policy that denies all actions unless
`aws:MultiFactorAuthPresent` is true. Notify the user to enroll an MFA device at
IAM → Users → Security credentials → Assigned MFA device.

---

#### [EBS-001] EBS volume is not encrypted at rest

| Field | Value |
|-------|-------|
| **Resource** | `arn:aws:ec2:us-east-1:123456789012:volume/vol-0987654321abcdef0` |
| **Region** | `us-east-1` |
| **CIS Control** | 2.2.1 |
| **Detected At** | 2026-05-22T14:30:04Z |

**Description**

EBS volume 'vol-0987654321abcdef0' (200 GiB, type gp3) is not encrypted at rest. Data on
unencrypted volumes is readable if the volume is detached or a snapshot is shared.
Attached to: i-0abc1234def56789a.

**Remediation**

To encrypt an existing volume: (1) Create a snapshot of the volume, (2) copy the snapshot with
encryption enabled, (3) create a new encrypted volume from the snapshot, (4) stop the instance,
swap the volume, restart. Enable 'EBS encryption by default' in EC2 settings to automatically
encrypt all future volumes.

---

### :yellow_circle: MEDIUM (2)

#### [IAM-004] IAM access key has not been rotated in over 90 days

| Field | Value |
|-------|-------|
| **Resource** | `arn:aws:iam::123456789012:user/deploy-bot` |
| **Region** | `global` |
| **CIS Control** | 1.14 |
| **Detected At** | 2026-05-22T14:30:05Z |

**Description**

IAM user 'deploy-bot' access key 1 has not been rotated in 183 days
(last rotated: 2025-11-20T00:00:00+00:00). Long-lived credentials increase exposure if the
key is leaked or stolen.

**Remediation**

Create a new access key, update all applications or scripts that use the old key, then
deactivate and delete the old key. Consider using IAM roles instead of long-term access keys.

---

#### [IAM-005] IAM account password policy does not meet CIS recommendations

| Field | Value |
|-------|-------|
| **Resource** | `arn:aws:iam::123456789012:account-password-policy` |
| **Region** | `global` |
| **CIS Control** | 1.8 |
| **Detected At** | 2026-05-22T14:30:06Z |

**Description**

The IAM account password policy has the following violations against CIS AWS Foundations
Benchmark v1.5: MinimumPasswordLength is 8 (required ≥ 14); RequireSymbols is disabled;
PasswordReusePrevention is 5 (required ≥ 24).

**Remediation**

Update the password policy: IAM → Account settings → Password policy. Required settings:
minimum 14 characters, uppercase, lowercase, numbers, symbols, max age ≤ 365 days,
prevent reuse of last 24 passwords.

---

### :blue_circle: LOW (1)

#### [S3-003] S3 bucket does not have versioning enabled

| Field | Value |
|-------|-------|
| **Resource** | `arn:aws:s3:::my-example-app-assets` |
| **Region** | `us-east-1` |
| **CIS Control** | 2.1.3 |
| **Detected At** | 2026-05-22T14:30:07Z |

**Description**

Bucket 'my-example-app-assets' has versioning status 'Disabled'. Without versioning,
accidentally deleted or overwritten objects cannot be recovered.

**Remediation**

Enable versioning: S3 → Bucket → Properties → Bucket Versioning → Enable. Consider adding
a lifecycle policy to expire old versions and control storage costs.

---
