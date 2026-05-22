# Setting Up AWS for the Security Scanner

This guide walks you through creating a free-tier AWS account, setting up a dedicated read-only
IAM user for the scanner, and configuring your local credentials.

> **Safety note:** This scanner is designed for use on AWS accounts **you own or have explicit
> written permission to scan**. Never run it against accounts you do not control. Unauthorized
> scanning of AWS accounts may violate AWS's Acceptable Use Policy and applicable laws.

---

## 1. Create a Free-Tier AWS Account

1. Go to [https://aws.amazon.com/free](https://aws.amazon.com/free) and click **Create a Free Account**.
2. Enter your email, choose an account name, and set a strong root password.
3. Provide billing information (required, but free-tier usage will not be charged).
4. Verify your phone number and select the **Basic (Free)** support plan.
5. Sign in to the **AWS Management Console** at [https://console.aws.amazon.com](https://console.aws.amazon.com).

> **Protect the root account:** Immediately enable MFA for your root account under
> My Account → Security Credentials → Multi-factor authentication.

---

## 2. Create a Read-Only IAM User for Scanning

The scanner only needs **read-only** access. Never use your root account credentials or an
admin user to run it.

### 2a. Create the IAM Policy

1. In the Console, go to **IAM → Policies → Create policy**.
2. Switch to the **JSON** tab and paste the policy below.
3. Name it `AwsSecurityScannerReadOnly` and click **Create policy**.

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
        "iam:GetAccountPasswordPolicy",
        "iam:ListMFADevices"
      ],
      "Resource": "*"
    },
    {
      "Sid": "EC2ReadOnly",
      "Effect": "Allow",
      "Action": [
        "ec2:DescribeSecurityGroups",
        "ec2:DescribeVpcs",
        "ec2:DescribeRegions"
      ],
      "Resource": "*"
    },
    {
      "Sid": "EBSReadOnly",
      "Effect": "Allow",
      "Action": [
        "ec2:DescribeVolumes",
        "ec2:DescribeSnapshots",
        "ec2:DescribeSnapshotAttribute"
      ],
      "Resource": "*"
    }
  ]
}
```

### 2b. Create the IAM User

1. Go to **IAM → Users → Create user**.
2. Username: `aws-security-scanner` (or any name you prefer).
3. **Access type:** Select **Programmatic access** only. Do NOT grant Console access.
4. On the permissions page, choose **Attach policies directly** and attach `AwsSecurityScannerReadOnly`.
5. Complete the creation and **download the CSV** containing the access key ID and secret.

> Store the credentials CSV securely — you cannot retrieve the secret key again after this step.

---

## 3. Configure Local AWS Credentials

Add a named profile to `~/.aws/credentials`:

```ini
[scanner]
aws_access_key_id     = AKIAIOSFODNN7EXAMPLE
aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
```

And optionally set a default region in `~/.aws/config`:

```ini
[profile scanner]
region = us-east-1
output = json
```

Replace the example key values with your actual credentials from the downloaded CSV.

> **Never commit `~/.aws/credentials` to version control.** The `.gitignore` in this project
> already excludes `.aws/` and `credentials` files.

---

## 4. Run the Scanner

```bash
# Install dependencies
pip install -r requirements.txt

# Scan using the 'scanner' profile
python -m scanner scan --profile scanner

# Scan only S3 and IAM, output to files
python -m scanner scan --profile scanner --services s3,iam \
    --output-json report.json \
    --output-md report.md
```

---

## 5. Rotating or Deleting Credentials

When you are done scanning, it is good practice to:

1. **Deactivate** the access key: IAM → Users → `aws-security-scanner` → Security credentials → Deactivate.
2. **Delete** the access key when you are sure it is no longer needed.
3. Remove the `[scanner]` profile from `~/.aws/credentials`.

---

## Security Reminders

- This scanner makes **read-only** API calls. It does not create, modify, or delete any resources.
- Do not share your access keys. Treat them like passwords.
- Do not paste credentials into Slack, GitHub issues, or any public forum.
- If you accidentally expose a key, deactivate it immediately in IAM and create a new one.
