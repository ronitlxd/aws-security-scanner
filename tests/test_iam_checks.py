"""Tests for IAM security checks using moto mocked AWS."""

from __future__ import annotations

import json

import boto3
import pytest
from moto import mock_aws

from scanner.checks.iam_checks import (
    IAMWildcardPolicyCheck,
    IAMPasswordPolicyCheck,
)

_REGION = "us-east-1"


def _make_session() -> boto3.Session:
    return boto3.Session(region_name=_REGION)


# ---------------------------------------------------------------------------
# IAMWildcardPolicyCheck (IAM-001)
# ---------------------------------------------------------------------------


class TestIAMWildcardPolicyCheck:
    @mock_aws
    def test_finds_wildcard_admin_policy(self) -> None:
        session = _make_session()
        iam = session.client("iam")

        iam.create_policy(
            PolicyName="DangerousAdminPolicy",
            PolicyDocument=json.dumps({
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": "*",
                        "Resource": "*",
                    }
                ],
            }),
        )

        findings = IAMWildcardPolicyCheck().run(session)
        assert any(f.check_id == "IAM-001" for f in findings)

    @mock_aws
    def test_no_finding_for_scoped_policy(self) -> None:
        session = _make_session()
        iam = session.client("iam")

        iam.create_policy(
            PolicyName="ScopedReadPolicy",
            PolicyDocument=json.dumps({
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": ["s3:GetObject", "s3:ListBucket"],
                        "Resource": "arn:aws:s3:::my-bucket/*",
                    }
                ],
            }),
        )

        findings = IAMWildcardPolicyCheck().run(session)
        assert not any(f.check_id == "IAM-001" for f in findings)

    @mock_aws
    def test_deny_wildcard_is_not_flagged(self) -> None:
        """A Deny statement with Action:* is not an admin grant."""
        session = _make_session()
        iam = session.client("iam")

        iam.create_policy(
            PolicyName="DenyAllPolicy",
            PolicyDocument=json.dumps({
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Deny",
                        "Action": "*",
                        "Resource": "*",
                    }
                ],
            }),
        )

        findings = IAMWildcardPolicyCheck().run(session)
        assert not any(f.check_id == "IAM-001" for f in findings)

    @mock_aws
    def test_no_policies_returns_empty(self) -> None:
        session = _make_session()
        findings = IAMWildcardPolicyCheck().run(session)
        assert findings == []


# ---------------------------------------------------------------------------
# IAMPasswordPolicyCheck (IAM-005)
# ---------------------------------------------------------------------------


class TestIAMPasswordPolicyCheck:
    @mock_aws
    def test_finds_missing_password_policy(self) -> None:
        """No custom password policy → should flag."""
        session = _make_session()
        findings = IAMPasswordPolicyCheck().run(session)
        assert any(f.check_id == "IAM-005" for f in findings)

    @mock_aws
    def test_finds_weak_password_policy(self) -> None:
        session = _make_session()
        iam = session.client("iam")
        iam.update_account_password_policy(
            MinimumPasswordLength=8,  # Too short (CIS requires 14)
            RequireUppercaseCharacters=True,
            RequireLowercaseCharacters=True,
            RequireNumbers=True,
            RequireSymbols=False,  # Missing
            MaxPasswordAge=90,
            PasswordReusePrevention=5,  # Too low (CIS requires 24)
        )

        findings = IAMPasswordPolicyCheck().run(session)
        assert any(f.check_id == "IAM-005" for f in findings)

    @mock_aws
    def test_no_finding_for_compliant_policy(self) -> None:
        session = _make_session()
        iam = session.client("iam")
        iam.update_account_password_policy(
            MinimumPasswordLength=14,
            RequireUppercaseCharacters=True,
            RequireLowercaseCharacters=True,
            RequireNumbers=True,
            RequireSymbols=True,
            MaxPasswordAge=90,
            PasswordReusePrevention=24,
        )

        findings = IAMPasswordPolicyCheck().run(session)
        assert not any(f.check_id == "IAM-005" for f in findings)

    @mock_aws
    def test_violation_details_in_extra(self) -> None:
        session = _make_session()
        iam = session.client("iam")
        iam.update_account_password_policy(
            MinimumPasswordLength=6,
            RequireUppercaseCharacters=False,
            RequireLowercaseCharacters=True,
            RequireNumbers=True,
            RequireSymbols=True,
            MaxPasswordAge=180,
            PasswordReusePrevention=24,
        )

        findings = IAMPasswordPolicyCheck().run(session)
        pw_finding = next((f for f in findings if f.check_id == "IAM-005"), None)
        assert pw_finding is not None
        violations = pw_finding.extra.get("violations", [])
        assert any("MinimumPasswordLength" in v for v in violations)
