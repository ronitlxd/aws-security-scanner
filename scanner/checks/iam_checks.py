"""IAM security checks mapped to CIS AWS Foundations Benchmark v1.5."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Any
from urllib.parse import unquote

import botocore.exceptions

from scanner.checks.base import BaseCheck, Finding, Severity

logger = logging.getLogger(__name__)

_GLOBAL_REGION = "global"


def _days_since(dt: datetime | str) -> int:
    """Return the number of days between *dt* and now (UTC)."""
    if isinstance(dt, str):
        dt = datetime.fromisoformat(dt.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return (datetime.now(timezone.utc) - dt).days


class IAMWildcardPolicyCheck(BaseCheck):
    """CIS 1.16 — Ensure IAM policies do not grant full '*:*' admin privileges."""

    check_id = "IAM-001"
    title = "IAM policy grants unrestricted admin privileges (Action:* Resource:*)"
    severity = Severity.CRITICAL

    def run(self, session: Any) -> list[Finding]:
        """Check all customer-managed IAM policies for wildcard admin grants.

        Args:
            session: boto3.Session to use for AWS API calls.

        Returns:
            Findings for any policy with Action:'*' and Resource:'*'.
        """
        iam = session.client("iam")
        findings: list[Finding] = []

        paginator = iam.get_paginator("list_policies")
        try:
            for page in paginator.paginate(Scope="Local"):
                for policy in page.get("Policies", []):
                    arn = policy["Arn"]
                    version_id = policy["DefaultVersionId"]

                    try:
                        pv = iam.get_policy_version(PolicyArn=arn, VersionId=version_id)
                        doc = pv["PolicyVersion"]["Document"]
                        if isinstance(doc, str):
                            doc = json.loads(unquote(doc))
                    except botocore.exceptions.ClientError as exc:
                        logger.warning("IAM-001: get_policy_version for %s — %s", arn, exc)
                        continue

                    if self._has_wildcard_admin(doc):
                        findings.append(
                            Finding(
                                check_id=self.check_id,
                                title=self.title,
                                severity=self.severity,
                                resource=arn,
                                region=_GLOBAL_REGION,
                                cis_control="1.16",
                                description=(
                                    f"Policy '{policy['PolicyName']}' contains a statement "
                                    "with Action:'*' and Resource:'*', granting full "
                                    "administrative access to all AWS services and resources."
                                ),
                                remediation=(
                                    "Replace the wildcard policy with least-privilege statements "
                                    "that grant only the specific actions required. Use the IAM "
                                    "Access Analyzer policy generation feature to derive "
                                    "minimum-required permissions from CloudTrail activity."
                                ),
                                extra={"policy_name": policy["PolicyName"]},
                            )
                        )
        except botocore.exceptions.ClientError as exc:
            logger.warning("IAM-001: list_policies failed — %s", exc)

        return findings

    @staticmethod
    def _has_wildcard_admin(document: dict[str, Any]) -> bool:
        """Return True if any statement grants Action:* on Resource:*."""
        for stmt in document.get("Statement", []):
            effect = stmt.get("Effect", "")
            if effect != "Allow":
                continue
            actions = stmt.get("Action", [])
            resources = stmt.get("Resource", [])
            if isinstance(actions, str):
                actions = [actions]
            if isinstance(resources, str):
                resources = [resources]
            if "*" in actions and "*" in resources:
                return True
        return False


class IAMRootMFACheck(BaseCheck):
    """CIS 1.5 — Ensure MFA is enabled for the root account."""

    check_id = "IAM-002"
    title = "Root account does not have MFA enabled"
    severity = Severity.CRITICAL

    def run(self, session: Any) -> list[Finding]:
        """Check whether the root account has MFA enabled via the credential report.

        Args:
            session: boto3.Session to use for AWS API calls.

        Returns:
            A finding if root MFA is not enabled, otherwise an empty list.
        """
        iam = session.client("iam")
        findings: list[Finding] = []

        try:
            iam.generate_credential_report()
            resp = iam.get_credential_report()
            content = resp["Content"].decode("utf-8")
        except botocore.exceptions.ClientError as exc:
            logger.warning("IAM-002: credential report unavailable — %s", exc)
            return []

        for line in content.splitlines()[1:]:  # skip header
            fields = line.split(",")
            if len(fields) < 8:
                continue
            username = fields[0]
            if username != "<root_account>":
                continue
            mfa_active = fields[7].lower() == "true"
            if not mfa_active:
                findings.append(
                    Finding(
                        check_id=self.check_id,
                        title=self.title,
                        severity=self.severity,
                        resource="arn:aws:iam::123456789012:root",
                        region=_GLOBAL_REGION,
                        cis_control="1.5",
                        description=(
                            "The AWS root account does not have multi-factor authentication "
                            "(MFA) enabled. The root account has unrestricted access to all "
                            "resources and should be protected with MFA at all times."
                        ),
                        remediation=(
                            "Sign in as root, go to My Security Credentials → "
                            "Multi-factor authentication (MFA) → Activate MFA. Use a hardware "
                            "MFA device or virtual authenticator app. Avoid using root for "
                            "day-to-day operations — create IAM users with least-privilege roles."
                        ),
                    )
                )
            break

        return findings


class IAMUserMFACheck(BaseCheck):
    """CIS 1.10 — Ensure MFA is enabled for all IAM users with console access."""

    check_id = "IAM-003"
    title = "IAM user with console access does not have MFA enabled"
    severity = Severity.HIGH

    def run(self, session: Any) -> list[Finding]:
        """Check all IAM users for missing MFA when console access is enabled.

        Args:
            session: boto3.Session to use for AWS API calls.

        Returns:
            Findings for any console-enabled user without MFA.
        """
        iam = session.client("iam")
        findings: list[Finding] = []

        try:
            iam.generate_credential_report()
            resp = iam.get_credential_report()
            content = resp["Content"].decode("utf-8")
        except botocore.exceptions.ClientError as exc:
            logger.warning("IAM-003: credential report unavailable — %s", exc)
            return []

        header = content.splitlines()[0].split(",")
        idx = {col: i for i, col in enumerate(header)}

        for line in content.splitlines()[1:]:
            fields = line.split(",")
            if len(fields) <= max(idx.values()):
                continue
            username = fields[idx.get("user", 0)]
            if username == "<root_account>":
                continue

            password_enabled = fields[idx.get("password_enabled", 3)].lower() == "true"
            mfa_active = fields[idx.get("mfa_active", 7)].lower() == "true"

            if password_enabled and not mfa_active:
                user_arn = fields[idx.get("arn", 1)]
                findings.append(
                    Finding(
                        check_id=self.check_id,
                        title=self.title,
                        severity=self.severity,
                        resource=user_arn,
                        region=_GLOBAL_REGION,
                        cis_control="1.10",
                        description=(
                            f"IAM user '{username}' has console (password) access enabled "
                            "but has not configured MFA. Without MFA, a compromised password "
                            "grants full console access."
                        ),
                        remediation=(
                            "Require MFA for console access by attaching an IAM policy that "
                            "denies all actions unless aws:MultiFactorAuthPresent is true. "
                            "Notify the user to enroll an MFA device at "
                            "IAM → Users → Security credentials → Assigned MFA device."
                        ),
                        extra={"username": username},
                    )
                )

        return findings


class IAMAccessKeyAgeCheck(BaseCheck):
    """CIS 1.14 — Ensure access keys are rotated every 90 days or less."""

    check_id = "IAM-004"
    title = "IAM access key has not been rotated in over 90 days"
    severity = Severity.MEDIUM

    _MAX_KEY_AGE_DAYS = 90

    def run(self, session: Any) -> list[Finding]:
        """Check all IAM access keys for rotation compliance.

        Args:
            session: boto3.Session to use for AWS API calls.

        Returns:
            Findings for any active access key older than 90 days.
        """
        iam = session.client("iam")
        findings: list[Finding] = []

        try:
            iam.generate_credential_report()
            resp = iam.get_credential_report()
            content = resp["Content"].decode("utf-8")
        except botocore.exceptions.ClientError as exc:
            logger.warning("IAM-004: credential report unavailable — %s", exc)
            return []

        header = content.splitlines()[0].split(",")
        idx = {col: i for i, col in enumerate(header)}

        for line in content.splitlines()[1:]:
            fields = line.split(",")
            if len(fields) <= max(idx.values()):
                continue
            username = fields[idx.get("user", 0)]
            if username == "<root_account>":
                continue

            user_arn = fields[idx.get("arn", 1)]

            for key_num in ("1", "2"):
                active_col = f"access_key_{key_num}_active"
                rotated_col = f"access_key_{key_num}_last_rotated"
                active = fields[idx.get(active_col, 8)].lower() == "true"
                rotated_str = fields[idx.get(rotated_col, 9)] if rotated_col in idx else "N/A"

                if not active or rotated_str in ("N/A", "no_information", ""):
                    continue

                age_days = _days_since(rotated_str)
                if age_days > self._MAX_KEY_AGE_DAYS:
                    findings.append(
                        Finding(
                            check_id=self.check_id,
                            title=self.title,
                            severity=self.severity,
                            resource=user_arn,
                            region=_GLOBAL_REGION,
                            cis_control="1.14",
                            description=(
                                f"IAM user '{username}' access key {key_num} has not been "
                                f"rotated in {age_days} days (last rotated: {rotated_str}). "
                                "Long-lived credentials increase exposure if the key is leaked."
                            ),
                            remediation=(
                                "Create a new access key, update all applications or scripts "
                                "that use the old key, then deactivate and delete the old key. "
                                "Consider using IAM roles instead of long-term access keys."
                            ),
                            extra={"username": username, "key_number": key_num, "age_days": age_days},
                        )
                    )

        return findings


class IAMPasswordPolicyCheck(BaseCheck):
    """CIS 1.8–1.13 — Ensure account password policy meets CIS requirements."""

    check_id = "IAM-005"
    title = "IAM account password policy does not meet CIS recommendations"
    severity = Severity.MEDIUM

    _REQUIRED: dict[str, Any] = {
        "MinimumPasswordLength": 14,
        "RequireUppercaseCharacters": True,
        "RequireLowercaseCharacters": True,
        "RequireNumbers": True,
        "RequireSymbols": True,
        "MaxPasswordAge": 365,
        "PasswordReusePrevention": 24,
    }

    def run(self, session: Any) -> list[Finding]:
        """Check the account password policy against CIS baseline settings.

        Args:
            session: boto3.Session to use for AWS API calls.

        Returns:
            A finding for each policy setting that falls below the CIS threshold.
        """
        iam = session.client("iam")
        findings: list[Finding] = []

        try:
            resp = iam.get_account_password_policy()
            policy = resp.get("PasswordPolicy", {})
        except botocore.exceptions.ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchEntity":
                findings.append(
                    Finding(
                        check_id=self.check_id,
                        title="No IAM account password policy is configured",
                        severity=Severity.HIGH,
                        resource="arn:aws:iam::123456789012:account-password-policy",
                        region=_GLOBAL_REGION,
                        cis_control="1.8",
                        description=(
                            "No custom IAM password policy has been set. The AWS default "
                            "policy requires only 8-character passwords with no complexity, "
                            "rotation, or reuse requirements."
                        ),
                        remediation=(
                            "Configure a password policy: IAM → Account settings → "
                            "Password policy. Apply CIS-recommended settings: minimum 14 "
                            "characters, uppercase, lowercase, numbers, symbols, max age 365 "
                            "days, prevent reuse of last 24 passwords."
                        ),
                    )
                )
            else:
                logger.warning("IAM-005: get_account_password_policy — %s", exc)
            return findings

        violations: list[str] = []

        min_len = policy.get("MinimumPasswordLength", 0)
        if min_len < self._REQUIRED["MinimumPasswordLength"]:
            violations.append(
                f"MinimumPasswordLength is {min_len} (required ≥ 14)"
            )

        for flag in ("RequireUppercaseCharacters", "RequireLowercaseCharacters",
                     "RequireNumbers", "RequireSymbols"):
            if not policy.get(flag, False):
                violations.append(f"{flag} is disabled")

        max_age = policy.get("MaxPasswordAge", 0)
        if max_age == 0 or max_age > self._REQUIRED["MaxPasswordAge"]:
            age_str = "not set" if max_age == 0 else str(max_age)
            violations.append(
                f"MaxPasswordAge is {age_str} days (required ≤ 365)"
            )

        reuse = policy.get("PasswordReusePrevention", 0)
        if reuse < self._REQUIRED["PasswordReusePrevention"]:
            violations.append(
                f"PasswordReusePrevention is {reuse} (required ≥ 24)"
            )

        if violations:
            findings.append(
                Finding(
                    check_id=self.check_id,
                    title=self.title,
                    severity=self.severity,
                    resource="arn:aws:iam::123456789012:account-password-policy",
                    region=_GLOBAL_REGION,
                    cis_control="1.8",
                    description=(
                        "The IAM account password policy has the following violations "
                        "against CIS AWS Foundations Benchmark v1.5: "
                        + "; ".join(violations) + "."
                    ),
                    remediation=(
                        "Update the password policy: IAM → Account settings → Password policy. "
                        "Required settings: minimum 14 characters, uppercase, lowercase, "
                        "numbers, symbols, max age ≤ 365 days, prevent reuse of last 24 passwords."
                    ),
                    extra={"violations": violations},
                )
            )

        return findings


ALL_CHECKS: list[BaseCheck] = [
    IAMWildcardPolicyCheck(),
    IAMRootMFACheck(),
    IAMUserMFACheck(),
    IAMAccessKeyAgeCheck(),
    IAMPasswordPolicyCheck(),
]
