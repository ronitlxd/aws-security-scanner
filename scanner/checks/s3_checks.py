"""S3 security checks mapped to CIS AWS Foundations Benchmark v1.5."""

from __future__ import annotations

import logging
from typing import Any

import botocore.exceptions

from scanner.checks.base import BaseCheck, Finding, Severity

logger = logging.getLogger(__name__)

# Regions that the S3 control plane reports as "US Standard"
_US_EAST_1 = "us-east-1"


def _bucket_arn(name: str) -> str:
    return f"arn:aws:s3:::{name}"


def _get_bucket_region(s3_client: Any, bucket: str) -> str:
    """Return the region for a bucket, falling back to us-east-1."""
    try:
        resp = s3_client.get_bucket_location(Bucket=bucket)
        loc = resp.get("LocationConstraint")
        return loc if loc else _US_EAST_1
    except botocore.exceptions.ClientError:
        return _US_EAST_1


class S3PublicAccessCheck(BaseCheck):
    """CIS 2.1.5 — Ensure S3 buckets do not allow public access.

    Checks both the bucket-level Public Access Block configuration and the
    bucket ACL for any grants to the AllUsers or AuthenticatedUsers groups.
    """

    check_id = "S3-001"
    title = "S3 bucket allows public access"
    severity = Severity.HIGH

    _PUBLIC_GROUPS = {
        "http://acs.amazonaws.com/groups/global/AllUsers",
        "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
    }

    def run(self, session: Any) -> list[Finding]:
        """Scan all S3 buckets for public access misconfigurations.

        Args:
            session: boto3.Session to use for AWS API calls.

        Returns:
            Findings for any bucket that allows public access.
        """
        s3 = session.client("s3")
        findings: list[Finding] = []

        try:
            buckets = s3.list_buckets().get("Buckets", [])
        except botocore.exceptions.ClientError as exc:
            logger.warning("S3-001: Cannot list buckets — %s", exc)
            return []

        for bucket in buckets:
            name = bucket["Name"]
            region = _get_bucket_region(s3, name)
            arn = _bucket_arn(name)

            # Check bucket-level Public Access Block settings
            try:
                pab = s3.get_public_access_block(Bucket=name)
                config = pab.get("PublicAccessBlockConfiguration", {})
                block_all = all([
                    config.get("BlockPublicAcls", False),
                    config.get("IgnorePublicAcls", False),
                    config.get("BlockPublicPolicy", False),
                    config.get("RestrictPublicBuckets", False),
                ])
            except botocore.exceptions.ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "NoSuchPublicAccessBlockConfiguration":
                    block_all = False
                else:
                    logger.warning("S3-001: get_public_access_block for %s — %s", name, exc)
                    continue

            if not block_all:
                findings.append(
                    Finding(
                        check_id=self.check_id,
                        title=self.title,
                        severity=self.severity,
                        resource=arn,
                        region=region,
                        cis_control="2.1.5",
                        description=(
                            f"Bucket '{name}' does not have all four Public Access Block "
                            "settings enabled. This may allow objects to be publicly accessible "
                            "via ACLs or bucket policies."
                        ),
                        remediation=(
                            "Enable all four Public Access Block settings: BlockPublicAcls, "
                            "IgnorePublicAcls, BlockPublicPolicy, RestrictPublicBuckets. "
                            "In the AWS Console: S3 → Bucket → Permissions → Block public access."
                        ),
                        extra={"public_access_block": config},
                    )
                )
                continue  # No need to also check ACL if block is missing

            # Even with PAB enabled, verify ACL grants as defence-in-depth
            try:
                acl = s3.get_bucket_acl(Bucket=name)
                for grant in acl.get("Grants", []):
                    grantee = grant.get("Grantee", {})
                    uri = grantee.get("URI", "")
                    if uri in self._PUBLIC_GROUPS:
                        findings.append(
                            Finding(
                                check_id=self.check_id,
                                title=self.title,
                                severity=Severity.CRITICAL,
                                resource=arn,
                                region=region,
                                cis_control="2.1.5",
                                description=(
                                    f"Bucket '{name}' ACL grants '{grant.get('Permission')}' "
                                    f"permission to the public group: {uri}."
                                ),
                                remediation=(
                                    "Remove the public ACL grant and enable Object Ownership "
                                    "set to 'Bucket owner enforced' to disable ACLs entirely."
                                ),
                                extra={"grantee_uri": uri, "permission": grant.get("Permission")},
                            )
                        )
                        break
            except botocore.exceptions.ClientError as exc:
                logger.warning("S3-001: get_bucket_acl for %s — %s", name, exc)

        return findings


class S3EncryptionCheck(BaseCheck):
    """CIS 2.1.1 — Ensure S3 buckets have default encryption enabled."""

    check_id = "S3-002"
    title = "S3 bucket does not have default encryption enabled"
    severity = Severity.MEDIUM

    def run(self, session: Any) -> list[Finding]:
        """Scan all S3 buckets for missing server-side encryption.

        Args:
            session: boto3.Session to use for AWS API calls.

        Returns:
            Findings for any bucket without a default encryption configuration.
        """
        s3 = session.client("s3")
        findings: list[Finding] = []

        try:
            buckets = s3.list_buckets().get("Buckets", [])
        except botocore.exceptions.ClientError as exc:
            logger.warning("S3-002: Cannot list buckets — %s", exc)
            return []

        for bucket in buckets:
            name = bucket["Name"]
            region = _get_bucket_region(s3, name)

            try:
                s3.get_bucket_encryption(Bucket=name)
            except botocore.exceptions.ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code in ("ServerSideEncryptionConfigurationNotFoundError",
                            "NoSuchBucketPolicy"):
                    findings.append(
                        Finding(
                            check_id=self.check_id,
                            title=self.title,
                            severity=self.severity,
                            resource=_bucket_arn(name),
                            region=region,
                            cis_control="2.1.1",
                            description=(
                                f"Bucket '{name}' has no default server-side encryption "
                                "configuration. Objects uploaded without explicit encryption "
                                "headers will be stored in plaintext."
                            ),
                            remediation=(
                                "Enable default encryption: S3 → Bucket → Properties → "
                                "Default encryption. Choose SSE-S3 (AES-256) or SSE-KMS. "
                                "SSE-KMS with a customer-managed key is recommended for "
                                "compliance requirements."
                            ),
                        )
                    )
                else:
                    logger.warning("S3-002: get_bucket_encryption for %s — %s", name, exc)

        return findings


class S3VersioningCheck(BaseCheck):
    """CIS 2.1.3 — Ensure S3 bucket versioning is enabled."""

    check_id = "S3-003"
    title = "S3 bucket does not have versioning enabled"
    severity = Severity.LOW

    def run(self, session: Any) -> list[Finding]:
        """Scan all S3 buckets for disabled versioning.

        Args:
            session: boto3.Session to use for AWS API calls.

        Returns:
            Findings for any bucket with versioning disabled or suspended.
        """
        s3 = session.client("s3")
        findings: list[Finding] = []

        try:
            buckets = s3.list_buckets().get("Buckets", [])
        except botocore.exceptions.ClientError as exc:
            logger.warning("S3-003: Cannot list buckets — %s", exc)
            return []

        for bucket in buckets:
            name = bucket["Name"]
            region = _get_bucket_region(s3, name)

            try:
                resp = s3.get_bucket_versioning(Bucket=name)
                status = resp.get("Status", "")
                if status != "Enabled":
                    findings.append(
                        Finding(
                            check_id=self.check_id,
                            title=self.title,
                            severity=self.severity,
                            resource=_bucket_arn(name),
                            region=region,
                            cis_control="2.1.3",
                            description=(
                                f"Bucket '{name}' has versioning status '{status or 'Disabled'}'. "
                                "Without versioning, accidentally deleted or overwritten objects "
                                "cannot be recovered."
                            ),
                            remediation=(
                                "Enable versioning: S3 → Bucket → Properties → Bucket Versioning "
                                "→ Enable. Consider adding a lifecycle policy to expire old "
                                "versions and control storage costs."
                            ),
                            extra={"versioning_status": status or "Disabled"},
                        )
                    )
            except botocore.exceptions.ClientError as exc:
                logger.warning("S3-003: get_bucket_versioning for %s — %s", name, exc)

        return findings


class S3LoggingCheck(BaseCheck):
    """CIS 2.1.4 — Ensure S3 bucket server access logging is enabled."""

    check_id = "S3-004"
    title = "S3 bucket does not have server access logging enabled"
    severity = Severity.LOW

    def run(self, session: Any) -> list[Finding]:
        """Scan all S3 buckets for missing server access logging.

        Args:
            session: boto3.Session to use for AWS API calls.

        Returns:
            Findings for any bucket without access logging configured.
        """
        s3 = session.client("s3")
        findings: list[Finding] = []

        try:
            buckets = s3.list_buckets().get("Buckets", [])
        except botocore.exceptions.ClientError as exc:
            logger.warning("S3-004: Cannot list buckets — %s", exc)
            return []

        for bucket in buckets:
            name = bucket["Name"]
            region = _get_bucket_region(s3, name)

            try:
                resp = s3.get_bucket_logging(Bucket=name)
                logging_enabled = bool(resp.get("LoggingEnabled"))
                if not logging_enabled:
                    findings.append(
                        Finding(
                            check_id=self.check_id,
                            title=self.title,
                            severity=self.severity,
                            resource=_bucket_arn(name),
                            region=region,
                            cis_control="2.1.4",
                            description=(
                                f"Bucket '{name}' does not have server access logging enabled. "
                                "Without access logs, unauthorized or unusual access to objects "
                                "cannot be detected or investigated."
                            ),
                            remediation=(
                                "Enable server access logging: S3 → Bucket → Properties → "
                                "Server access logging → Enable. Specify a target bucket and "
                                "prefix for the log files. The logging target bucket should "
                                "be in the same region."
                            ),
                        )
                    )
            except botocore.exceptions.ClientError as exc:
                logger.warning("S3-004: get_bucket_logging for %s — %s", name, exc)

        return findings


ALL_CHECKS: list[BaseCheck] = [
    S3PublicAccessCheck(),
    S3EncryptionCheck(),
    S3VersioningCheck(),
    S3LoggingCheck(),
]
