"""Tests for S3 security checks using moto mocked AWS."""

from __future__ import annotations

import boto3
import pytest
from moto import mock_aws

from scanner.checks.s3_checks import (
    S3PublicAccessCheck,
    S3EncryptionCheck,
    S3VersioningCheck,
    S3LoggingCheck,
)

_REGION = "us-east-1"
_BUCKET = "test-bucket-scanner"
_LOG_BUCKET = "test-log-bucket"


def _make_session() -> boto3.Session:
    return boto3.Session(region_name=_REGION)


# ---------------------------------------------------------------------------
# S3PublicAccessCheck (S3-001)
# ---------------------------------------------------------------------------


class TestS3PublicAccessCheck:
    @mock_aws
    def test_finds_bucket_without_public_access_block(self) -> None:
        session = _make_session()
        s3 = session.client("s3")
        s3.create_bucket(Bucket=_BUCKET)
        # No public access block set → should flag

        findings = S3PublicAccessCheck().run(session)
        assert any(f.check_id == "S3-001" for f in findings)

    @mock_aws
    def test_no_finding_when_all_blocks_enabled(self) -> None:
        session = _make_session()
        s3 = session.client("s3")
        s3.create_bucket(Bucket=_BUCKET)
        s3.put_public_access_block(
            Bucket=_BUCKET,
            PublicAccessBlockConfiguration={
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            },
        )

        findings = S3PublicAccessCheck().run(session)
        assert not any(
            f.check_id == "S3-001" and _BUCKET in f.resource for f in findings
        )

    @mock_aws
    def test_no_buckets_returns_empty(self) -> None:
        session = _make_session()
        findings = S3PublicAccessCheck().run(session)
        assert findings == []


# ---------------------------------------------------------------------------
# S3EncryptionCheck (S3-002)
# ---------------------------------------------------------------------------


class TestS3EncryptionCheck:
    @mock_aws
    def test_finds_unencrypted_bucket(self) -> None:
        session = _make_session()
        s3 = session.client("s3")
        s3.create_bucket(Bucket=_BUCKET)
        # No encryption configured

        findings = S3EncryptionCheck().run(session)
        assert any(f.check_id == "S3-002" and _BUCKET in f.resource for f in findings)

    @mock_aws
    def test_no_finding_when_encryption_enabled(self) -> None:
        session = _make_session()
        s3 = session.client("s3")
        s3.create_bucket(Bucket=_BUCKET)
        s3.put_bucket_encryption(
            Bucket=_BUCKET,
            ServerSideEncryptionConfiguration={
                "Rules": [
                    {
                        "ApplyServerSideEncryptionByDefault": {
                            "SSEAlgorithm": "AES256",
                        }
                    }
                ]
            },
        )

        findings = S3EncryptionCheck().run(session)
        assert not any(
            f.check_id == "S3-002" and _BUCKET in f.resource for f in findings
        )

    @mock_aws
    def test_sse_kms_also_passes(self) -> None:
        session = _make_session()
        s3 = session.client("s3")
        s3.create_bucket(Bucket=_BUCKET)
        s3.put_bucket_encryption(
            Bucket=_BUCKET,
            ServerSideEncryptionConfiguration={
                "Rules": [
                    {
                        "ApplyServerSideEncryptionByDefault": {
                            "SSEAlgorithm": "aws:kms",
                        }
                    }
                ]
            },
        )

        findings = S3EncryptionCheck().run(session)
        assert not any(
            f.check_id == "S3-002" and _BUCKET in f.resource for f in findings
        )


# ---------------------------------------------------------------------------
# S3VersioningCheck (S3-003)
# ---------------------------------------------------------------------------


class TestS3VersioningCheck:
    @mock_aws
    def test_finds_bucket_without_versioning(self) -> None:
        session = _make_session()
        s3 = session.client("s3")
        s3.create_bucket(Bucket=_BUCKET)

        findings = S3VersioningCheck().run(session)
        assert any(f.check_id == "S3-003" and _BUCKET in f.resource for f in findings)

    @mock_aws
    def test_no_finding_when_versioning_enabled(self) -> None:
        session = _make_session()
        s3 = session.client("s3")
        s3.create_bucket(Bucket=_BUCKET)
        s3.put_bucket_versioning(
            Bucket=_BUCKET,
            VersioningConfiguration={"Status": "Enabled"},
        )

        findings = S3VersioningCheck().run(session)
        assert not any(
            f.check_id == "S3-003" and _BUCKET in f.resource for f in findings
        )

    @mock_aws
    def test_suspended_versioning_is_flagged(self) -> None:
        session = _make_session()
        s3 = session.client("s3")
        s3.create_bucket(Bucket=_BUCKET)
        s3.put_bucket_versioning(
            Bucket=_BUCKET,
            VersioningConfiguration={"Status": "Suspended"},
        )

        findings = S3VersioningCheck().run(session)
        assert any(
            f.check_id == "S3-003"
            and _BUCKET in f.resource
            and "Suspended" in f.description
            for f in findings
        )


# ---------------------------------------------------------------------------
# S3LoggingCheck (S3-004)
# ---------------------------------------------------------------------------


class TestS3LoggingCheck:
    @mock_aws
    def test_finds_bucket_without_logging(self) -> None:
        session = _make_session()
        s3 = session.client("s3")
        s3.create_bucket(Bucket=_BUCKET)

        findings = S3LoggingCheck().run(session)
        assert any(f.check_id == "S3-004" and _BUCKET in f.resource for f in findings)

    @mock_aws
    def test_no_finding_when_logging_enabled(self) -> None:
        session = _make_session()
        s3 = session.client("s3")
        s3.create_bucket(Bucket=_BUCKET)
        s3.create_bucket(Bucket=_LOG_BUCKET)
        s3.put_bucket_acl(Bucket=_LOG_BUCKET, ACL="log-delivery-write")
        s3.put_bucket_logging(
            Bucket=_BUCKET,
            BucketLoggingStatus={
                "LoggingEnabled": {
                    "TargetBucket": _LOG_BUCKET,
                    "TargetPrefix": "logs/",
                }
            },
        )

        findings = S3LoggingCheck().run(session)
        assert not any(
            f.check_id == "S3-004" and _BUCKET in f.resource for f in findings
        )
