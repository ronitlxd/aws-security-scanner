"""Tests for EBS security checks using moto mocked AWS."""

from __future__ import annotations

import boto3
import pytest
from moto import mock_aws

from scanner.checks.ebs_checks import EBSEncryptionCheck, EBSPublicSnapshotCheck

_REGION = "us-east-1"


def _make_session() -> boto3.Session:
    return boto3.Session(region_name=_REGION)


# ---------------------------------------------------------------------------
# EBSEncryptionCheck (EBS-001)
# ---------------------------------------------------------------------------


class TestEBSEncryptionCheck:
    @mock_aws
    def test_finds_unencrypted_volume(self) -> None:
        session = _make_session()
        ec2 = session.client("ec2")
        ec2.create_volume(
            AvailabilityZone=f"{_REGION}a",
            Size=10,
            Encrypted=False,
        )

        findings = EBSEncryptionCheck().run(session)
        assert any(f.check_id == "EBS-001" for f in findings)

    @mock_aws
    def test_no_finding_for_encrypted_volume(self) -> None:
        session = _make_session()
        ec2 = session.client("ec2")
        vol = ec2.create_volume(
            AvailabilityZone=f"{_REGION}a",
            Size=10,
            Encrypted=True,
        )

        findings = EBSEncryptionCheck().run(session)
        vol_id = vol["VolumeId"]
        enc_findings = [f for f in findings if vol_id in f.resource]
        assert not enc_findings

    @mock_aws
    def test_mixed_volumes_only_flags_unencrypted(self) -> None:
        session = _make_session()
        ec2 = session.client("ec2")
        unencrypted = ec2.create_volume(
            AvailabilityZone=f"{_REGION}a",
            Size=10,
            Encrypted=False,
        )
        encrypted = ec2.create_volume(
            AvailabilityZone=f"{_REGION}a",
            Size=20,
            Encrypted=True,
        )

        findings = EBSEncryptionCheck().run(session)
        flagged_ids = {f.extra.get("volume_id") for f in findings if f.check_id == "EBS-001"}
        assert unencrypted["VolumeId"] in flagged_ids
        assert encrypted["VolumeId"] not in flagged_ids

    @mock_aws
    def test_no_volumes_returns_empty(self) -> None:
        session = _make_session()
        findings = EBSEncryptionCheck().run(session)
        assert findings == []


# ---------------------------------------------------------------------------
# EBSPublicSnapshotCheck (EBS-002)
# ---------------------------------------------------------------------------


class TestEBSPublicSnapshotCheck:
    @mock_aws
    def test_finds_public_snapshot(self) -> None:
        session = _make_session()
        ec2 = session.client("ec2")
        vol = ec2.create_volume(
            AvailabilityZone=f"{_REGION}a",
            Size=5,
        )
        snap = ec2.create_snapshot(VolumeId=vol["VolumeId"])
        ec2.modify_snapshot_attribute(
            SnapshotId=snap["SnapshotId"],
            Attribute="createVolumePermission",
            OperationType="add",
            GroupNames=["all"],
        )

        findings = EBSPublicSnapshotCheck().run(session)
        assert any(f.check_id == "EBS-002" for f in findings)

    @mock_aws
    def test_no_finding_for_private_snapshot(self) -> None:
        session = _make_session()
        ec2 = session.client("ec2")
        vol = ec2.create_volume(
            AvailabilityZone=f"{_REGION}a",
            Size=5,
        )
        snap = ec2.create_snapshot(VolumeId=vol["VolumeId"])
        # No permissions modified — snapshot is private by default

        findings = EBSPublicSnapshotCheck().run(session)
        snap_findings = [
            f for f in findings
            if f.check_id == "EBS-002" and snap["SnapshotId"] in f.resource
        ]
        assert not snap_findings

    @mock_aws
    def test_no_snapshots_returns_empty(self) -> None:
        session = _make_session()
        findings = EBSPublicSnapshotCheck().run(session)
        assert findings == []

    @mock_aws
    def test_severity_is_critical(self) -> None:
        session = _make_session()
        ec2 = session.client("ec2")
        vol = ec2.create_volume(AvailabilityZone=f"{_REGION}a", Size=5)
        snap = ec2.create_snapshot(VolumeId=vol["VolumeId"])
        ec2.modify_snapshot_attribute(
            SnapshotId=snap["SnapshotId"],
            Attribute="createVolumePermission",
            OperationType="add",
            GroupNames=["all"],
        )

        findings = EBSPublicSnapshotCheck().run(session)
        public_findings = [f for f in findings if f.check_id == "EBS-002"]
        assert all(f.severity.value == "CRITICAL" for f in public_findings)
