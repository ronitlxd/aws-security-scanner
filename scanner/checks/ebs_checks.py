"""EBS security checks mapped to CIS AWS Foundations Benchmark v1.5."""

from __future__ import annotations

import logging
from typing import Any

import botocore.exceptions

from scanner.checks.base import BaseCheck, Finding, Severity

logger = logging.getLogger(__name__)


class EBSEncryptionCheck(BaseCheck):
    """CIS 2.2.1 — Ensure EBS volumes are encrypted at rest."""

    check_id = "EBS-001"
    title = "EBS volume is not encrypted at rest"
    severity = Severity.HIGH

    def run(self, session: Any) -> list[Finding]:
        """Scan all EBS volumes for missing encryption.

        Args:
            session: boto3.Session to use for AWS API calls.

        Returns:
            Findings for any EBS volume that is not encrypted.
        """
        ec2 = session.client("ec2")
        findings: list[Finding] = []

        try:
            region = ec2.meta.region_name
            paginator = ec2.get_paginator("describe_volumes")
            for page in paginator.paginate():
                for volume in page.get("Volumes", []):
                    if not volume.get("Encrypted", False):
                        volume_id = volume["VolumeId"]
                        attachments = volume.get("Attachments", [])
                        instance_ids = [a.get("InstanceId", "") for a in attachments]
                        findings.append(
                            Finding(
                                check_id=self.check_id,
                                title=self.title,
                                severity=self.severity,
                                resource=(
                                    f"arn:aws:ec2:{region}:123456789012:volume/{volume_id}"
                                ),
                                region=region,
                                cis_control="2.2.1",
                                description=(
                                    f"EBS volume '{volume_id}' ({volume.get('Size', 0)} GiB, "
                                    f"type {volume.get('VolumeType', 'unknown')}) is not "
                                    "encrypted at rest. Data on unencrypted volumes is readable "
                                    "if the volume is detached or a snapshot is shared."
                                    + (
                                        f" Attached to: {', '.join(instance_ids)}."
                                        if instance_ids else ""
                                    )
                                ),
                                remediation=(
                                    "To encrypt an existing volume: (1) Create a snapshot of "
                                    "the volume, (2) copy the snapshot with encryption enabled, "
                                    "(3) create a new encrypted volume from the snapshot, "
                                    "(4) stop the instance, swap the volume, restart. "
                                    "Enable 'EBS encryption by default' in EC2 settings to "
                                    "automatically encrypt all future volumes."
                                ),
                                extra={
                                    "volume_id": volume_id,
                                    "size_gib": volume.get("Size"),
                                    "volume_type": volume.get("VolumeType"),
                                    "attached_instances": instance_ids,
                                },
                            )
                        )
        except botocore.exceptions.ClientError as exc:
            logger.warning("EBS-001: describe_volumes failed — %s", exc)

        return findings


class EBSPublicSnapshotCheck(BaseCheck):
    """CIS 2.2.2 — Ensure EBS snapshots are not publicly restorable."""

    check_id = "EBS-002"
    title = "EBS snapshot is publicly accessible"
    severity = Severity.CRITICAL

    def run(self, session: Any) -> list[Finding]:
        """Scan all owned EBS snapshots for public visibility.

        Args:
            session: boto3.Session to use for AWS API calls.

        Returns:
            Findings for any EBS snapshot with public restore permissions.
        """
        ec2 = session.client("ec2")
        findings: list[Finding] = []

        try:
            region = ec2.meta.region_name
            paginator = ec2.get_paginator("describe_snapshots")
            for page in paginator.paginate(OwnerIds=["self"]):
                for snapshot in page.get("Snapshots", []):
                    snapshot_id = snapshot["SnapshotId"]

                    try:
                        perms = ec2.describe_snapshot_attribute(
                            SnapshotId=snapshot_id,
                            Attribute="createVolumePermission",
                        )
                        create_perms = perms.get("CreateVolumePermissions", [])
                        is_public = any(
                            p.get("Group") == "all" for p in create_perms
                        )
                    except botocore.exceptions.ClientError as exc:
                        logger.warning(
                            "EBS-002: describe_snapshot_attribute for %s — %s",
                            snapshot_id,
                            exc,
                        )
                        continue

                    if is_public:
                        findings.append(
                            Finding(
                                check_id=self.check_id,
                                title=self.title,
                                severity=self.severity,
                                resource=(
                                    f"arn:aws:ec2:{region}:123456789012:snapshot/{snapshot_id}"
                                ),
                                region=region,
                                cis_control="2.2.2",
                                description=(
                                    f"EBS snapshot '{snapshot_id}' "
                                    f"(volume: {snapshot.get('VolumeId', 'unknown')}, "
                                    f"{snapshot.get('VolumeSize', 0)} GiB) is publicly "
                                    "accessible. Any AWS account can use this snapshot to "
                                    "create a volume and read your data."
                                ),
                                remediation=(
                                    "Remove the public permission: EC2 → Snapshots → "
                                    "select the snapshot → Modify permissions → Private. "
                                    "If sharing is required, specify exact AWS account IDs "
                                    "rather than making the snapshot public."
                                ),
                                extra={
                                    "snapshot_id": snapshot_id,
                                    "volume_id": snapshot.get("VolumeId"),
                                    "size_gib": snapshot.get("VolumeSize"),
                                    "description": snapshot.get("Description", ""),
                                },
                            )
                        )
        except botocore.exceptions.ClientError as exc:
            logger.warning("EBS-002: describe_snapshots failed — %s", exc)

        return findings


ALL_CHECKS: list[BaseCheck] = [
    EBSEncryptionCheck(),
    EBSPublicSnapshotCheck(),
]
