"""EC2 security checks mapped to CIS AWS Foundations Benchmark v1.5."""

from __future__ import annotations

import logging
from typing import Any

import botocore.exceptions

from scanner.checks.base import BaseCheck, Finding, Severity

logger = logging.getLogger(__name__)

_OPEN_CIDR4 = "0.0.0.0/0"
_OPEN_CIDR6 = "::/0"


def _is_open_cidr(cidr: str) -> bool:
    return cidr in (_OPEN_CIDR4, _OPEN_CIDR6)


class EC2SSHOpenCheck(BaseCheck):
    """CIS 5.2 — Ensure no security group allows unrestricted SSH access."""

    check_id = "EC2-001"
    title = "Security group allows unrestricted SSH access (port 22, 0.0.0.0/0)"
    severity = Severity.HIGH

    def run(self, session: Any) -> list[Finding]:
        """Scan all security groups for open SSH inbound rules.

        Args:
            session: boto3.Session to use for AWS API calls.

        Returns:
            Findings for any security group allowing 0.0.0.0/0 on port 22.
        """
        ec2 = session.client("ec2")
        findings: list[Finding] = []

        try:
            region = ec2.meta.region_name
            paginator = ec2.get_paginator("describe_security_groups")
            for page in paginator.paginate():
                for sg in page.get("SecurityGroups", []):
                    if self._has_open_port(sg.get("IpPermissions", []), 22):
                        sg_id = sg["GroupId"]
                        name = sg.get("GroupName", sg_id)
                        vpc_id = sg.get("VpcId", "unknown")
                        findings.append(
                            Finding(
                                check_id=self.check_id,
                                title=self.title,
                                severity=self.severity,
                                resource=f"arn:aws:ec2:{region}:123456789012:security-group/{sg_id}",
                                region=region,
                                cis_control="5.2",
                                description=(
                                    f"Security group '{name}' ({sg_id}) in VPC {vpc_id} "
                                    "allows inbound SSH (TCP/22) from 0.0.0.0/0 or ::/0. "
                                    "This exposes instances to brute-force and credential "
                                    "stuffing attacks from the entire internet."
                                ),
                                remediation=(
                                    "Remove the unrestricted inbound rule for port 22. "
                                    "Replace it with a rule that restricts SSH to your "
                                    "corporate IP range, a bastion host IP, or use "
                                    "AWS Systems Manager Session Manager to eliminate "
                                    "the need for SSH entirely."
                                ),
                                extra={"sg_id": sg_id, "sg_name": name, "vpc_id": vpc_id},
                            )
                        )
        except botocore.exceptions.ClientError as exc:
            logger.warning("EC2-001: describe_security_groups failed — %s", exc)

        return findings

    @staticmethod
    def _has_open_port(permissions: list[dict], port: int) -> bool:
        for perm in permissions:
            if perm.get("IpProtocol") == "-1":
                # All traffic rule
                for r in perm.get("IpRanges", []):
                    if _is_open_cidr(r.get("CidrIp", "")):
                        return True
                for r in perm.get("Ipv6Ranges", []):
                    if _is_open_cidr(r.get("CidrIpv6", "")):
                        return True
            from_port = perm.get("FromPort", -1)
            to_port = perm.get("ToPort", -1)
            if not (from_port <= port <= to_port):
                continue
            for r in perm.get("IpRanges", []):
                if _is_open_cidr(r.get("CidrIp", "")):
                    return True
            for r in perm.get("Ipv6Ranges", []):
                if _is_open_cidr(r.get("CidrIpv6", "")):
                    return True
        return False


class EC2RDPOpenCheck(BaseCheck):
    """CIS 5.3 — Ensure no security group allows unrestricted RDP access."""

    check_id = "EC2-002"
    title = "Security group allows unrestricted RDP access (port 3389, 0.0.0.0/0)"
    severity = Severity.HIGH

    def run(self, session: Any) -> list[Finding]:
        """Scan all security groups for open RDP inbound rules.

        Args:
            session: boto3.Session to use for AWS API calls.

        Returns:
            Findings for any security group allowing 0.0.0.0/0 on port 3389.
        """
        ec2 = session.client("ec2")
        findings: list[Finding] = []

        try:
            region = ec2.meta.region_name
            paginator = ec2.get_paginator("describe_security_groups")
            for page in paginator.paginate():
                for sg in page.get("SecurityGroups", []):
                    if EC2SSHOpenCheck._has_open_port(sg.get("IpPermissions", []), 3389):
                        sg_id = sg["GroupId"]
                        name = sg.get("GroupName", sg_id)
                        vpc_id = sg.get("VpcId", "unknown")
                        findings.append(
                            Finding(
                                check_id=self.check_id,
                                title=self.title,
                                severity=self.severity,
                                resource=f"arn:aws:ec2:{region}:123456789012:security-group/{sg_id}",
                                region=region,
                                cis_control="5.3",
                                description=(
                                    f"Security group '{name}' ({sg_id}) in VPC {vpc_id} "
                                    "allows inbound RDP (TCP/3389) from 0.0.0.0/0 or ::/0. "
                                    "This exposes Windows instances to remote desktop "
                                    "brute-force attacks from the public internet."
                                ),
                                remediation=(
                                    "Remove the unrestricted inbound rule for port 3389. "
                                    "Restrict RDP to specific IP ranges or use AWS Systems "
                                    "Manager Fleet Manager Remote Desktop to access Windows "
                                    "instances without opening port 3389."
                                ),
                                extra={"sg_id": sg_id, "sg_name": name, "vpc_id": vpc_id},
                            )
                        )
        except botocore.exceptions.ClientError as exc:
            logger.warning("EC2-002: describe_security_groups failed — %s", exc)

        return findings


class EC2AllPortsOpenCheck(BaseCheck):
    """CIS 5.1 — Ensure no security group allows unrestricted access on any port."""

    check_id = "EC2-003"
    title = "Security group allows unrestricted inbound access on all ports"
    severity = Severity.CRITICAL

    def run(self, session: Any) -> list[Finding]:
        """Scan all security groups for rules that allow all traffic from the internet.

        Args:
            session: boto3.Session to use for AWS API calls.

        Returns:
            Findings for any security group with an all-traffic rule open to 0.0.0.0/0.
        """
        ec2 = session.client("ec2")
        findings: list[Finding] = []

        try:
            region = ec2.meta.region_name
            paginator = ec2.get_paginator("describe_security_groups")
            for page in paginator.paginate():
                for sg in page.get("SecurityGroups", []):
                    if self._has_all_ports_open(sg.get("IpPermissions", [])):
                        sg_id = sg["GroupId"]
                        name = sg.get("GroupName", sg_id)
                        vpc_id = sg.get("VpcId", "unknown")
                        findings.append(
                            Finding(
                                check_id=self.check_id,
                                title=self.title,
                                severity=self.severity,
                                resource=f"arn:aws:ec2:{region}:123456789012:security-group/{sg_id}",
                                region=region,
                                cis_control="5.1",
                                description=(
                                    f"Security group '{name}' ({sg_id}) in VPC {vpc_id} "
                                    "allows all inbound traffic (protocol -1, all ports) "
                                    "from 0.0.0.0/0 or ::/0. This provides no network-level "
                                    "protection for attached resources."
                                ),
                                remediation=(
                                    "Replace the all-traffic inbound rule with specific rules "
                                    "for only the protocols and ports your application requires. "
                                    "Apply the principle of least privilege: deny everything "
                                    "by default and allow only what is explicitly needed."
                                ),
                                extra={"sg_id": sg_id, "sg_name": name, "vpc_id": vpc_id},
                            )
                        )
        except botocore.exceptions.ClientError as exc:
            logger.warning("EC2-003: describe_security_groups failed — %s", exc)

        return findings

    @staticmethod
    def _has_all_ports_open(permissions: list[dict]) -> bool:
        for perm in permissions:
            if perm.get("IpProtocol") != "-1":
                continue
            for r in perm.get("IpRanges", []):
                if _is_open_cidr(r.get("CidrIp", "")):
                    return True
            for r in perm.get("Ipv6Ranges", []):
                if _is_open_cidr(r.get("CidrIpv6", "")):
                    return True
        return False


class EC2DefaultSGCheck(BaseCheck):
    """CIS 5.4 — Ensure the default security group restricts all traffic."""

    check_id = "EC2-004"
    title = "Default VPC security group has inbound or outbound rules"
    severity = Severity.MEDIUM

    def run(self, session: Any) -> list[Finding]:
        """Check whether the default security group in each VPC has any rules.

        Args:
            session: boto3.Session to use for AWS API calls.

        Returns:
            Findings for any default security group with non-empty rules.
        """
        ec2 = session.client("ec2")
        findings: list[Finding] = []

        try:
            region = ec2.meta.region_name
            paginator = ec2.get_paginator("describe_security_groups")
            for page in paginator.paginate(
                Filters=[{"Name": "group-name", "Values": ["default"]}]
            ):
                for sg in page.get("SecurityGroups", []):
                    has_inbound = bool(sg.get("IpPermissions"))
                    has_outbound = bool(sg.get("IpPermissionsEgress"))
                    if has_inbound or has_outbound:
                        sg_id = sg["GroupId"]
                        vpc_id = sg.get("VpcId", "unknown")
                        findings.append(
                            Finding(
                                check_id=self.check_id,
                                title=self.title,
                                severity=self.severity,
                                resource=f"arn:aws:ec2:{region}:123456789012:security-group/{sg_id}",
                                region=region,
                                cis_control="5.4",
                                description=(
                                    f"The default security group for VPC {vpc_id} has "
                                    f"{'inbound' if has_inbound else ''}"
                                    f"{' and ' if has_inbound and has_outbound else ''}"
                                    f"{'outbound' if has_outbound else ''} rules. "
                                    "Resources accidentally placed in the default group "
                                    "will have unexpected network access."
                                ),
                                remediation=(
                                    "Remove all inbound and outbound rules from the default "
                                    "security group. Create purpose-specific security groups "
                                    "for your workloads instead. If no resources use the "
                                    "default group, removing its rules prevents accidental exposure."
                                ),
                                extra={"sg_id": sg_id, "vpc_id": vpc_id},
                            )
                        )
        except botocore.exceptions.ClientError as exc:
            logger.warning("EC2-004: describe_security_groups failed — %s", exc)

        return findings


ALL_CHECKS: list[BaseCheck] = [
    EC2SSHOpenCheck(),
    EC2RDPOpenCheck(),
    EC2AllPortsOpenCheck(),
    EC2DefaultSGCheck(),
]
