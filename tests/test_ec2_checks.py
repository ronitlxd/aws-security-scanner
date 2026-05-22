"""Tests for EC2 security group checks using moto mocked AWS."""

from __future__ import annotations

import boto3
import pytest
from moto import mock_aws

from scanner.checks.ec2_checks import (
    EC2SSHOpenCheck,
    EC2RDPOpenCheck,
    EC2AllPortsOpenCheck,
    EC2DefaultSGCheck,
)

_REGION = "us-east-1"


def _make_session() -> boto3.Session:
    return boto3.Session(region_name=_REGION)


def _create_vpc(ec2_client: boto3.client) -> str:
    vpc = ec2_client.create_vpc(CidrBlock="10.0.0.0/16")
    return vpc["Vpc"]["VpcId"]


# ---------------------------------------------------------------------------
# EC2SSHOpenCheck (EC2-001)
# ---------------------------------------------------------------------------


class TestEC2SSHOpenCheck:
    @mock_aws
    def test_finds_sg_with_open_ssh(self) -> None:
        session = _make_session()
        ec2 = session.client("ec2")
        vpc_id = _create_vpc(ec2)
        sg = ec2.create_security_group(
            GroupName="open-ssh-sg",
            Description="Test SG",
            VpcId=vpc_id,
        )
        ec2.authorize_security_group_ingress(
            GroupId=sg["GroupId"],
            IpPermissions=[{
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }],
        )

        findings = EC2SSHOpenCheck().run(session)
        assert any(f.check_id == "EC2-001" for f in findings)

    @mock_aws
    def test_no_finding_for_restricted_ssh(self) -> None:
        session = _make_session()
        ec2 = session.client("ec2")
        vpc_id = _create_vpc(ec2)
        sg = ec2.create_security_group(
            GroupName="restricted-ssh-sg",
            Description="Test SG",
            VpcId=vpc_id,
        )
        ec2.authorize_security_group_ingress(
            GroupId=sg["GroupId"],
            IpPermissions=[{
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "203.0.113.0/24"}],  # RFC 5737 doc range
            }],
        )

        findings = EC2SSHOpenCheck().run(session)
        new_sg_findings = [
            f for f in findings if sg["GroupId"] in f.resource
        ]
        assert not new_sg_findings

    @mock_aws
    def test_no_security_groups_returns_empty(self) -> None:
        session = _make_session()
        # moto creates a default VPC and default SG — filter by our specific check
        findings = EC2SSHOpenCheck().run(session)
        # Default SG has no custom rules, so should have no SSH finding
        assert not any(f.check_id == "EC2-001" for f in findings)


# ---------------------------------------------------------------------------
# EC2RDPOpenCheck (EC2-002)
# ---------------------------------------------------------------------------


class TestEC2RDPOpenCheck:
    @mock_aws
    def test_finds_sg_with_open_rdp(self) -> None:
        session = _make_session()
        ec2 = session.client("ec2")
        vpc_id = _create_vpc(ec2)
        sg = ec2.create_security_group(
            GroupName="open-rdp-sg",
            Description="Test SG",
            VpcId=vpc_id,
        )
        ec2.authorize_security_group_ingress(
            GroupId=sg["GroupId"],
            IpPermissions=[{
                "IpProtocol": "tcp",
                "FromPort": 3389,
                "ToPort": 3389,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }],
        )

        findings = EC2RDPOpenCheck().run(session)
        assert any(f.check_id == "EC2-002" for f in findings)

    @mock_aws
    def test_no_finding_for_restricted_rdp(self) -> None:
        session = _make_session()
        ec2 = session.client("ec2")
        vpc_id = _create_vpc(ec2)
        sg = ec2.create_security_group(
            GroupName="restricted-rdp-sg",
            Description="Test SG",
            VpcId=vpc_id,
        )
        ec2.authorize_security_group_ingress(
            GroupId=sg["GroupId"],
            IpPermissions=[{
                "IpProtocol": "tcp",
                "FromPort": 3389,
                "ToPort": 3389,
                "IpRanges": [{"CidrIp": "198.51.100.0/24"}],
            }],
        )

        findings = EC2RDPOpenCheck().run(session)
        rdp_findings = [f for f in findings if sg["GroupId"] in f.resource]
        assert not rdp_findings


# ---------------------------------------------------------------------------
# EC2AllPortsOpenCheck (EC2-003)
# ---------------------------------------------------------------------------


class TestEC2AllPortsOpenCheck:
    @mock_aws
    def test_finds_sg_with_all_ports_open(self) -> None:
        session = _make_session()
        ec2 = session.client("ec2")
        vpc_id = _create_vpc(ec2)
        sg = ec2.create_security_group(
            GroupName="all-ports-open-sg",
            Description="Test SG",
            VpcId=vpc_id,
        )
        ec2.authorize_security_group_ingress(
            GroupId=sg["GroupId"],
            IpPermissions=[{
                "IpProtocol": "-1",
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }],
        )

        findings = EC2AllPortsOpenCheck().run(session)
        assert any(f.check_id == "EC2-003" for f in findings)

    @mock_aws
    def test_no_finding_for_protocol_specific_rule(self) -> None:
        session = _make_session()
        ec2 = session.client("ec2")
        vpc_id = _create_vpc(ec2)
        sg = ec2.create_security_group(
            GroupName="specific-rule-sg",
            Description="Test SG",
            VpcId=vpc_id,
        )
        ec2.authorize_security_group_ingress(
            GroupId=sg["GroupId"],
            IpPermissions=[{
                "IpProtocol": "tcp",
                "FromPort": 443,
                "ToPort": 443,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }],
        )

        findings = EC2AllPortsOpenCheck().run(session)
        all_port_findings = [f for f in findings if sg["GroupId"] in f.resource]
        assert not all_port_findings


# ---------------------------------------------------------------------------
# EC2DefaultSGCheck (EC2-004)
# ---------------------------------------------------------------------------


class TestEC2DefaultSGCheck:
    @mock_aws
    def test_finds_default_sg_with_rules(self) -> None:
        session = _make_session()
        ec2 = session.client("ec2")
        # moto creates a default VPC + default SG automatically
        # The default SG created by moto already has a self-referencing egress rule
        findings = EC2DefaultSGCheck().run(session)
        # There should be at least one finding for the default SG with egress rules
        assert any(f.check_id == "EC2-004" for f in findings)

    @mock_aws
    def test_custom_sg_with_rules_not_flagged_as_default(self) -> None:
        session = _make_session()
        ec2 = session.client("ec2")
        vpc_id = _create_vpc(ec2)
        sg = ec2.create_security_group(
            GroupName="my-custom-sg",
            Description="Not a default SG",
            VpcId=vpc_id,
        )
        ec2.authorize_security_group_ingress(
            GroupId=sg["GroupId"],
            IpPermissions=[{
                "IpProtocol": "tcp",
                "FromPort": 80,
                "ToPort": 80,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }],
        )

        findings = EC2DefaultSGCheck().run(session)
        # Custom SG should not appear in default SG findings
        custom_sg_findings = [f for f in findings if sg["GroupId"] in f.resource]
        assert not custom_sg_findings
