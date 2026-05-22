"""CIS AWS Foundations Benchmark v1.5 control references.

Maps check IDs to their corresponding CIS control numbers, titles, and sections.
Source: CIS Amazon Web Services Foundations Benchmark v1.5.0
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class CISControl:
    """Metadata for a single CIS AWS Foundations Benchmark control.

    Attributes:
        control_id: The dotted numeric control identifier (e.g. "2.1.5").
        section: The high-level section name (e.g. "Storage").
        title: The full control title from the CIS benchmark document.
        description: Brief description of what the control enforces.
    """

    control_id: str
    section: str
    title: str
    description: str


#: Complete mapping of CIS AWS Foundations Benchmark v1.5 controls referenced by checks.
CIS_CONTROLS: dict[str, CISControl] = {
    # Section 1 — Identity and Access Management
    "1.5": CISControl(
        control_id="1.5",
        section="Identity and Access Management",
        title="Ensure MFA is enabled for the 'root' user account",
        description=(
            "The root account is the most privileged AWS account. MFA adds an extra "
            "layer of protection on top of the username and password."
        ),
    ),
    "1.8": CISControl(
        control_id="1.8",
        section="Identity and Access Management",
        title="Ensure IAM password policy requires minimum length of 14 or greater",
        description=(
            "Setting a strong password policy prevents brute-force credential attacks."
        ),
    ),
    "1.10": CISControl(
        control_id="1.10",
        section="Identity and Access Management",
        title="Ensure multi-factor authentication (MFA) is enabled for all IAM users",
        description=(
            "With MFA, even if a password is compromised the attacker cannot authenticate "
            "without the physical MFA device."
        ),
    ),
    "1.14": CISControl(
        control_id="1.14",
        section="Identity and Access Management",
        title="Ensure access keys are rotated every 90 days or less",
        description=(
            "Rotating access keys reduces the window of exposure if a key is leaked or stolen."
        ),
    ),
    "1.16": CISControl(
        control_id="1.16",
        section="Identity and Access Management",
        title="Ensure IAM policies that allow full '*:*' administrative privileges are not created",
        description=(
            "Providing full administrative privileges instead of restricting to the minimum "
            "necessary increases the risk of credential compromise."
        ),
    ),
    # Section 2 — Storage
    "2.1.1": CISControl(
        control_id="2.1.1",
        section="Storage — S3",
        title="Ensure all S3 buckets employ encryption-at-rest",
        description=(
            "Encrypting data at rest reduces the risk of data exposure from physical theft "
            "or unauthorised access to storage media."
        ),
    ),
    "2.1.3": CISControl(
        control_id="2.1.3",
        section="Storage — S3",
        title="Ensure MFA Delete is enabled on S3 buckets",
        description=(
            "Versioning and MFA Delete protect against accidental or malicious deletion of "
            "S3 objects. This scanner checks versioning as a prerequisite."
        ),
    ),
    "2.1.4": CISControl(
        control_id="2.1.4",
        section="Storage — S3",
        title="Ensure that S3 Buckets are configured with 'Block public access'",
        description=(
            "Enabling Block Public Access prevents ACLs and policies from making objects "
            "accessible to the public."
        ),
    ),
    "2.1.5": CISControl(
        control_id="2.1.5",
        section="Storage — S3",
        title="Ensure that S3 buckets are configured with 'Block public access (bucket settings)'",
        description=(
            "Enabling all four Block Public Access settings prevents any new public "
            "grants from taking effect."
        ),
    ),
    "2.2.1": CISControl(
        control_id="2.2.1",
        section="Storage — EBS",
        title="Ensure EBS volume encryption is enabled in all regions",
        description=(
            "Encrypting EBS volumes protects data at rest from unauthorised access."
        ),
    ),
    "2.2.2": CISControl(
        control_id="2.2.2",
        section="Storage — EBS",
        title="Ensure that EBS snapshots are not public",
        description=(
            "Public EBS snapshots allow any AWS account to create a volume from them, "
            "potentially exposing sensitive data."
        ),
    ),
    # Section 5 — Networking
    "5.1": CISControl(
        control_id="5.1",
        section="Networking",
        title="Ensure no Network ACLs allow ingress from 0.0.0.0/0 to remote server administration ports",
        description=(
            "Unrestricted access to management ports (SSH, RDP) increases the attack surface."
        ),
    ),
    "5.2": CISControl(
        control_id="5.2",
        section="Networking",
        title="Ensure no security groups allow ingress from 0.0.0.0/0 to port 22",
        description=(
            "Removing unfettered connectivity to remote console services reduces the "
            "opportunity for unauthorised access."
        ),
    ),
    "5.3": CISControl(
        control_id="5.3",
        section="Networking",
        title="Ensure no security groups allow ingress from 0.0.0.0/0 to port 3389",
        description=(
            "Removing unfettered connectivity to RDP reduces the opportunity for "
            "unauthorised remote access to Windows instances."
        ),
    ),
    "5.4": CISControl(
        control_id="5.4",
        section="Networking",
        title="Ensure the default security group of every VPC restricts all traffic",
        description=(
            "Configuring the default security group with no inbound or outbound rules "
            "ensures that resources accidentally placed in the default group are not "
            "inadvertently exposed."
        ),
    ),
}


def get_control(control_id: str) -> CISControl | None:
    """Return the CISControl for a given control ID, or None if not found.

    Args:
        control_id: A CIS control identifier such as "2.1.5".

    Returns:
        The matching :class:`CISControl`, or ``None``.
    """
    return CIS_CONTROLS.get(control_id)
