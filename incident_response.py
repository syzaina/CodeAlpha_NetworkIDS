
def recommend_response(signature, priority):
    signature = signature.lower()

    if "icmp" in signature or "ping" in signature:
        return [
            "Verify whether the source belongs to an authorised host.",
            "Review ICMP traffic frequency and destinations.",
            "Determine whether the activity is legitimate diagnostics.",
            "Escalate if unauthorised reconnaissance is confirmed."
        ]

    if "ssh" in signature:
        return [
            "Review SSH authentication logs.",
            "Check for repeated failed login attempts.",
            "Verify the source IP and affected accounts.",
            "Consider restricting access after confirming malicious activity."
        ]

    if "flood" in signature:
        return [
            "Review packet rate and connection statistics.",
            "Assess availability of the affected service.",
            "Determine whether the traffic is abnormal.",
            "Escalate confirmed service disruption."
        ]

    if "scan" in signature:
        return [
            "Review destination ports and connection patterns.",
            "Check whether authorised scanning is scheduled.",
            "Investigating the source host.",
            "Escalate confirmed unauthorised scanning."
        ]

    return [
        "Review the original Suricata event.",
        "Validate the source and destination.",
        "Collect supporting evidence.",
        "Escalate according to the assessed risk."
    ]


def escalation_priority(priority, alert_count):
    if priority == "High":
        return "P1 - Urgent review"

    if priority == "Medium" and alert_count >= 5:
        return "P1 - Urgent review"

    if priority == "Medium":
        return "P2 - Investigate"

    if priority == "Low" and alert_count >= 10:
        return "P2 - Investigate"

    if priority in ("Low", "Informational"):
        return "P3 - Monitor"

    return "Unclassified - Manual review"
