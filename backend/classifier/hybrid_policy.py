
def hybrid_decision(static_verdict, ai, *, complete=True):
    reasons = []

    if static_verdict == "REJECT":
        reasons.append("STATIC_REJECTION")
    elif static_verdict != "ALLOW":
        reasons.append("STATIC_REVIEW_REQUIRED")

    score = ai.get("threat_score")
    flagged = ai.get("flagged")

    valid = (
        type(score) in (int, float)
        and 0 <= score <= 100
        and type(flagged) is bool
    )

    if not valid:
        reasons.append("AI_UNAVAILABLE_OR_INVALID")
    elif flagged:
        reasons.append("AI_THREAT_DETECTED")

    if not complete:
        reasons.append("ANALYSIS_INCOMPLETE")

    reasons.append("MANUAL_APPROVAL_REQUIRED")

    return {
        "verdict": "REJECT" if static_verdict == "REJECT" else "REVIEW",
        "reason_codes": reasons,
        "ai_result_valid": valid,
        "execution_enabled": False
    }
