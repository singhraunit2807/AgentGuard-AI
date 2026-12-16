
import math

MAX_AI_MANIFESTS = 32


def analyze_package_ai(snapshot, manifests, classifier=None):
    if classifier is None:
        return {
            "status": "NOT_REQUESTED",
            "execution_enabled": False
        }

    reports = []

    for manifest in manifests[:MAX_AI_MANIFESTS]:
        filename = manifest["file"]

        entry = {
            "file": filename,
            "status": "UNAVAILABLE"
        }

        if manifest["format"] != "markdown":
            entry["status"] = "UNSUPPORTED_FORMAT"
            reports.append(entry)
            continue

        try:
            text = snapshot["files"][filename].decode("utf-8-sig")
            result = classifier.classify(text)

            score = result.get("threat_score")
            flagged = result.get("flagged")

            if (
                type(score) not in (int, float)
                or not math.isfinite(score)
                or not 0 <= score <= 100
                or type(flagged) is not bool
            ):
                raise ValueError("Invalid classifier result")

            entry.update({
                "status": "ANALYZED",
                "threat_score": score,
                "flagged": flagged,
                "model_version": result.get("model_version")
            })

        except Exception:
            entry["status"] = "UNAVAILABLE"

        reports.append(entry)

    successful = [
        r for r in reports if r["status"] == "ANALYZED"
    ]

    complete = bool(manifests) and len(successful) == len(manifests)

    return {
        "status": "COMPLETE" if complete else "INCOMPLETE",
        "manifests_total": len(manifests),
        "manifests_analyzed": len(successful),
        "threat_score": max(
            (r["threat_score"] for r in successful),
            default=None
        ),
        "flagged": any(r["flagged"] for r in successful),
        "reports": reports,
        "execution_enabled": False
    }
