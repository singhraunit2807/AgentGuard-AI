
import json

from .dependency_graph import analyze_dependency_graph

DECLARATION = "agentguard-dependencies.json"


def unique_keys(pairs):
    result = {}

    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate dependency key")
        result[key] = value

    return result


def valid_reference(name):
    return (
        isinstance(name, str)
        and 0 < len(name) <= 128
        and chr(92) not in name
        and ":" not in name
        and all(ord(c) >= 32 for c in name)
        and all(
            part not in ("", ".", "..")
            for part in name.split("/")
        )
        and name.split("/")[-1].lower() in {
            "skill.md", "mcp.json", ".mcp.json",
            "openclaw.yaml", "openclaw.yml"
        }
    )


def analyze_package_dependencies(
    snapshot, manifests, graph_store=None
):
    content = snapshot["files"].get(DECLARATION)

    if content is None:
        return {
            "status": "NOT_DECLARED",
            "requires_review": False,
            "execution_enabled": False
        }

    try:
        declared = json.loads(
            content.decode("utf-8-sig"),
            object_pairs_hook=unique_keys
        )

        if not isinstance(declared, dict):
            raise ValueError("Invalid dependency mapping")

        skills = {m["file"]: [] for m in manifests}

        for name, dependencies in declared.items():
            if name not in skills or not valid_reference(name):
                raise ValueError("Unknown source manifest")

            if not isinstance(dependencies, list):
                raise ValueError("Invalid dependency list")

            if not all(valid_reference(d) for d in dependencies):
                raise ValueError("Invalid dependency reference")

            skills[name] = dependencies

        report = analyze_dependency_graph(skills)

    except (ValueError, TypeError, RecursionError):
        return {
            "status": "INVALID_DECLARATION",
            "requires_review": True,
            "execution_enabled": False
        }

    report["status"] = "ANALYZED"
    report["persistence"] = "NOT_REQUESTED"

    if graph_store is not None:
        try:
            saved = graph_store.save_graph(skills)

            if saved.get("status") != "SAVED":
                raise ValueError("Graph storage failed")

            report["persistence"] = "SAVED"
            report["graph_id"] = saved["graph_id"]

        except Exception:
            report["persistence"] = "UNAVAILABLE"
            report["requires_review"] = True

    return report
