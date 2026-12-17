"""Context evidence for human reviewers; never changes severity or permissions."""
from pathlib import PurePosixPath

def annotate_findings(findings, text, source_kind):
    """Attach source context without trusting a document's claims of safety."""
    lines = text.splitlines()
    result = []
    for finding in findings:
        item = dict(finding)
        line = item.get("line")
        item["source_kind"] = source_kind
        item["context_review_required"] = True
        if type(line) is int and 1 <= line <= len(lines):
            item["source_location_verified"] = True
        else:
            item["source_location_verified"] = False
        # Descriptions and quoted examples are evidence for manual review only.
        item["context_note"] = (
            "Documentation may contain examples or warnings; examine intent and actual tool permissions."
            if source_kind == "documentation" else
            "Inspect the source and actual permitted behavior before approval."
        )
        result.append(item)
    return result

def source_kind_for_file(filename):
    return "documentation" if PurePosixPath(filename).suffix.lower() in (".md", ".txt") else "configuration_or_code"
