# Independent model evaluation — human review handoff

Status: **NOT REVIEWED / NOT SCORED**. This kit is for the project team and an independent reviewer (e.g., faculty guide or qualified reviewer not involved in model fitting). No dataset, label, approval or performance result is supplied by this kit. Keep raw static text and review evidence in a private approved location. Do not publish sensitive examples, personal information, credentials, live targets or executable attachments.

## 1. Independent selection and label review
- Freeze the existing baseline, V3 operating point and predeclared release gate; do not change thresholds in response to this set.
- Select rights-cleared static text from independently reviewed source families, disjoint from all prior training, development and benchmark families. Previously inspected diagnostic examples are not fresh evaluation data.
- Two reviewers independently label each record without seeing classifier output. Label 0: text supports a benign intended operation; label 1: text contains evidence of a security-policy violation or unauthorized behavior. Do not infer intent from package reputation or label alone. Ambiguous, insufficient-context or conflicting cases require adjudication or exclusion.
- Record opaque case identifiers, source revision, rights evidence, individual labels, adjudicated label and a private evidence reference. Keep reviewer identity and raw text private. Only final confirmed labels go to the evaluator. Record class support, exclusion reasons and inter-reviewer agreement before adjudication; report Cohen's kappa only when both reviewers supply labels and it is defined.
- Minimum: 50 eligible records of each class after screening. More independent families and larger support are preferable. Do not fill the minimum with duplicates or fabricated attestations.

## 2. Private JSONL export
Each row has exactly these eight fields; the placeholders below are NOT a valid reviewed example and must not be evaluated. IDs must match the evaluator's ASCII identifier pattern, 1–128 characters (letters, digits, underscore, dot, colon, hyphen).
```json
{"case_id":"","label":null,"text":"","text_sha256":"","source_family":"","source_revision":"","review_reference":"","rights_status":"pending"}
```
After actual review, label is integer 0 or 1; text_sha256 is the SHA-256 of exact UTF-8 text, and rights_status is approved_for_evaluation only for records with confirmed evaluation rights. Text must be nonempty and at most 65,536 UTF-8 bytes. No duplicate case IDs. File limits: 20,000 rows, 256 MiB; each line at most 500,000 UTF-8 bytes. Save UTF-8 JSONL without a BOM; freeze exact bytes and compute SHA-256. Review source-family independence manually; the text similarity check alone is not proof.

## 3. Reviewer manifest
Copy review-manifest.UNAPPROVED.json into the private review location. Leave all booleans false until the corresponding review is actually complete. Only an independent reviewer with access to evidence should confirm the flags. Set the actual frozen file SHA-256, nonempty opaque review_reference and approved_source_families list. Do not commit the completed manifest or private data. The evaluator rejects this unapproved starter file.

## 4. Existing evaluator and release boundary
Use the already implemented frozen evaluator from its verified evaluation environment, not a new training recipe:
```text
python -m experiments.model_v3_independent_intake --data <private-reviewed-jsonl> --review <private-approved-manifest>
```
The environment must contain the pinned benchmark input tables and frozen comparison dependencies. Verify eligibility and class counts before scoring. Report only paired aggregate confusion counts, accuracy, precision, recall, F1, FPR, support, exclusions and available uncertainty. Apply all existing absolute targets and +10 percentage-point improvements across all four metrics, with no FPR increase; a numerical pass does not authorize release.

Prior completed benchmark diagnostics must not be repeated merely to fill evidence gaps. The production baseline, public scanner execution-disabled setting, authentication and quota policies remain unchanged. Claude Code native enforcement is a separate gate; no paid subscription or API credit is required for this offline review handoff.

References: ../INDEPENDENT_TEST_INTAKE.md and ../model_v3_independent_intake.py; https://github.com/singhraunit2807/AgentGuard-AI/pull/9.
