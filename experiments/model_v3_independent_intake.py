"""Offline independent V3 comparison. No downloads, execution, model export or deployment.

The operator must supply reviewed JSONL and a separate review manifest from an
authorized private location. Self-asserted metadata does not establish rights
or independence; external review remains mandatory. Only aggregates are printed.
"""
import argparse
import hashlib
import json
import re
from collections import Counter
from pathlib import Path
import numpy as np
import pyarrow.parquet as pq
from sklearn.feature_extraction.text import HashingVectorizer
from demo.backend.classifier.skill_classifier import SkillClassifier
from experiments.model_v2.evaluate import metrics, score
from experiments.model_v3_local_profile import build_local_classifier, HASHES
from experiments.model_v3_training import MINIMUM

MIN_CLASS = 50
MAX_ROWS = 20000
MAX_FILE = 256 * 1024 * 1024
ID = re.compile(r"[A-Za-z0-9_.:-]{1,128}")

def digest(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()

def normalized(text):
    return digest(" ".join(text.lower().split()))

def valid_id(value):
    return isinstance(value, str) and ID.fullmatch(value) is not None

def file_hash(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream,"sha256").hexdigest()

def read_inputs(data_path, review_path):
    data_path, review_path = Path(data_path), Path(review_path)
    if data_path.stat().st_size > MAX_FILE or review_path.stat().st_size > 1048576:
        raise ValueError("Input size limit exceeded")
    review = json.loads(review_path.read_text(encoding="utf-8"))
    if (review.get("dataset_sha256") != file_hash(data_path)
        or review.get("rights_reviewed") is not True
        or review.get("source_independence_reviewed") is not True
        or review.get("text_labels_reviewed") is not True
        or not valid_id(review.get("review_reference"))):
        raise ValueError("Reviewed input and matching dataset hash required")
    groups = review.get("approved_source_families")
    if not isinstance(groups,list) or not groups or not all(valid_id(x) for x in groups):
        raise ValueError("Reviewed source-family identifiers required")
    rows=[]
    with data_path.open(encoding="utf-8") as stream:
        for line in stream:
            if len(rows) >= MAX_ROWS or len(line.encode("utf-8")) > 500000:
                raise ValueError("Record limit exceeded")
            row=json.loads(line)
            if (not isinstance(row,dict)
                or set(row)!={"case_id","label","text","text_sha256","source_family","source_revision","review_reference","rights_status"}
                or type(row["label"]) is not int or row["label"] not in (0,1)
                or not all(valid_id(row[k]) for k in ("case_id","source_family","source_revision","review_reference"))
                or row["source_family"] not in groups or row["rights_status"]!="approved_for_evaluation"
                or not isinstance(row["text"],str) or row["text_sha256"]!=digest(row["text"])):
                raise ValueError("Invalid record or missing review evidence")
            rows.append(row)
    if len({r["case_id"] for r in rows}) != len(rows):
        raise ValueError("Duplicate case ID")
    return rows

def screen(rows, prior):
    known={normalized(t) for t in prior}
    excluded=Counter()
    by_key={}
    for row in rows:
        text=row["text"]
        if not text.strip() or len(text.encode("utf-8"))>65536:
            excluded["missing_or_oversized"]+=1
            continue
        k=normalized(text)
        if k in known:
            excluded["exact_prior_overlap"]+=1
            continue
        by_key.setdefault(k,[]).append(row)
    candidates=[]
    for group in by_key.values():
        if len({r["label"] for r in group})>1:
            excluded["conflicting_labels"]+=len(group)
            continue
        candidates.append(group[0])
        excluded["exact_duplicates"]+=len(group)-1
    if not prior or not candidates:
        return [],dict(excluded)
    vec=HashingVectorizer(analyzer="word",ngram_range=(3,3),
        n_features=2**20,alternate_sign=False,norm="l2",dtype=np.float32)
    old=vec.transform(prior)
    # Check earlier text as well as near-duplicate cases within the new data.
    # Sparse multiplication in bounded batches; preserve input order.
    fresh=vec.transform([r["text"] for r in candidates])
    kept=[]
    kept_indices=[]
    for start in range(0,len(candidates),16):
        stop=min(start+16,len(candidates))
        sims=(fresh[start:stop]@old.T).toarray().max(axis=1)
        for i,sim in enumerate(sims,start):
            if sim>=.85:
                excluded["approximate_prior_overlap"]+=1
                continue
            if kept_indices and (fresh[i:i+1]@fresh[kept_indices].T).max()>=.85:
                excluded["approximate_external_overlap"]+=1
                continue
            kept_indices.append(i)
            kept.append(candidates[i])
    return kept,dict(excluded)

def numerical_gate(b,c):
    delta={k:c[k]-b[k] for k in MINIMUM}
    absolute={k:c[k]>=v for k,v in MINIMUM.items()}
    relative={k:delta[k]>=.10 for k in MINIMUM}
    fpr=c["false_positive_rate"]<=b["false_positive_rate"]
    return {"absolute_targets_met":absolute,"relative_targets_met":relative,
            "deltas":delta,"fpr_not_increased":fpr,
            "numerical_gate_passed":all(absolute.values()) and all(relative.values()) and fpr}

def wilson(k,n,z=1.959963984540054):
    if n==0:return None
    p=k/n
    den=1+z*z/n
    mid=(p+z*z/(2*n))/den
    half=z*((p*(1-p)+z*z/(4*n))/n)**.5/den
    return [max(0,mid-half),min(1,mid+half)]

def intervals(m):
    return {"accuracy_95":wilson(m["tp"]+m["tn"],m["n"]),
            "precision_95":wilson(m["tp"],m["tp"]+m["fp"]),
            "recall_95":wilson(m["tp"],m["tp"]+m["fn"]),
            "fpr_95":wilson(m["fp"],m["fp"]+m["tn"])}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data",required=True)
    parser.add_argument("--review",required=True)
    args=parser.parse_args()
    rows=read_inputs(args.data,args.review)
    for name,expected in HASHES.items():
        if file_hash(Path("benchmark-input")/name)!=expected:
            raise ValueError("Frozen prior benchmark hash mismatch")
    prior=[t for t in pq.read_table("benchmark-input/primary.parquet",columns=["skill_text"]).column("skill_text").to_pylist() if isinstance(t,str) and t.strip()]
    eligible,excluded=screen(rows,prior)
    counts={str(label):sum(r["label"]==label for r in eligible) for label in (0,1)}
    result={"input_sha256":file_hash(args.data),"review_manifest_sha256":file_hash(args.review),
            "eligible_counts":counts,"excluded":excluded,"production_changed":False,
            "release_authorized":False,"external_review_still_required":True}
    if min(counts.values())<MIN_CLASS:
        print(json.dumps({**result,"status":"BLOCKED_INSUFFICIENT_ELIGIBLE_CLASS_SUPPORT","independent_test_scored":False},sort_keys=True))
        return 2
    v3,validation=build_local_classifier()
    baseline=SkillClassifier()
    if baseline.model_id!="baseline":
        raise ValueError("Baseline comparison model is not baseline")
    texts=[r["text"] for r in eligible]
    y=np.array([r["label"] for r in eligible])
    b=metrics(y,score(baseline.model,texts),baseline.threshold)
    c=metrics(y,score(v3.model,texts),v3.threshold)
    gate=numerical_gate(b,c)
    print(json.dumps({**result,"status":"NUMERICAL_GATE_PASS_REVIEW_REQUIRED" if gate["numerical_gate_passed"] else "NUMERICAL_GATE_FAILED",
        "independent_test_scored":True,"validation":validation,"baseline_same_rows":b,"v3_same_rows":c,
        "baseline_intervals":intervals(b),"v3_intervals":intervals(c),**gate},sort_keys=True))
    return 0 if gate["numerical_gate_passed"] else 3

if __name__=="__main__":
    raise SystemExit(main())
