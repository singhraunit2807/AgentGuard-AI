"""Cross-benchmark V3 evaluation; static text only, aggregate output only."""
import hashlib
import json
from collections import Counter
from pathlib import Path
import numpy as np
import joblib
import pyarrow.parquet as pq
from sklearn.feature_extraction.text import HashingVectorizer
from sklearn.model_selection import StratifiedKFold
from experiments.model_v2.evaluate import load_data, arrays, candidate, score, metrics
from experiments.model_v3_training import hard_negative_weights, MINIMUM, meets

ATR_REVISION="7219b10d2ac077e3db8c87d43d653a67935cdb5d"
def key(text):
    return hashlib.sha256(" ".join(text.lower().split()).encode()).hexdigest()

def external_rows(path, old_text):
    known={key(t) for t in old_text}
    seen=set(); ids=set(); rows=[]; excluded=Counter(); labels=Counter()
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip(): continue
        row=json.loads(line)
        label={"benign":0,"malicious":1}.get(row.get("label"))
        if label is None: raise ValueError("Unknown external label")
        if row["id"] in ids: raise ValueError("Duplicate external identifier")
        ids.add(row["id"]); labels[str(label)]+=1
        text=row.get("text")
        if not isinstance(text,str) or not text.strip():
            excluded["missing_text"]+=1; continue
        if len(text.encode())>65536:
            excluded["oversized"]+=1; continue
        k=key(text)
        if k in known: excluded["exact_prior_overlap"]+=1; continue
        if k in seen: excluded["duplicate_external"]+=1; continue
        seen.add(k); rows.append((text,label))
    if len(ids)!=498 or labels!={"0":466,"1":32}: raise ValueError("External snapshot count mismatch")
    # Conservative approximate overlap screen, not a proof of source-family independence.
    vec=HashingVectorizer(analyzer="word",ngram_range=(3,3),n_features=2**20,
                          alternate_sign=False,norm="l2",dtype=np.float32)
    old=vec.transform(old_text)
    kept=[]
    for start in range(0,len(rows),32):
        batch=rows[start:start+32]
        sims=(vec.transform([t for t,_ in batch]) @ old.T).toarray().max(axis=1)
        for row,similarity in zip(batch,sims):
            if similarity>=.85: excluded["approximate_prior_overlap"]+=1
            else: kept.append(row)
    return kept,dict(excluded)

def run():
    for name,expected in {"primary.parquet":"1d6382017f259bde0b699d402318f3c03f16b2e8ed2363a346b77a5465f06a06","source_disjoint.parquet":"9fae37c53b6ad47070d118e9bc4cdafd82c416a68b7e74847b4e0dd9d66bd276","atr.jsonl":"599bfe4d520ff8d2c4d1ae8cecae6fb0da7a8bb374e3dc3e9f8ff30290f32e82"}.items():
        digest=hashlib.sha256((Path("benchmark-input")/name).read_bytes()).hexdigest()
        if digest!=expected: raise ValueError("Pinned dataset hash mismatch: "+name)
    # Audit provenance and class eligibility before expensive training.
    # ATR is an upstream constituent (SRC011) of MaliciousSkillBench.
    primary=pq.read_table("benchmark-input/primary.parquet",columns=["skill_text","source_ids"])
    old_text=[t for t in primary.column("skill_text").to_pylist() if isinstance(t,str) and t.strip()]
    source_ids=primary.column("source_ids").to_pylist()
    prior_atr=sum("SRC011" in (ids or []) for ids in source_ids)
    path=Path("benchmark-input/atr.jsonl")
    rows,excluded=external_rows(path,old_text)
    counts={"benign":sum(y==0 for _,y in rows),"malicious":sum(y==1 for _,y in rows)}
    # Known source overlap is disqualifying regardless of text-filter counts.
    if prior_atr or min(counts.values())==0:
        print(json.dumps({"experiment":"V3_EXTERNAL_ATR","status":"BLOCKED_DATASET_NOT_INDEPENDENT" if prior_atr else "BLOCKED_MISSING_CLASS","prior_atr_source_rows":prior_atr,"eligible_external_counts":counts,"excluded_external":excluded,"external_scored":False,"candidate_external":None,"production_changed":False,"release_authorized":False,"diagnostic_only":True},sort_keys=True))
        return
    data,_=load_data()
    xtr,ytr=arrays(data["train"]); xv,yv=arrays(data["validation"])
    assert len(xtr)==7503 and len(xv)==831
    oof=np.full(len(ytr),np.nan)
    for train,held in StratifiedKFold(n_splits=2,shuffle=True,random_state=42).split(xtr,ytr):
        model=candidate(.25)
        model.fit([xtr[i] for i in train],ytr[train])
        oof[held]=score(model,[xtr[i] for i in held])
    model=candidate(.25)
    model.fit(xtr,ytr,classifier__sample_weight=hard_negative_weights(ytr,oof))
    # Operating point frozen from V3 CI 50113472604 before reading external labels.
    threshold=0.3999999999999999
    v=metrics(yv,score(model,xv),threshold)
    expected=(143,26,27,635)
    actual=tuple(v[k] for k in ("tn","fp","fn","tp"))
    reproduced=actual==expected
    print(json.dumps({"reproduction_check":{"expected":expected,"actual":actual,"exact_match":reproduced,"frozen_threshold":threshold,"same_run_validation":v}},sort_keys=True))
    if not meets(v):
        print(json.dumps({"experiment":"V3_EXTERNAL_ATR","status":"VALIDATION_GATE_FAILED","validation_reproduced":reproduced,"validation":v,"external_scored":False,"release_authorized":False},sort_keys=True))
        return
    # If exact counts differ, evaluate only as a separately identified retrained
    # candidate. Never label this as reproduction or authorize release. No
    # threshold selection or retraining based on the external test.
    root=Path("demo/backend/classifier/model")
    meta=json.loads((root/"skill_metrics.json").read_text())
    baseline=joblib.load(root/"skill_baseline.joblib")
    xt,yt=arrays(rows)
    b=metrics(yt,score(baseline,xt),meta["threshold"])
    c=metrics(yt,score(model,xt),threshold)
    delta={k:c[k]-b[k] for k in MINIMUM}
    absolute={k:c[k]>=t for k,t in MINIMUM.items()}
    relative={k:delta[k]>=.10 for k in MINIMUM}
    report={"experiment":"V3_EXTERNAL_ATR","external_dataset":"Agent-Threat-Rule/atr-skill-benchmark",
      "external_revision":ATR_REVISION,"external_sha256":hashlib.sha256(path.read_bytes()).hexdigest(),
      "dataset_card_license":"MIT; underlying sample rights not separately verified",
      "validation_reproduced":reproduced,"candidate_identity":"retrained_same_recipe" if not reproduced else "retrained_matching_validation_counts","validation":v,"excluded_external":excluded,
      "external_counts":{"benign":int((yt==0).sum()),"malicious":int((yt==1).sum())},
      "baseline_same_rows":b,"candidate_external":c,"delta":delta,
      "absolute_targets_met":absolute,"relative_targets_met":relative,
      "fpr_not_increased":c["false_positive_rate"]<=b["false_positive_rate"],
      "numerical_gate_passed":all(absolute.values()) and all(relative.values()) and c["false_positive_rate"]<=b["false_positive_rate"],
      "reproduction_gate_passed":reproduced,"external_scored":True,
      "source_family_independence_verified":False,"small_positive_class":True,
      "previous_diagnostic_test_scored":False,"production_changed":False,"execution_enabled":False,
      "release_authorized":False}
    print(json.dumps(report,sort_keys=True))

if __name__=="__main__": run()
