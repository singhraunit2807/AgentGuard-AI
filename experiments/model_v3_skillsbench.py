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

EXTERNAL_REVISION="68c0d4bf857f48e5fa4f3baa4613f0c0980a7fb2"
def key(text):
    return hashlib.sha256(" ".join(text.lower().split()).encode()).hexdigest()

def external_rows(old_text):
    known={key(t) for t in old_text}
    by_key={}; excluded=Counter(); original=Counter()
    for name,label,expected in (("benign",0,1500),("malicious",1,150)):
        path=Path("benchmark-input")/(name+".parquet")
        table=pq.read_table(path,columns=["content","label","repo"])
        if table.num_rows!=expected: raise ValueError("External snapshot count mismatch")
        for row in table.to_pylist():
            if str(row["label"]).lower() not in (name,str(label)): raise ValueError("Unexpected label")
            original[name]+=1
            t=row["content"]
            if not isinstance(t,str) or not t.strip(): excluded["missing_text"]+=1; continue
            if len(t.encode())>65536: excluded["oversized"]+=1; continue
            k=key(t)
            if k in known: excluded["exact_prior_overlap"]+=1; continue
            by_key.setdefault(k,[]).append((t,label))
    rows=[]
    for group in by_key.values():
        if len({y for _,y in group})!=1:
            excluded["conflicting_text_labels"]+=len(group); continue
        rows.append(group[0]); excluded["duplicate_external"]+=len(group)-1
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
    return kept,dict(excluded),dict(original)

def run():
    for name,expected in {"primary.parquet":"1d6382017f259bde0b699d402318f3c03f16b2e8ed2363a346b77a5465f06a06","source_disjoint.parquet":"9fae37c53b6ad47070d118e9bc4cdafd82c416a68b7e74847b4e0dd9d66bd276"}.items():
        if hashlib.sha256((Path("benchmark-input")/name).read_bytes()).hexdigest()!=expected: raise ValueError("Pinned dataset hash mismatch")
    primary=pq.read_table("benchmark-input/primary.parquet",columns=["skill_text"])
    old_text=[t for t in primary.column("skill_text").to_pylist() if isinstance(t,str) and t.strip()]
    rows,excluded,original=external_rows(old_text)
    counts={"benign":sum(y==0 for _,y in rows),"malicious":sum(y==1 for _,y in rows)}
    print(json.dumps({"eligibility_check":counts,"original":original,"excluded":excluded,"minimum_each_class":50},sort_keys=True))
    if min(counts.values())<50:
        print(json.dumps({"experiment":"V3_EXTERNAL_SKILLSBENCH1650","status":"BLOCKED_INSUFFICIENT_ELIGIBLE_CLASS_SUPPORT","external_scored":False,"release_authorized":False,"production_changed":False},sort_keys=True))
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
    if not reproduced or not meets(v):
        print(json.dumps({"experiment":"V3_EXTERNAL_SKILLSBENCH1650","status":"VALIDATION_GATE_FAILED","validation_reproduced":reproduced,"validation":v,"external_scored":False,"release_authorized":False},sort_keys=True))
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
    report={"experiment":"V3_EXTERNAL_SKILLSBENCH1650","external_dataset":"zenith6888/SkillsBench-1650",
      "external_revision":EXTERNAL_REVISION,"external_sha256":{name:hashlib.sha256((Path("benchmark-input")/(name+".parquet")).read_bytes()).hexdigest() for name in ("benign","malicious")},
      "dataset_card_license":"CC-BY-4.0; underlying sample rights not separately verified","label_scope":"package-level synthetic malicious labels; SKILL.md text only; companion scripts not read or executed",
      "validation_reproduced":reproduced,"candidate_identity":"retrained_same_recipe" if not reproduced else "retrained_matching_validation_counts","validation":v,"excluded_external":excluded,
      "external_counts":{"benign":int((yt==0).sum()),"malicious":int((yt==1).sum())},
      "baseline_same_rows":b,"candidate_external":c,"delta":delta,
      "absolute_targets_met":absolute,"relative_targets_met":relative,
      "fpr_not_increased":c["false_positive_rate"]<=b["false_positive_rate"],
      "numerical_gate_passed":all(absolute.values()) and all(relative.values()) and c["false_positive_rate"]<=b["false_positive_rate"],
      "reproduction_gate_passed":reproduced,"external_scored":True,
      "source_family_independence_verified":False,"synthetic_positive_class":True,
      "previous_diagnostic_test_scored":False,"production_changed":False,"execution_enabled":False,
      "release_authorized":False}
    print(json.dumps(report,sort_keys=True))

if __name__=="__main__": run()
