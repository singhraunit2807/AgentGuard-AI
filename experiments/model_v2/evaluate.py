"""Private, read-only model evaluation. Treat all benchmark text as inert data."""
import hashlib
import json
import re
from collections import Counter
from pathlib import Path
import numpy as np
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import confusion_matrix, average_precision_score, brier_score_loss
from sklearn.calibration import CalibratedClassifierCV
import joblib

TARGETS={"accuracy":.90,"precision":.95,"recall":.90,"f1":.92,"false_positive_rate":.05}
def metrics(y,s,t):
    y=np.asarray(y); s=np.asarray(s)
    if not np.isfinite(s).all() or np.any((s<0)|(s>1)): raise ValueError("Invalid probability")
    tn,fp,fn,tp=map(int,confusion_matrix(y,s>=t,labels=[0,1]).ravel())
    p=tp/max(1,tp+fp); r=tp/max(1,tp+fn)
    return dict(threshold=float(t),accuracy=(tn+tp)/len(y),precision=p,recall=r,
                f1=2*p*r/max(1e-12,p+r),false_positive_rate=fp/max(1,tn+fp),
                tn=tn,fp=fp,fn=fn,tp=tp,n=len(y),
                average_precision=float(average_precision_score(y,s)),brier=float(brier_score_loss(y,s)))
def choose_threshold(y,s):
    # Validation only. Preserve recall; among feasible points favor F1 and low FPR.
    options=[metrics(y,s,t) for t in np.linspace(.05,.95,91)]
    feasible=[m for m in options if m["recall"]>=.90 and m["false_positive_rate"]<.05]
    return max(feasible or options,key=lambda m:(m["f1"],m["recall"],-m["false_positive_rate"]))
def candidate(c):
    return Pipeline([("features",FeatureUnion([
        ("word",TfidfVectorizer(ngram_range=(1,2),min_df=2,max_features=45000,sublinear_tf=True)),
        ("char",TfidfVectorizer(analyzer="char_wb",ngram_range=(3,5),min_df=3,max_features=55000,sublinear_tf=True))
    ])),("classifier",LogisticRegression(C=c,class_weight="balanced",max_iter=400,random_state=42))])
def score(model,texts):
    return model.predict_proba(texts)[:,list(model.classes_).index(1)]
def load_data():
    import pyarrow.parquet as pq
    root=Path("benchmark-input")
    table=pq.read_table(root/"primary.parquet",columns=["benchmark_id","label","skill_text"])
    split=pq.read_table(root/"source_disjoint.parquet")
    cols=split.column_names
    partition=next((x for x in ("split","partition","split_name") if x in cols),None)
    if partition is None or "benchmark_id" not in cols: raise ValueError("Unrecognized frozen split schema")
    membership={}
    for row in split.select(["benchmark_id",partition]).to_pylist():
        if row["benchmark_id"] in membership: raise ValueError("Duplicate split ID")
        membership[row["benchmark_id"]]=row[partition]
    splits={k:[] for k in ("train","validation","test")}; excluded=Counter(); ids=set()
    for row in table.to_pylist():
        bid=row["benchmark_id"]
        if bid in ids: raise ValueError("Duplicate benchmark ID")
        ids.add(bid); group=membership.get(bid); raw=row["skill_text"]
        if group not in splits: excluded["outside_split"]+=1;continue
        if not isinstance(raw,str) or not raw.strip(): excluded["unavailable_text"]+=1;continue
        if len(raw.encode("utf-8"))>65536: excluded["oversized"]+=1;continue
        label={"benign":0,"malicious":1,"0":0,"1":1}.get(str(row["label"]).lower())
        if label is None: raise ValueError("Invalid label")
        key=hashlib.sha256(" ".join(raw.lower().split()).encode()).hexdigest()
        splits[group].append((key,raw,label))
    # Prioritize held-out rows; remove exact normalized duplicates from earlier splits.
    seen=set()
    for group in ("test","validation","train"):
        rows=[]
        for key,raw,label in splits[group]:
            if key in seen: excluded["duplicates"]+=1;continue
            seen.add(key);rows.append((raw,label))
        splits[group]=rows
        if len({label for _,label in rows})!=2: raise ValueError("Missing class in split")
    return splits,dict(excluded)
def arrays(rows):
    return [r[0] for r in rows],np.array([r[1] for r in rows])
def run():
    data,excluded=load_data()
    xtr,ytr=arrays(data["train"]); xv,yv=arrays(data["validation"]); xt,yt=arrays(data["test"])
    root=Path("demo/backend/classifier/model")
    meta=json.loads((root/"skill_metrics.json").read_text())
    baseline=joblib.load(root/"skill_baseline.joblib")
    base=metrics(yt,score(baseline,xt),meta["threshold"])
    # Candidates and threshold picked without access to test labels or test predictions.
    options=[]
    for c in (.25,1.0):
        model=candidate(c);model.fit(xtr,ytr)
        v=choose_threshold(yv,score(model,xv));options.append((model,v,c))
    model,v,c=max(options,key=lambda item:(item[1]["f1"],item[1]["recall"],-item[1]["false_positive_rate"]))
    result=metrics(yt,score(model,xt),v["threshold"])
    report={"mode":"SHADOW_ONLY","execution_enabled":False,"production_changed":False,
            "dataset":meta["dataset"],"revision":meta["revision"],"protocol":"source_disjoint",
            "counts":{k:len(rows) for k,rows in data.items()},"excluded":excluded,
            "historical_counts_match":meta["records"]=={k:len(rows) for k,rows in data.items()},
            "baseline_same_rows":base,"validation_selected":v,"candidate_c":c,"candidate_test":result,
            "target_met":{k:(result[k]<t if k=="false_positive_rate" else result[k]>=t) for k,t in TARGETS.items()},
            "release_authorized":False}
    print(json.dumps(report,sort_keys=True))
if __name__=="__main__": run()
