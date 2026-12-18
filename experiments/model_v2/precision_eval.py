"""Precision-oriented shadow evaluation. No execution or production changes."""
import json
from pathlib import Path
import numpy as np
import joblib
from experiments.model_v2.evaluate import load_data, arrays, metrics, score, candidate, TARGETS

def choose_operating_point(y, scores):
    # Only validation data used. Prefer meeting all targets; otherwise use
    # the lowest false-positive rate among options with recall >= 80%.
    options=[metrics(y,scores,t) for t in np.linspace(.01,.99,99)]
    target=[m for m in options if m["accuracy"]>=.90 and m["precision"]>=.95
            and m["recall"]>=.90 and m["f1"]>=.92 and m["false_positive_rate"]<.05]
    constrained=[m for m in options if m["recall"]>=.80]
    if target:
        return max(target,key=lambda m:(m["f1"],-m["false_positive_rate"]))
    if constrained:
        return min(constrained,key=lambda m:(m["false_positive_rate"],-m["precision"],-m["f1"]))
    return max(options,key=lambda m:(m["recall"],m["precision"],m["f1"]))

def run():
    data,excluded=load_data()
    xtr,ytr=arrays(data["train"]); xv,yv=arrays(data["validation"])
    root=Path("demo/backend/classifier/model")
    meta=json.loads((root/"skill_metrics.json").read_text())
    baseline=joblib.load(root/"skill_baseline.joblib")
    bv=score(baseline,xv)
    models=[]
    for c in (.1,.5,1.0):
        model=candidate(c); model.fit(xtr,ytr)
        sv=score(model,xv)
        for weight in (0.0,.5,1.0):
            v=choose_operating_point(yv,weight*bv+(1-weight)*sv)
            models.append((model,c,weight,v))
    def rank(item):
        v=item[3]
        all_targets=all(v[k]<t if k=="false_positive_rate" else v[k]>=t for k,t in TARGETS.items())
        return (all_targets,v["recall"]>=.80,-v["false_positive_rate"],v["precision"],v["f1"])
    model,c,weight,v=max(models,key=rank)
    # Selection completed before any test scoring. Previously reported test
    # split is reused diagnostically, not a new independent certification.
    xt,yt=arrays(data["test"])
    bt=score(baseline,xt)
    result=metrics(yt,weight*bt+(1-weight)*score(model,xt),v["threshold"])
    base=metrics(yt,bt,meta["threshold"])
    report={"mode":"SHADOW_ONLY","experiment":"V2.1_PRECISION_FIRST",
            "test_reused":True,"fresh_independent_test_required":True,
            "counts":{k:len(rows) for k,rows in data.items()},"excluded":excluded,
            "historical_counts_match":meta["records"]=={k:len(rows) for k,rows in data.items()},
            "baseline_same_rows":base,"validation_selected":v,"candidate_c":c,
            "baseline_ensemble_weight":weight,"candidate_test":result,
            "target_met":{k:(result[k]<t if k=="false_positive_rate" else result[k]>=t) for k,t in TARGETS.items()},
            "execution_enabled":False,"production_changed":False,"release_authorized":False}
    print(json.dumps(report,sort_keys=True))
if __name__=="__main__": run()
