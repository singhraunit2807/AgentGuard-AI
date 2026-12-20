"""V3 training-only hard-negative reweighting; previously inspected test not scored."""
import json
import numpy as np
from sklearn.model_selection import StratifiedKFold
from experiments.model_v2.evaluate import load_data, arrays, candidate, score, metrics

MINIMUM={"accuracy":.7913,"precision":.8946,"recall":.7639,"f1":.8234}
def meets(m):
    return all(m[k]>=v for k,v in MINIMUM.items())
def select(y, scores):
    eligible=[metrics(y,scores,t) for t in np.linspace(.05,.95,91)]
    eligible=[m for m in eligible if meets(m)]
    return max(eligible,key=lambda m:(m["f1"],m["precision"],-m["false_positive_rate"])) if eligible else None

def hard_negative_weights(y, oof):
    y=np.asarray(y); oof=np.asarray(oof)
    if y.shape!=oof.shape or not np.isfinite(oof).all(): raise ValueError("Invalid OOF scores")
    # Only labeled benign training examples with high out-of-fold scores receive extra weight.
    return np.where(y==0,1+2*np.clip(oof,0,1),1.0)

def run():
    data,excluded=load_data()
    xtr,ytr=arrays(data["train"]); xv,yv=arrays(data["validation"])
    oof=np.full(len(ytr),np.nan)
    for train,held in StratifiedKFold(n_splits=2,shuffle=True,random_state=42).split(xtr,ytr):
        model=candidate(.25)
        model.fit([xtr[i] for i in train],ytr[train])
        oof[held]=score(model,[xtr[i] for i in held])
    weights=hard_negative_weights(ytr,oof)
    model=candidate(.25)
    model.fit(xtr,ytr,classifier__sample_weight=weights)
    validation=select(yv,score(model,xv))
    report={"experiment":"V3_HARD_NEGATIVE_TRAINING","mode":"SHADOW_ONLY",
            "minimum_targets":MINIMUM,"validation_selected":validation,
            "validation_targets_met":validation is not None,
            "training_rows":len(xtr),"validation_rows":len(xv),
            "test_scored":False,"fresh_independent_test_required":True,
            "training_oof_protocol":"stratified two-fold; not source-group independent",
            "excluded":excluded,"production_changed":False,
            "execution_enabled":False,"release_authorized":False}
    print(json.dumps(report,sort_keys=True))
if __name__=="__main__": run()
