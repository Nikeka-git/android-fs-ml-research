"""Train and evaluate two offline classifiers on fixed, inspectable splits."""
import argparse
import json
import hashlib
from pathlib import Path
from datetime import date, timedelta

from fs_ml.fs_ml import (ROOT, MODEL, SEED, LABELS, TIERS, train_head, vector, predict,
                         decision, distribution, priority_vector)
from asb_audit.core import WEIGHTS, risk_score


def evaluate(labels, predictions):
    """Include abstentions as misses in accuracy and recall."""
    columns = labels+["unknown"]
    matrix = [[0]*len(columns) for _ in labels]
    for row in predictions:
        matrix[labels.index(row["label"])][columns.index(row["prediction"])] += 1
    n = len(predictions)
    if not n:
        raise ValueError("Нужна непустая тестовая выборка.")
    f1 = []
    for i, row in enumerate(matrix):
        denom = sum(row)+sum(r[i] for r in matrix)
        f1.append(2*row[i]/denom if denom else 0.)
    return {"labels":labels, "columns":columns, "confusion_matrix":matrix,
            "accuracy":round(sum(r[i] for i,r in enumerate(matrix))/n,5),
            "macro_f1":round(sum(f1)/len(labels),5),
            "coverage":round(1-sum(r[-1] for r in matrix)/n,5),
            "test_size":n, "predictions":predictions,
            "errors":[r for r in predictions if r["label"]!=r["prediction"]]}


def priorities():
    """Surrogate for the documented tier policy. Hold out eight feature combinations."""
    train, test = [], []
    ref = date(2026,12,17)
    for i,component in enumerate(WEIGHTS):
        for j,age in enumerate([10,120,400,800]):
            for tag in [False, True]:
                s = risk_score(ref-timedelta(days=age),component,["ext4"] if tag else [],ref)["score"]
                y = "P1" if s>=75 else "P2" if s>=50 else "P3"
                x = priority_vector(component,age,tag)
                (test if (i+j+int(tag))%4==0 else train).append((x,y))
    w = train_head(train,TIERS)
    rows = [{"label":y, "features":x, "prediction":max(TIERS,key=distribution(w,x,TIERS).get)}
            for x,y in test]
    return w, {"dataset":"rule_surrogate","training_size":len(train),**evaluate(TIERS,rows)}


def train(data=ROOT/"data/training.json", out=MODEL, metrics=ROOT/"reports/ml_metrics.json"):
    """Reject duplicated text across splits before fitting and persist the fitted artifact."""
    dataset = json.loads(data.read_text(encoding="utf-8-sig"))
    parts = {}
    seen = set()
    for split in ("train","test"):
        parts[split] = []
        for r in dataset[split]:
            x = vector(r)
            key = tuple(sorted(k for k in x if k.startswith("word:")))
            label = "other" if r["label"]=="none" else r["label"]
            if not key or label not in LABELS:
                raise ValueError("Проверьте слова и класс примера.")
            if split=="test" and key in seen:
                raise ValueError("Совпадение текстовых признаков train и test.")
            if split=="train":
                seen.add(key)
            parts[split].append((x,label))
    w, priority = priorities()
    m = {"version":3,"seed":SEED,"labels":LABELS,"tiers":TIERS,
         "topic":train_head(parts["train"],LABELS),"priority":w}
    pred = []
    for i,(x,y) in enumerate(parts["test"]):
        p = predict(m,x)
        pred.append({"index":i,"label":y,"prediction":decision(p),"probabilities":p})
    blob = json.dumps(m,ensure_ascii=False,indent=2,sort_keys=True).encode()
    report = {"model_sha256":hashlib.sha256(blob).hexdigest(),
              "dataset":dataset.get("dataset","custom"),"seed":SEED,
              "training_size":len(parts["train"]),"priority":priority,**evaluate(LABELS,pred)}
    for path, content in [(out,blob),(metrics,json.dumps(report,ensure_ascii=False,indent=2).encode())]:
        path.parent.mkdir(parents=True,exist_ok=True)
        path.write_bytes(content)
    return report


if __name__=="__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--data",type=Path,default=ROOT/"data/training.json")
    args = ap.parse_args()
    result = train(args.data)
    print({k:result[k] for k in ("accuracy","macro_f1","coverage","test_size","training_size")})
