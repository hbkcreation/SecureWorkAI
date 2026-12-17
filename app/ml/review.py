"""Offline validation for the two local, pinned desktop artifacts."""
import json
from pathlib import Path
import tempfile
from time import perf_counter

import numpy as np
import pandas as pd
from sklearn.metrics import accuracy_score, confusion_matrix, precision_recall_fscore_support, roc_auc_score
from sklearn.model_selection import train_test_split

from app.ml.data_loader import load_dataset
from app.ml.trusted import load_owned, verified_bytes
from app.security.feature_compatibility import MODEL_FEATURES

MODELS = ("securework_ids.joblib", "live_synthetic_rf.joblib")
PARTITIONS = ("UNSW_NB15_training-set.csv","UNSW_NB15_testing-set.csv")


def evaluate(path, dataset, synthetic=False, sample=0):
    """Run the official partition or reproduce the synthetic seed-42 test split."""
    name = MODELS[int(synthetic)]
    model = load_owned(path, name)
    if synthetic:
        from app.ml.live_synthetic import FEATURES, generate, CLASSES
        if model["features"] != FEATURES or list(model["classes"]) != list(model["model"].classes_):
            raise ValueError("Wrong synthetic feature order or classes")
        model = model["model"]
        x, y = generate(seed=42)
        train, test, train_y, actual = train_test_split(x,y,test_size=.25,stratify=y,random_state=42)
        labels = list(CLASSES)
        if set(model.classes_) != set(labels) or model.n_features_in_ != len(FEATURES):
            raise ValueError("Wrong synthetic classifier")
        names = FEATURES
    else:
        with tempfile.TemporaryDirectory() as tmp:
            for f in PARTITIONS:
                (Path(tmp)/f).write_bytes(verified_bytes(Path(dataset)/f,f))
            data = load_dataset(Path(tmp))
        train,test,train_y,actual = data.X_train,data.X_test,data.y_train,data.y_test
        labels = [0,1]
        names = data.feature_names
        if (tuple(names) != MODEL_FEATURES or tuple(model.feature_names_in_) != MODEL_FEATURES
                or list(model.classes_) != labels or data.target_mapping != {0:"Normal",1:"Attack"}):
            raise ValueError("Invalid UNSW feature or class mapping")
        for col in names:
            if col in ("proto","state","service"):
                if not pd.api.types.is_string_dtype(test[col]):
                    raise ValueError("Invalid category")
            elif not pd.api.types.is_numeric_dtype(test[col]):
                raise ValueError("Invalid number")
    if type(sample) is not int or not 0 <= sample < len(test):
        raise ValueError("Outside test partition")
    a,b = pd.DataFrame(train),pd.DataFrame(test)
    if not np.isfinite(b.select_dtypes(include="number").to_numpy()).all() or b.isna().any().any():
        raise ValueError("Missing or nonfinite test values")
    tr = pd.util.hash_pandas_object(a,index=False)
    te = pd.util.hash_pandas_object(b,index=False)
    seen = te.isin(tr).to_numpy()
    pairs = set(zip(tr,train_y))
    conflict = sum(bool(s) and (h,v) not in pairs for s,h,v in zip(seen,te,actual))
    t = perf_counter()
    pred = model.predict(test)
    seconds = perf_counter()-t
    prob = model.predict_proba(test) if callable(getattr(model,"predict_proba",None)) else None
    if prob is not None and (prob.shape != (len(test),len(labels)) or not np.isfinite(prob).all()
                             or (prob<0).any() or (prob>1).any() or not np.allclose(prob.sum(axis=1),1)):
        raise ValueError("Invalid probabilities")
    y = np.asarray(actual)
    if not set(pred) <= set(labels):
        raise ValueError("Unknown prediction class")
    matrix = confusion_matrix(actual,pred,labels=labels)
    precision,recall,f1,_ = precision_recall_fscore_support(y,pred,average="macro" if synthetic else "binary",zero_division=0)
    truth,flag = y != labels[0],pred != labels[0]
    column = list(model.classes_).index(pred[sample])
    return dict(model=name, classifier=type(model[-1] if not synthetic else model).__name__,
                features=len(names),train=len(train),test=len(test),labels=labels,
                train_counts=[int((np.asarray(train_y)==k).sum()) for k in labels],
                test_counts=matrix.sum(axis=1).tolist(),matrix=matrix.tolist(),
                accuracy=float(accuracy_score(actual,pred)),precision=float(precision),recall=float(recall),
                f1=float(f1),fpr=float(flag[~truth].mean()),fnr=float((~flag[truth]).mean()),
                auc=float(roc_auc_score(truth,prob[:,1])) if not synthetic and prob is not None else None,
                seconds=seconds,overlap=int(seen.sum()),conflicts=conflict,
                train_duplicates=int(a.duplicated().sum()),test_duplicates=int(b.duplicated().sum()),
                unseen_accuracy=float(accuracy_score(y[~seen],pred[~seen])) if (~seen).any() else None,
                sample=sample,classification=str(pred[sample]) if synthetic else ("Attack" if pred[sample] else "Normal"),
                confidence=float(prob[sample,column]) if prob is not None else None)


def authorized_evaluation(identity, actor, path, dataset, synthetic=False):
    from app.database.manager import database_connection
    from app.database.administration import _require, now
    identity.require_permission(actor,"ids.manage")
    result = evaluate(path,dataset,synthetic)
    with database_connection(identity.database_path) as db, db:
        db.execute("BEGIN IMMEDIATE")
        _require(identity, db, actor, "ids.manage")
        db.execute("""INSERT INTO audit_records(occurred_at_utc,actor_user_id,action,object_type,
                    object_id,outcome,details_json) VALUES(?,?,'ml.offline','model',?,'success',?)""",
                   (now().isoformat(),actor.user_id,result["model"],json.dumps(result)))
    return result
