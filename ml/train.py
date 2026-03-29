"""
ml/train.py
Train the risk prediction model (GradientBoostingClassifier) and save it.
Uses scikit-learn only — no external dependencies beyond requirements.txt.

Run: python ml/train.py
"""

import os
import pandas as pd
import numpy as np
import joblib
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import roc_auc_score, classification_report

ROOT       = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_PATH  = os.path.join(ROOT, "data", "training_dataset.csv")
MODEL_PATH = os.path.join(ROOT, "ml", "model.pkl")
META_PATH  = os.path.join(ROOT, "ml", "model_meta.pkl")

FEATURE_COLS = [
    "complexity",
    "vulnerabilities",
    "security_hotspots",
    "cve_count",
    "avg_cvss",
    "secret_findings",
]


def train():
    print("📂  Loading dataset …")
    df = pd.read_csv(DATA_PATH)
    X  = df[FEATURE_COLS]
    y  = df["exploitability_label"]

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    print("🤖  Training GradientBoosting model …")
    model = GradientBoostingClassifier(
        n_estimators=200,
        max_depth=4,
        learning_rate=0.1,
        random_state=42,
    )
    model.fit(X_train, y_train)

    preds       = model.predict(X_test)
    preds_proba = model.predict_proba(X_test)[:, 1]
    auc         = roc_auc_score(y_test, preds_proba)

    print(f"\n📊  Evaluation Results:")
    print(f"    AUC-ROC : {auc:.4f}")
    print(classification_report(y_test, preds, target_names=["Low Risk", "High Risk"]))

    # Native feature importances from tree splits
    importances   = model.feature_importances_
    feat_importance = dict(zip(FEATURE_COLS, importances.tolist()))

    os.makedirs(os.path.dirname(MODEL_PATH), exist_ok=True)
    joblib.dump(model, MODEL_PATH)
    joblib.dump({"feature_cols": FEATURE_COLS, "importances": feat_importance}, META_PATH)

    print(f"\n✅  Model saved  → {MODEL_PATH}")
    print(f"✅  Meta  saved  → {META_PATH}")
    print("\n🔍  Feature Importances (split-gain):")
    for feat, imp in sorted(feat_importance.items(), key=lambda x: -x[1]):
        bar = "█" * int(imp * 40)
        print(f"   {feat:<22} {imp:.4f}  {bar}")


if __name__ == "__main__":
    train()
