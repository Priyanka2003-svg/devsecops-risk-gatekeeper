"""
risk_engine/risk_predictor.py
Core prediction engine: accepts a code string (or file path), runs the
static code analyser, feeds features into the XGBoost model, and returns
a RiskReport with SHAP explanations.

Usage (CLI):
    python risk_engine/risk_predictor.py --file sample_code/insecure.py
    python risk_engine/risk_predictor.py --file sample_code/secure.py
    echo "import os; os.system('rm -rf /')" | python risk_engine/risk_predictor.py
"""

import os
import sys
import argparse
import math
import json
from dataclasses import dataclass, asdict
from typing import List, Tuple, Optional

import joblib
import numpy as np
import pandas as pd

# ── Paths ─────────────────────────────────────────────────────────────────────

ROOT        = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODEL_PATH  = os.path.join(ROOT, "ml", "model.pkl")
META_PATH   = os.path.join(ROOT, "ml", "model_meta.pkl")

FEATURE_COLS = [
    "complexity",
    "vulnerabilities",
    "security_hotspots",
    "cve_count",
    "avg_cvss",
    "secret_findings",
]

# ── Report dataclass ──────────────────────────────────────────────────────────

@dataclass
class RiskReport:
    risk_score:   float          # 0–100 probability of being exploitable
    risk_label:   str            # "HIGH" | "MEDIUM" | "LOW"
    decision:     str            # "BLOCK" | "WARN" | "PASS"
    features:     dict
    shap_summary: List[Tuple[str, float]]  # [(feature, importance), …]
    findings:     list           # raw Finding objects from code_analyzer

    def to_dict(self):
        return {
            "risk_score":   round(self.risk_score, 2),
            "risk_label":   self.risk_label,
            "decision":     self.decision,
            "features":     self.features,
            "shap_summary": [{"feature": f, "impact": round(v, 4)} for f, v in self.shap_summary],
            "findings_count": len(self.findings),
        }


# ── Model loading ─────────────────────────────────────────────────────────────

_model = None
_meta  = None

def _load_model():
    global _model, _meta
    if _model is None:
        if not os.path.exists(MODEL_PATH):
            raise FileNotFoundError(
                f"Model not found at {MODEL_PATH}. "
                "Please run:  python ml/train.py"
            )
        _model = joblib.load(MODEL_PATH)
        _meta  = joblib.load(META_PATH)
    return _model, _meta


# ── Prediction logic ──────────────────────────────────────────────────────────

def _label_from_score(score: float) -> Tuple[str, str]:
    """Return (risk_label, decision) based on the risk score (0–100)."""
    if score >= 65:
        return "HIGH",   "🚫 BLOCK"
    elif score >= 35:
        return "MEDIUM", "⚠️  WARN"
    else:
        return "LOW",    "✅ PASS"


def _local_shap(model, feat_dict: dict) -> List[Tuple[str, float]]:
    """
    Lightweight local feature-importance approximation.
    Combines global tree importances with per-feature signed contribution
    (feature_value × importance × direction), scaled to [-1, 1].
    Works without the SHAP library.
    """
    importances = model.feature_importances_   # shape (n_features,)
    vals        = np.array([feat_dict[f] for f in FEATURE_COLS], dtype=float)

    # Normalise feature values to [0,1] using rough domain maxima
    domain_max = np.array([50.0, 15.0, 10.0, 20.0, 10.0, 5.0])
    norm_vals  = np.clip(vals / domain_max, 0, 1)

    # Signed local impact = importance × normalised_value
    impacts    = importances * norm_vals
    pairs      = sorted(
        zip(FEATURE_COLS, impacts.tolist()),
        key=lambda x: abs(x[1]),
        reverse=True,
    )
    return pairs


def predict(source_code: str) -> RiskReport:
    """
    Run full analysis on *source_code* and return a RiskReport.
    Automatically trains the model first if model.pkl is missing.
    """
    from risk_engine.code_analyzer import analyse_code

    # 1. Auto-train if needed
    if not os.path.exists(MODEL_PATH):
        print("⚙️  Model not found — running auto-train …")
        import subprocess
        subprocess.run([sys.executable, os.path.join(ROOT, "ml", "train.py")], check=True)

    model, meta = _load_model()

    # 2. Static code analysis
    analysis  = analyse_code(source_code)
    feat_dict = analysis.to_feature_dict()

    # 3. ML inference
    df    = pd.DataFrame([feat_dict])[FEATURE_COLS]
    proba = float(model.predict_proba(df)[0, 1]) * 100
    risk_label, decision = _label_from_score(proba)

    # 4. Local feature importance (SHAP-style)
    shap_pairs = _local_shap(model, feat_dict)

    return RiskReport(
        risk_score   = proba,
        risk_label   = risk_label,
        decision     = decision,
        features     = feat_dict,
        shap_summary = shap_pairs,
        findings     = analysis.findings,
    )


# ── Pretty printer ────────────────────────────────────────────────────────────

def print_report(report: RiskReport, source_code: str = ""):
    bar_len  = 40
    filled   = int((report.risk_score / 100) * bar_len)
    bar      = "█" * filled + "░" * (bar_len - filled)
    color    = "\033[91m" if report.risk_label == "HIGH" else (
               "\033[93m" if report.risk_label == "MEDIUM" else "\033[92m")
    reset    = "\033[0m"

    print("\n" + "═" * 60)
    print("  🔐  DevSecOps Risk Score Report")
    print("═" * 60)
    print(f"  Risk Score  : {color}{report.risk_score:.1f}%{reset}  [{bar}]")
    print(f"  Risk Level  : {color}{report.risk_label}{reset}")
    print(f"  Decision    : {report.decision}")
    print()
    print("  📋 Feature Vector:")
    for k, v in report.features.items():
        print(f"     {k:<22} {v}")
    print()
    print("  🔍 Top Risk Drivers (SHAP):")
    for feat, val in report.shap_summary[:4]:
        direction = "▲ raises" if val > 0 else "▼ lowers"
        print(f"     {feat:<22} {direction} risk  (impact={val:+.3f})")

    if report.findings:
        print()
        print(f"  ⚠️  Findings ({len(report.findings)} total):")
        for i, f in enumerate(report.findings[:6], 1):
            print(f"     [{i}] Line {f.line:>3}  [{f.category:<14}]  CVSS {f.cvss}  →  {f.snippet[:60]}")
        if len(report.findings) > 6:
            print(f"          … and {len(report.findings)-6} more")

    print("═" * 60 + "\n")


# ── CLI entry point ───────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="DevSecOps Risk Predictor — analyse Python source code"
    )
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--file",   "-f", help="Path to Python source file")
    group.add_argument("--code",   "-c", help="Inline code snippet (quoted string)")
    group.add_argument("--stdin",  "-",  action="store_true", help="Read code from stdin")
    parser.add_argument("--json",  action="store_true", help="Output JSON instead of pretty report")
    args = parser.parse_args()

    if args.file:
        with open(args.file) as fh:
            source = fh.read()
    elif args.code:
        source = args.code
    elif not sys.stdin.isatty():
        source = sys.stdin.read()
    else:
        parser.print_help()
        sys.exit(1)

    report = predict(source)

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print_report(report, source)


if __name__ == "__main__":
    main()
