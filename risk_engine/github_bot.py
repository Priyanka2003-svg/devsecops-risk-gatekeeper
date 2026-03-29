"""
risk_engine/github_bot.py
Posts a structured risk-assessment comment on a GitHub Pull Request
and applies a label based on the risk level.

Requires env vars:
  GITHUB_TOKEN        – PAT with repo write scope
  GITHUB_REPOSITORY   – e.g. "myorg/myrepo"
  GITHUB_REF          – e.g. "refs/pull/42/merge"
"""

import os
import requests

GITHUB_TOKEN = os.getenv("GITHUB_TOKEN")
REPO         = os.getenv("GITHUB_REPOSITORY")
GITHUB_REF   = os.getenv("GITHUB_REF", "refs/pull/0/merge")
PR_NUMBER    = GITHUB_REF.split("/")[-2]

HEADERS = {
    "Authorization": f"token {GITHUB_TOKEN}",
    "Accept": "application/vnd.github+json",
}


def comment_pr(risk_score: float, decision: str, shap_summary: list):
    url = f"https://api.github.com/repos/{REPO}/issues/{PR_NUMBER}/comments"

    shap_lines = "\n".join(
        f"| `{feat}` | {impact:+.3f} |"
        for feat, impact in shap_summary[:5]
    )

    emoji = "🔴" if "BLOCK" in decision else ("🟡" if "WARN" in decision else "🟢")

    message = f"""
### {emoji} DevSecOps Risk Assessment

| Metric | Value |
|--------|-------|
| **Exploitability Probability** | `{risk_score:.1f}%` |
| **Decision** | **{decision}** |

---

#### 🔍 Model Explainability — Top Risk Drivers (SHAP)

| Feature | SHAP Impact |
|---------|-------------|
{shap_lines}

> _Positive SHAP = raises risk · Negative SHAP = lowers risk_

---
_Powered by DevSecOps Risk Gatekeeper · XGBoost + SHAP_
"""
    resp = requests.post(url, headers=HEADERS, json={"body": message}, timeout=10)
    resp.raise_for_status()
    print(f"✅  Comment posted on PR #{PR_NUMBER}")


def apply_label(risk_label: str):
    url   = f"https://api.github.com/repos/{REPO}/issues/{PR_NUMBER}/labels"
    label = (
        "requires-security-review" if risk_label == "HIGH"
        else ("security-warning" if risk_label == "MEDIUM" else "security-passed")
    )
    resp = requests.post(url, headers=HEADERS, json={"labels": [label]}, timeout=10)
    if resp.status_code in (200, 201):
        print(f"✅  Label '{label}' applied to PR #{PR_NUMBER}")
    else:
        print(f"⚠️  Could not apply label: {resp.status_code} {resp.text}")
