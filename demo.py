"""
demo.py  —  Interactive DevSecOps Risk Gatekeeper Demo
========================================================
Paste your Python code, get an instant ML-powered risk score.

Usage:
    python demo.py                       # interactive prompt
    python demo.py --file mycode.py      # analyse a file
    python demo.py --sample insecure     # run built-in insecure sample
    python demo.py --sample secure       # run built-in secure sample
"""

import os
import sys
import argparse

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)

# Auto-train on first run
from ml.train import train as train_model
from risk_engine.risk_predictor import predict, print_report

MODEL_PATH = os.path.join(ROOT, "ml", "model.pkl")


def ensure_model():
    if not os.path.exists(MODEL_PATH):
        print("🚀  First run detected — training ML model …\n")
        train_model()
        print()


def read_multiline_code() -> str:
    print("─" * 60)
    print("  Paste your Python code below.")
    print("  When done, type  END  on its own line and press Enter.")
    print("─" * 60)
    lines = []
    while True:
        try:
            line = input()
        except EOFError:
            break
        if line.strip() == "END":
            break
        lines.append(line)
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description="DevSecOps Risk Gatekeeper — Demo")
    parser.add_argument("--file",   "-f", help="Python source file to analyse")
    parser.add_argument("--sample", "-s", choices=["insecure", "secure"],
                        help="Run one of the built-in sample files")
    parser.add_argument("--json",         action="store_true",
                        help="Output raw JSON report")
    args = parser.parse_args()

    ensure_model()

    # ── Determine source code ─────────────────────────────────────────────
    if args.file:
        with open(args.file, encoding="utf-8", errors="replace") as fh:
            source = fh.read()
        print(f"\n📂  Analysing file: {args.file}")

    elif args.sample:
        sample_path = os.path.join(ROOT, "sample_code", f"{args.sample}.py")
        with open(sample_path, encoding="utf-8", errors="replace") as fh:
            source = fh.read()
        print(f"\n📦  Using built-in sample: {args.sample}.py")

    else:
        # Interactive paste mode
        print("\n🔐  DevSecOps Risk Gatekeeper — Interactive Demo")
        source = read_multiline_code()
        if not source.strip():
            print("⚠️  No code entered. Exiting.")
            sys.exit(0)

    # ── Run prediction ────────────────────────────────────────────────────
    print("\n⚙️  Running static analysis + ML inference …")
    report = predict(source)

    if args.json:
        import json
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print_report(report, source)

    # Exit with non-zero code when BLOCK decision (useful in CI)
    if "BLOCK" in report.decision:
        sys.exit(1)


if __name__ == "__main__":
    main()"# test" 
