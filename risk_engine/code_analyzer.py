"""
risk_engine/code_analyzer.py
Statically analyses a Python source file and produces the feature vector
expected by the ML model — no SonarQube / Trivy / real CI needed.

Features extracted:
  complexity          – rough cyclomatic complexity (branches + 1)
  vulnerabilities     – known dangerous patterns (eval, exec, pickle, …)
  security_hotspots   – hard-coded credential patterns
  cve_count           – insecure / outdated import patterns
  avg_cvss            – synthetic score based on severity of findings
  secret_findings     – regex-detected tokens (API keys, passwords, …)
"""

import ast
import re
import math
from dataclasses import dataclass, field
from typing import List, Dict

# ── Pattern libraries ────────────────────────────────────────────────────────

# Dangerous built-in / stdlib patterns  →  vulnerability hits
VULN_PATTERNS: Dict[str, float] = {
    r"\beval\s*\(":               8.0,
    r"\bexec\s*\(":               8.0,
    r"\bpickle\.loads?\s*\(":     7.5,
    r"\bos\.system\s*\(":         7.0,
    r"\bsubprocess\.call\s*\(":   6.5,
    r"\bsubprocess\.Popen\s*\(":  6.5,
    r"\b__import__\s*\(":         7.0,
    r"input\s*\([^)]*\)\s*\)":    4.0,   # unsanitised input
    r"yaml\.load\s*\((?!.*Loader)": 6.0, # unsafe yaml.load
    r"sqlite3.*execute\s*\(\s*[\"'].*%": 8.5,  # raw SQL concat
    r"hashlib\.(md5|sha1)\s*\(":  4.5,
    r"random\.random\s*\(\s*\)":  3.0,   # weak RNG for crypto
}

# Hard-coded secret / credential patterns  →  security_hotspot hits
SECRET_PATTERNS: Dict[str, float] = {
    r'(?i)(password|passwd|pwd)\s*=\s*["\'][^"\']{4,}["\']':       9.0,
    r'(?i)(api_key|apikey|api-key)\s*=\s*["\'][^"\']{8,}["\']':    9.0,
    r'(?i)(secret|token)\s*=\s*["\'][^"\']{8,}["\']':              8.5,
    r'(?i)(access_key|secret_key)\s*=\s*["\'][^"\']{8,}["\']':     9.0,
    r'(?i)bearer\s+[a-zA-Z0-9_\-\.]{20,}':                         8.0,
    r'(?i)-----BEGIN (RSA |EC )?PRIVATE KEY-----':                  10.0,
    r'(?i)(db_pass|database_password)\s*=\s*["\'][^"\']{4,}["\']': 9.0,
}

# Risky third-party imports  →  synthetic CVE / CVSS estimate
RISKY_IMPORTS: Dict[str, float] = {
    "pickle":     7.5,
    "marshal":    7.0,
    "shelve":     6.0,
    "xmlrpc":     5.5,
    "ftplib":     5.0,
    "telnetlib":  6.5,
    "cgi":        5.0,
    "cgitb":      4.5,
    "urllib":     3.5,
    "socket":     4.0,
    "ssl":        3.0,
    "hashlib":    4.0,
    "random":     3.5,
}


@dataclass
class Finding:
    category: str   # "vulnerability" | "secret" | "cve"
    pattern:  str
    line:     int
    snippet:  str
    cvss:     float


@dataclass
class AnalysisResult:
    complexity:        int   = 0
    vulnerabilities:   int   = 0
    security_hotspots: int   = 0
    cve_count:         int   = 0
    avg_cvss:          float = 0.0
    secret_findings:   int   = 0
    findings:          List[Finding] = field(default_factory=list)

    def to_feature_dict(self) -> dict:
        return {
            "complexity":        self.complexity,
            "vulnerabilities":   self.vulnerabilities,
            "security_hotspots": self.security_hotspots,
            "cve_count":         self.cve_count,
            "avg_cvss":          round(self.avg_cvss, 2),
            "secret_findings":   self.secret_findings,
        }


# ── Helpers ──────────────────────────────────────────────────────────────────

def _cyclomatic_complexity(source: str) -> int:
    """
    Rough cyclomatic-complexity estimate via AST branch count.
    Counts: if / elif / for / while / except / with / assert / comprehensions.
    """
    try:
        tree = ast.parse(source)
    except SyntaxError:
        # Fall back to line-count heuristic for unparseable code
        return max(1, source.count("\n") // 10)

    branch_nodes = (
        ast.If, ast.For, ast.While, ast.ExceptHandler,
        ast.With, ast.Assert, ast.comprehension,
        ast.BoolOp,   # and / or chains each add a path
        ast.IfExp,    # ternary
    )
    count = 1
    for node in ast.walk(tree):
        if isinstance(node, branch_nodes):
            count += 1
    return count


def _scan_patterns(lines: List[str], patterns: Dict[str, float], category: str) -> List[Finding]:
    findings = []
    for lineno, line in enumerate(lines, start=1):
        for pattern, cvss in patterns.items():
            if re.search(pattern, line):
                findings.append(Finding(
                    category=category,
                    pattern=pattern,
                    line=lineno,
                    snippet=line.strip()[:120],
                    cvss=cvss,
                ))
    return findings


def _scan_risky_imports(source: str) -> List[Finding]:
    findings = []
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return findings

    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            names = (
                [a.name for a in node.names]
                if isinstance(node, ast.Import)
                else ([node.module] if node.module else [])
            )
            for name in names:
                top = name.split(".")[0]
                if top in RISKY_IMPORTS:
                    findings.append(Finding(
                        category="cve",
                        pattern=f"import {top}",
                        line=node.lineno,
                        snippet=f"import {name}",
                        cvss=RISKY_IMPORTS[top],
                    ))
    return findings


# ── Public API ───────────────────────────────────────────────────────────────

def analyse_code(source: str) -> AnalysisResult:
    """
    Analyse *source* (a string of Python code) and return an AnalysisResult
    whose .to_feature_dict() is ready for the ML model.
    """
    lines = source.splitlines()

    vuln_findings   = _scan_patterns(lines, VULN_PATTERNS,   "vulnerability")
    secret_findings = _scan_patterns(lines, SECRET_PATTERNS, "secret")
    cve_findings    = _scan_risky_imports(source)

    all_findings = vuln_findings + secret_findings + cve_findings
    all_cvss     = [f.cvss for f in all_findings]
    avg_cvss     = (sum(all_cvss) / len(all_cvss)) if all_cvss else 0.0

    result = AnalysisResult(
        complexity        = _cyclomatic_complexity(source),
        vulnerabilities   = len(vuln_findings),
        security_hotspots = len(secret_findings),
        cve_count         = len(cve_findings),
        avg_cvss          = avg_cvss,
        secret_findings   = len(secret_findings),
        findings          = all_findings,
    )
    return result
