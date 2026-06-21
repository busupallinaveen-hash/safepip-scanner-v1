"""
safe-pip scanner v1.0 — core scan pipeline.
Uses requests for HTTP, Claude AI for scoring.
"""

from __future__ import annotations

import json
import os
import re
import time
from typing import Optional

import requests

ANTHROPIC_MODEL = "claude-sonnet-4-6"
ANTHROPIC_API   = "https://api.anthropic.com/v1/messages"
PYPI_URL        = "https://pypi.org/pypi/{pkg}/json"


# ---------------------------------------------------------------------------
# Known dangerous packages (small seed list)
# ---------------------------------------------------------------------------

_KNOWN_DANGEROUS = {
    "pycrypto":   "Abandoned since 2014 with unpatched CVEs. Use pycryptodome.",
    "colourama":  "Confirmed typosquat of colorama — credential stealer.",
    "python3-dateutil": "Typosquat of python-dateutil — confirmed malicious.",
}

_TRUSTED = {
    "requests", "flask", "django", "numpy", "pandas", "scipy", "matplotlib",
    "pillow", "sqlalchemy", "celery", "redis", "boto3", "click", "rich",
    "pydantic", "fastapi", "httpx", "aiohttp", "pytest", "black", "setuptools",
    "cryptography", "paramiko", "fabric", "ansible", "typer", "pyyaml",
    "colorama", "attrs", "six", "certifi", "urllib3", "charset-normalizer",
    "idna", "packaging", "pip", "wheel", "setuptools",
}


def fetch_pypi(pkg: str) -> Optional[dict]:
    """Fetch package metadata from PyPI. Returns None on failure."""
    try:
        resp = requests.get(PYPI_URL.format(pkg=pkg), timeout=10)
        if resp.status_code == 404:
            return None
        resp.raise_for_status()
        data = resp.json()
        info = data.get("info", {})
        releases = data.get("releases", {})
        return {
            "name":          info.get("name", pkg),
            "version":       info.get("version", "unknown"),
            "summary":       (info.get("summary") or "")[:120],
            "author":        info.get("author") or info.get("maintainer") or "unknown",
            "license":       info.get("license") or "not specified",
            "requires_python": info.get("requires_python") or "any",
            "homepage":      info.get("home_page") or "",
            "release_count": len(releases),
            "requires_dist": (info.get("requires_dist") or [])[:8],
            "pypi_exists":   True,
        }
    except requests.RequestException:
        return None


def _score_local(pkg: str, pypi: Optional[dict], typosquat_result: dict) -> dict:
    """Rule-based local scorer — used when no API key is set."""
    norm = pkg.lower().replace("-", "_")

    # Known dangerous
    if norm in {k.replace("-", "_") for k in _KNOWN_DANGEROUS}:
        reason = _KNOWN_DANGEROUS.get(norm) or _KNOWN_DANGEROUS.get(pkg.lower(), "")
        return {
            "score": 90, "verdict": "HIGH", "decision": "BLOCK",
            "decision_reason": reason[:80],
            "findings": [{"level": "high", "category": "Known Threat", "text": reason}],
            "analysis": reason, "recommendation": "Do not install.",
            "trust_score": 0, "known_cves": 0,
            "metrics": {"code_risk": 50, "reputation": 0, "typosquat": 100,
                        "dependency": 0, "maintenance": 50},
        }

    # Typosquat
    if typosquat_result.get("likely_typosquat"):
        target = typosquat_result.get("similar_legit_package", "a known package")
        return {
            "score": 95, "verdict": "HIGH", "decision": "BLOCK",
            "decision_reason": f"Likely typosquat of {target}",
            "findings": [{"level": "high", "category": "Supply Chain",
                          "text": f"Suspicious similarity to '{target}'"}],
            "analysis": f"'{pkg}' closely resembles '{target}' and may be a typosquat attack.",
            "recommendation": f"Did you mean '{target}'? Do not install.",
            "trust_score": 0, "known_cves": 0,
            "metrics": {"code_risk": 0, "reputation": 0, "typosquat": 95,
                        "dependency": 0, "maintenance": 0},
        }

    # Not on PyPI
    if pypi is None:
        return {
            "score": 70, "verdict": "HIGH", "decision": "BLOCK",
            "decision_reason": "Package not found on PyPI",
            "findings": [{"level": "high", "category": "Supply Chain",
                          "text": "Package not found on PyPI"}],
            "analysis": f"'{pkg}' does not exist on PyPI.",
            "recommendation": "Verify the package name.",
            "trust_score": 0, "known_cves": 0,
            "metrics": {"code_risk": 0, "reputation": 0, "typosquat": 0,
                        "dependency": 0, "maintenance": 0},
        }

    # Trusted
    if norm in {t.replace("-", "_") for t in _TRUSTED}:
        return {
            "score": 0, "verdict": "LOW", "decision": "INSTALL",
            "decision_reason": f"'{pkg}' is a well-known, widely-trusted PyPI package",
            "findings": [{"level": "low", "category": "Reputation",
                          "text": f"'{pkg}' is a well-known, widely-trusted PyPI package"}],
            "analysis": f"'{pkg}' is a well-established package with a strong security track record.",
            "recommendation": "Safe to install.",
            "trust_score": 100, "known_cves": 0,
            "metrics": {"code_risk": 0, "reputation": 100, "typosquat": 0,
                        "dependency": 0, "maintenance": 0},
        }

    # Default — unknown package
    score = 30
    findings = []
    if not pypi.get("homepage"):
        score += 5
        findings.append({"level": "low", "category": "Reputation",
                          "text": "No homepage URL — reduces auditability"})
    if not pypi.get("license") or pypi.get("license") == "not specified":
        score += 5
        findings.append({"level": "low", "category": "Reputation",
                          "text": "No license specified"})
    if pypi.get("release_count", 0) <= 2:
        score += 10
        findings.append({"level": "medium", "category": "Maintenance",
                          "text": "Very few releases — new or abandoned package"})

    score = min(score, 100)
    if score >= 66:
        verdict, decision = "HIGH", "BLOCK"
    elif score >= 31:
        verdict, decision = "MEDIUM", "WARN"
    else:
        verdict, decision = "LOW", "INSTALL"

    return {
        "score": score, "verdict": verdict, "decision": decision,
        "decision_reason": findings[0]["text"] if findings else "Unknown package",
        "findings": findings,
        "analysis": f"'{pkg}' is an unknown package with limited history.",
        "recommendation": "Proceed with caution." if verdict != "HIGH" else "Do not install.",
        "trust_score": max(0, 100 - score), "known_cves": 0,
        "metrics": {"code_risk": 0, "reputation": max(0, 70 - score),
                    "typosquat": 0, "dependency": 0, "maintenance": score // 3},
    }


def _check_typosquat(pkg: str) -> dict:
    """Simple Levenshtein-based typosquat check."""
    def levenshtein(a: str, b: str) -> int:
        if a == b:
            return 0
        if not a:
            return len(b)
        if not b:
            return len(a)
        prev = list(range(len(b) + 1))
        for i, ca in enumerate(a, 1):
            curr = [i]
            for j, cb in enumerate(b, 1):
                curr.append(min(prev[j] + 1, curr[-1] + 1,
                                prev[j - 1] + (ca != cb)))
            prev = curr
        return prev[-1]

    def similarity(a: str, b: str) -> int:
        if not a and not b:
            return 100
        dist = levenshtein(a.lower(), b.lower())
        return round((1 - dist / max(len(a), len(b))) * 100)

    _KNOWN_THREATS = {
        "colourama": "colorama", "python3-dateutil": "python-dateutil",
        "setup-tools": "setuptools", "requets": "requests",
        "reqeusts": "requests", "requestss": "requests",
        "diango": "django", "djagno": "django",
        "numppy": "numpy", "pandass": "pandas",
        "pytorch": "torch", "matplotib": "matplotlib",
    }

    norm = pkg.lower().replace("_", "-")
    if norm in _KNOWN_THREATS:
        return {
            "known_threat": True,
            "likely_typosquat": True,
            "similar_legit_package": _KNOWN_THREATS[norm],
            "highest_similarity": 100,
            "top_matches": [],
        }

    scores = []
    for legit in _TRUSTED:
        sim = similarity(pkg, legit)
        if sim >= 80 and pkg.lower() != legit.lower():
            scores.append({"package": legit, "similarity": sim})
    scores.sort(key=lambda x: x["similarity"], reverse=True)
    top = scores[:5]
    highest = top[0]["similarity"] if top else 0
    likely = highest >= 90 and pkg.lower() not in {t.lower() for t in _TRUSTED}

    return {
        "known_threat": False,
        "likely_typosquat": likely,
        "similar_legit_package": top[0]["package"] if likely else None,
        "highest_similarity": highest,
        "top_matches": top,
    }


def scan(pkg: str, progress_cb=None) -> dict:
    """Run a full security scan on a package. Returns result dict."""
    def _cb(stage, detail=""):
        if progress_cb:
            progress_cb(stage, detail)

    start = time.time()
    clean = pkg.strip().lower().split("==")[0].split(">=")[0].split("[")[0].strip()

    if not clean:
        raise ValueError("Package name cannot be empty")
    if not re.match(r"^[a-zA-Z0-9][a-zA-Z0-9._-]*$", clean):
        raise ValueError(f"Invalid package name {clean!r} — must contain only letters, numbers, hyphens, underscores and dots")

    _cb("pypi_fetch", f"querying PyPI for {clean}")
    pypi = fetch_pypi(clean)

    _cb("typosquat", "checking for typosquats")
    typo = _check_typosquat(clean)

    _cb("scoring", "computing risk score")
    api_key = os.environ.get("ANTHROPIC_API_KEY", "")
    if api_key and pypi:
        try:
            ai = _call_ai_claude(clean, pypi, typo, api_key)
        except Exception:
            ai = _score_local(clean, pypi, typo)
    else:
        ai = _score_local(clean, pypi, typo)

    return {
        "package":  clean,
        "pypi":     pypi,
        "typo":     typo,
        "ai":       ai,
        "elapsed":  round(time.time() - start, 2),
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
    }


def _call_ai_claude(pkg: str, pypi: dict, typo: dict, api_key: str) -> dict:
    """Call Claude API for AI-powered scoring."""
    prompt = f"""Analyze the Python package "{pkg}" for security risks.

PyPI metadata:
- Version: {pypi.get('version')}
- Author: {pypi.get('author')}
- Summary: {pypi.get('summary')}
- License: {pypi.get('license')}
- Releases: {pypi.get('release_count')}
- Homepage: {pypi.get('homepage') or 'none'}

Typosquat check: {'SUSPICIOUS — similar to ' + str(typo.get('similar_legit_package')) if typo.get('likely_typosquat') else 'clean'}

Return ONLY JSON (no markdown):
{{
  "score": <0-100>,
  "verdict": "<LOW|MEDIUM|HIGH>",
  "decision": "<INSTALL|WARN|BLOCK>",
  "decision_reason": "<15 words max>",
  "trust_score": <0-100>,
  "known_cves": <int>,
  "metrics": {{"code_risk": 0, "reputation": 0, "typosquat": 0, "dependency": 0, "maintenance": 0}},
  "findings": [{{"level": "<low|medium|high>", "category": "<cat>", "text": "<text>"}}],
  "analysis": "<2-3 sentence summary>",
  "recommendation": "<1 sentence>"
}}"""

    resp = requests.post(
        ANTHROPIC_API,
        headers={"x-api-key": api_key, "anthropic-version": "2023-06-01",
                 "content-type": "application/json"},
        json={"model": ANTHROPIC_MODEL, "max_tokens": 1000,
              "messages": [{"role": "user", "content": prompt}]},
        timeout=30,
    )
    resp.raise_for_status()
    text = resp.json()["content"][0]["text"].strip()
    text = text.replace("```json", "").replace("```", "").strip()
    return json.loads(text)
