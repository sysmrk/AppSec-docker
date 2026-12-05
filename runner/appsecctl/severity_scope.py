"""V5 focus: only Trivy HIGH/CRITICAL vulnerability findings.

Keep full package inventory for dependency resolution. Never compare a focused
scan against an all-severity scan or mistake a scope exit for a verified fix.
"""
import os

LEGACY="os,library; all fix statuses"
FOCUSED=LEGACY+"; severity=CRITICAL,HIGH"
LEVELS=("CRITICAL","HIGH")


def enabled():
    return (os.getenv("APPSEC_V5_NATIVE_TEST","false").strip().lower()=="true"
            and os.getenv("APPSEC_V4_FLEET_TEST","false").strip().lower()=="true")


def focused(report):
    return ((report or {}).get("_appsec") or {}).get("scope")==FOCUSED


def scope():
    return FOCUSED if enabled() else LEGACY


def scanner_args():
    return ["--severity",",".join(LEVELS)] if enabled() else []


def includes(finding):
    return str(finding.get("Severity") or "").upper() in LEVELS


def validate(report):
    if focused(report) and any(not includes(v)
            for target in report.get("Results",[]) for v in target.get("Vulnerabilities") or []):
        raise RuntimeError("SCAN_EVIDENCE_INVALID: Findings outside declared HIGH/CRITICAL scope")


def compatible(a,b):
    return ((a or {}).get("_appsec") or {}).get("scope")==((b or {}).get("_appsec") or {}).get("scope")
