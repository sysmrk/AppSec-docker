import unittest
from unittest.mock import patch

from appsecctl import backport_trial as trial

CVE = "CVE-2099-1111"


def report(severity="HIGH", advisory=CVE):
    return {"raw_report": {"Results": [{"Class": "os-pkgs", "Type": "debian",
        "Target": "nginx (debian 13.1)", "Packages": [{"Name": "curl"}],
        "Vulnerabilities": [{"PkgName": "curl", "VulnerabilityID": advisory, "Severity": severity}]}]}}


class V5BackportGateTests(unittest.TestCase):
    def test_explicit_v5_mode_does_not_require_grype(self):
        with patch.dict("os.environ", {"APPSEC_V5_NATIVE_TEST": "true", "APPSEC_V4_FLEET_TEST": "true",
                                       "APPSEC_V4_INDEPENDENT_SCAN": "false"}):
            self.assertTrue(trial.v5_trivy_only())
        with patch.dict("os.environ", {"APPSEC_V5_NATIVE_TEST": "true", "APPSEC_V4_FLEET_TEST": "true",
                                       "APPSEC_V4_INDEPENDENT_SCAN": "true"}):
            self.assertFalse(trial.v5_trivy_only())
        with patch.dict("os.environ", {"APPSEC_V5_NATIVE_TEST": "false", "APPSEC_V4_FLEET_TEST": "true",
                                       "APPSEC_V4_INDEPENDENT_SCAN": "false"}):
            self.assertFalse(trial.v5_trivy_only())

    def gate(self, before, after):
        # Isolate gate decisions; the real scanner contract is tested separately.
        observed = {"comparison": "benchmark_observed", "introduced": 0, "cohorts": {}, "groups": []}
        counts = {"HIGH": 1, "CRITICAL": 0}
        with patch.object(trial, "v5_trivy_only", return_value=True), \
             patch.object(trial.audit, "analyze", return_value=observed), \
             patch.object(trial.candidate_review, "counts", return_value=counts), \
             patch.object(trial.dependency_trial, "inventory_matches", return_value=True):
            return trial.gate([before, after], {}, {}, allow_version_only=True, trivy_only=True)

    def test_unchanged_findings_are_local_version_only(self):
        result = self.gate(report(), report())
        self.assertEqual(result["status"], "selected_local_version_only")
        self.assertEqual(result["comparison_scope"], "trivy_only_local")
        self.assertIsNone(result["verified_fix_count"])
        self.assertFalse(result["publication_authorized"])

    def test_equal_counts_do_not_hide_new_cve_or_severity(self):
        for changed in (report(advisory="CVE-2099-2222"), report(severity="CRITICAL")):
            result = self.gate(report(), changed)
            self.assertEqual(result["status"], "rejected")
            self.assertIn("trivy_occurrence_or_severity_regression", result["blockers"])
