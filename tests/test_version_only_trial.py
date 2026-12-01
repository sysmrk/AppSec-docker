import unittest
from unittest.mock import patch
from appsecctl import backport_trial as t, independent_scan as s


class VersionOnlyTests(unittest.TestCase):
    def evidence(self):
        def raw(version):
            return {"Results":[{"Class":"os-pkgs","Type":"debian","Target":"test (debian 13.8)",
                    "Packages":[{"Name":"libtest","Version":version}],
                    "Vulnerabilities":[{"PkgName":"libtest","VulnerabilityID":"CVE-2026-1234",
                                        "InstalledVersion":version,"Severity":"HIGH"}]}]}
        def ind(image,version):
            result=s.findings({"matches":[{"artifact":{"name":"libtest","version":version,"type":"deb"},
                "vulnerability":{"id":"CVE-2026-1234","severity":"High","namespace":"debian:13"}}]})
            return {**result,"status":"completed","image_id":image,"syft_image_id":"s","grype_image_id":"g",
                    "db_files_sha256":{"db":"a"*64},"package_types":{"deb":1}}
        return [{"raw_report":raw("1.0")},{"raw_report":raw("2.0")}],ind("a","1.0"),ind("b","2.0")

    def test_explicit_version_only_and_strict_default(self):
        reports,a,b=self.evidence()
        comparison={"comparison":"benchmark_observed","introduced":0,"cohorts":{},"groups":[]}
        with patch.object(t.audit,"analyze",return_value=comparison):
            strict=t.gate(reports,a,b)
            local=t.gate(reports,a,b,allow_version_only=True)
            self.assertEqual(strict["status"],"rejected")
            self.assertEqual(strict["blockers"],["no_incremental_reduction"])
            self.assertEqual(local["status"],"selected_local_version_only")
            self.assertEqual(local["security_assessment"],"no_observed_security_improvement")
            self.assertIsNone(local["verified_fix_count"])
            self.assertFalse(local["publication_authorized"])
            self.assertFalse(local["functional_test_passed"])
            b.pop("severity_occurrences")
            self.assertEqual(t.gate(reports,a,b,allow_version_only=True)["status"],"rejected")

    def test_no_exception_for_regression_or_changed_identities(self):
        reports,a,b=self.evidence()
        comparison={"comparison":"benchmark_observed","introduced":0,"cohorts":{},"groups":[]}
        with patch.object(t.audit,"analyze",return_value=comparison):
            reports[1]["raw_report"]["Results"][0]["Vulnerabilities"][0]["Severity"]="CRITICAL"
            self.assertEqual(t.gate(reports,a,b,allow_version_only=True)["status"],"rejected")
            reports,a,b=self.evidence()
            b["severity_occurrences"][0]["id"]="CVE-other"
            self.assertEqual(t.gate(reports,a,b,allow_version_only=True)["status"],"rejected")
            reports,a,b=self.evidence()
            b["db_files_sha256"]={"db":"b"*64}
            self.assertEqual(t.gate(reports,a,b,allow_version_only=True)["status"],"rejected")

    def test_neutral_step_is_not_relabelled_by_later_reduction(self):
        stable={"candidate":"stable"}
        first={"candidate":"first","updated_packages":{}}
        second={"candidate":"second","updated_packages":{}}
        groups=[{"source":"a"},{"source":"b"}]
        with patch.object(t,"enabled",return_value=True),patch.object(t.independent_scan,"enabled",return_value=True),patch.object(t,"ranked_candidates",return_value=groups),patch.object(t.job_watch,"checkpoint"),patch.object(t,"cleanup"),patch.object(t,"_attempt_one",side_effect=[
            (first,{"status":"selected_local_version_only"}),(second,{"status":"selected_local_candidate"})]):
            candidate,summary=t.attempt({"mirror":"tuna","updates":{}},{},{},stable,["tuna"])
        self.assertIs(candidate,second)
        self.assertEqual(summary["status"],"selected_local_version_only")
        self.assertEqual(summary["version_only_groups"],["a"])
        self.assertTrue(summary["contains_version_only_steps"])
