import unittest
from unittest.mock import patch
from appsecctl import direct_db_review as r

CVE = "CVE-2099-0001"
HASH = "c" * 64

def scan(ch, version, findings, source="curl"):
    iid = "sha256:" + ch * 64
    return {"ArtifactType": "container_image",
            "Metadata": {"ImageID": iid, "OS": {"Family": "debian", "Name": "13.1"}},
            "_appsec": {"verified": True, "image_id": iid, "scope": "os,library; all fix statuses"},
            "Results": [{"Class": "os-pkgs", "Type": "debian", "Target": "test",
                         "Packages": [{"Name": "libcurl", "Version": version, "SrcName": source,
                                       "SrcVersion": version, "Arch": "amd64"}],
                         "Vulnerabilities": [{"PkgName": "libcurl", "InstalledVersion": version,
                                              "VulnerabilityID": vid} for vid in findings]}]}

def lookup(base="", other=""):
    return {"db_schema": 2, "db_sha256": HASH, "verdict": "evidence_only", "coverage": [],
            "records": [{"bucket": "Debian 13", "source_package": "curl", "advisory_id": CVE,
                         "raw_advisory": {"FixedVersion": base}},
                        {"bucket": "Debian 14", "source_package": "curl", "advisory_id": CVE,
                         "raw_advisory": {"FixedVersion": other}}]}

class DirectDBReviewTests(unittest.TestCase):
    def setUp(self):
        self.a = scan("a", "1.0", [CVE])
        self.b = scan("b", "2.1~bpo13+1", [CVE])

    def test_cross_release_is_not_fixed(self):
        report = r.assess(self.a, self.b, lookup(other="2.0"), HASH)
        self.assertEqual(report["rows"][0]["assessment"], "other_release_fix_lead_only")
        self.assertIsNone(report["verified_fix_count"])
        self.assertFalse(report["rows"][0]["verified_fixed"])
        self.assertEqual(report["after_os_occurrences"], 1)

    def test_same_release_disagreement(self):
        report = r.assess(self.a, self.b, lookup(base="2.0"), HASH)
        self.assertEqual(report["rows"][0]["assessment"], "scanner_disagrees_same_release_threshold")

    def test_blank_and_missing_are_not_fixes(self):
        self.assertEqual(r.assess(self.a, self.b, lookup(), HASH)["rows"][0]["assessment"],
                         "same_release_fix_unknown")
        missing = lookup()
        missing["records"] = []
        self.assertEqual(r.assess(self.a, self.b, missing, HASH)["rows"][0]["assessment"],
                         "same_release_record_missing")

    def test_disappeared_finding_not_verified_and_db_candidate_review(self):
        final = scan("b", "2.1", [])
        report = r.assess(self.a, final, lookup(), HASH)
        self.assertEqual(report["rows"][0]["assessment"], "no_longer_reported_not_verified_fixed")
        self.assertEqual(report["after_os_occurrences"], 0)
        self.assertFalse(report["candidate_db_review_rows"][0]["scanner_reported_name_match"])

    def test_new_and_duplicate_occurrences_preserved(self):
        final = scan("b", "2.1", [CVE, CVE, "CVE-2099-0002"])
        report = r.assess(self.a, final, lookup(), HASH)
        self.assertEqual(report["after_os_occurrences"], 3)
        self.assertEqual(sum(row["after_occurrences"] for row in report["rows"]), 3)
        self.assertEqual(report["assessment_counts"]["new_scanner_finding"], 1)

    def test_changed_source_and_hash(self):
        self.assertEqual(r.assess(self.a, scan("b", "2.1", [CVE], "other"), lookup(), HASH)
                         ["rows"][0]["assessment"], "identity_or_coverage_unknown")
        with self.assertRaises(ValueError):
            r.assess(self.a, self.b, lookup(), "d" * 64)

    def test_native_eligibility_does_not_require_fixed_version(self):
        from appsecctl import scan_evidence
        row = {"status": "success", "raw_report": self.a}
        with patch.dict("os.environ", {"APPSEC_V5_NATIVE_TEST": "false", "APPSEC_V4_FLEET_TEST": "true"}):
            self.assertFalse(scan_evidence.patch_eligibility(row)["eligible"])
        with patch.dict("os.environ", {"APPSEC_V5_NATIVE_TEST": "true", "APPSEC_V4_FLEET_TEST": "true"}):
            result = scan_evidence.patch_eligibility(row)
            self.assertTrue(result["eligible"])
            self.assertEqual(result["code"], "NATIVE_REPOSITORY_CHECK_AVAILABLE")
            self.assertEqual(result["os_fixable"], 0)
            self.assertEqual(result["os_no_known_fix"], 1)
            self.a["_appsec"]["verified"] = False
            self.assertFalse(scan_evidence.patch_eligibility(row)["eligible"])

    def test_direct_db_fixed_only_for_covered_threshold_crossing(self):
        data = lookup(base="2.0")
        data["coverage"] = [{"bucket": "Debian 13", "source_package": "curl",
                             "package_present": True, "records": 1}]
        result = r.assess(self.a, self.b, data, HASH)
        row = result["rows"][0]
        self.assertEqual(row["direct_db_match"], "no_match")
        self.assertTrue(row["fixed_by_db"])
        self.assertTrue(row["db_scanner_disagreement"])
        self.assertEqual(result["db_fixed_original_occurrences"], 1)
        self.assertEqual(result["after_os_occurrences"], 1)
        self.assertEqual(result["package_version_review"][0]["after_version"], "2.1~bpo13+1")

    def test_direct_db_unknown_fixed_version_is_not_no_match(self):
        data = lookup(other="2.0")
        data["coverage"] = [{"bucket": "Debian 13", "source_package": "curl",
                             "package_present": True, "records": 1}]
        result = r.assess(self.a, self.b, data, HASH)
        self.assertEqual(result["rows"][0]["direct_db_match"], "match_no_known_fix")
        self.assertEqual(result["db_vulnerable_original_occurrences"], 1)
        self.assertEqual(result["db_fixed_original_occurrences"], 0)

    def test_missing_coverage_never_counts_as_fixed(self):
        data = lookup(base="2.0")
        for coverage in ([], [{"bucket": "Debian 13", "source_package": "curl",
                               "package_present": True, "records": 2}]):
            data["coverage"] = coverage
            result = r.assess(self.a, self.b, data, HASH)
            self.assertEqual(result["rows"][0]["direct_db_match"], "unknown")
            self.assertEqual(result["db_unknown_original_occurrences"], 1)
            self.assertFalse(result["rows"][0]["fixed_by_db"])

    def test_existing_unaffected_threshold_is_not_upgrade_credit(self):
        data = lookup(base="1.0")
        data["coverage"] = [{"bucket": "Debian 13", "source_package": "curl",
                             "package_present": True, "records": 1}]
        result = r.assess(self.a, self.b, data, HASH)
        self.assertEqual(result["rows"][0]["direct_db_match"], "no_match")
        self.assertFalse(result["rows"][0]["fixed_by_db"])

    def test_upstream_input_available_without_tracker(self):
        from appsecctl import fix_discovery
        self.a["_appsec"]["fix_discovery"]={"status":"unavailable"}
        rows=fix_discovery.scanner_findings(self.a)
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0]["id"],CVE)
        self.assertEqual(rows[0]["source_package"],"curl")
        self.assertEqual(rows[0]["installed_source_version"],"1.0")
        self.assertEqual(rows[0]["scanner_fixed_version"],"")

    def test_remaining_reason_counts_all_occurrences_without_suppression(self):
        from appsecctl import vendor_verification as evidence
        data=lookup(other="2.0")
        data["coverage"]=[{"bucket":"Debian 13","source_package":"curl",
                           "package_present":True,"records":1}]
        result=r.assess(self.a,self.b,data,HASH)
        result["status"]="observed"
        result=evidence.attach(result,self.a,{})
        self.assertEqual(result["residual_review"]["by_reason"],{"other_release_threshold_met_only":1})
        self.assertEqual(result["residual_review"]["by_binary_change"],{"upgraded":1})
        self.assertEqual(result["residual_review"]["remaining_occurrences"],1)
        self.assertEqual(result["after_os_occurrences"],1)
        self.assertFalse(result["rows"][0]["verified_fixed"])
        self.assertEqual(result["vendor_verification"]["vendor_supported_still_reported_occurrences"],0)
        self.assertEqual(result["residual_review"]["by_source"][0]["source"],"curl")

    def test_residual_counts_duplicates_and_new_findings(self):
        from appsecctl import vendor_verification as evidence
        final=scan("b","2.1",[CVE,CVE,"CVE-2099-0002"])
        result=r.assess(self.a,final,lookup(),HASH)
        result["status"]="observed"
        result=evidence.attach(result,self.a,{})
        self.assertEqual(result["residual_review"]["remaining_occurrences"],3)
        self.assertEqual(sum(result["residual_review"]["by_reason"].values()),3)
        self.assertEqual(result["residual_review"]["by_reason"]["newly_reported"],1)

    def test_native_mismatch_fails_closed(self):
        with patch.object(r, "native_inventory", return_value={"libcurl": {("1.0", "curl", "1.0", "amd64")}}):
            self.assertTrue(r.verify_inventory(self.a)["matches"])
            with self.assertRaises(ValueError):
                r.verify_inventory(self.b)

if __name__ == "__main__":
    unittest.main()
