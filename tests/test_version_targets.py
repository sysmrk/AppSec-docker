import unittest
from appsecctl import version_targets as v


class VersionTargetsTests(unittest.TestCase):
    def fixture(self):
        image="sha256:"+"a"*64
        report={"ArtifactType":"container_image","Metadata":{"ImageID":image},
                "_appsec":{"verified":True,"image_id":image,"scope":"os,library; all fix statuses"},
                "Results":[{"Class":"os-pkgs","Type":"debian","Target":"test","Packages":[
                    {"Name":"libtest","Version":"1.0"},{"Name":"other","Version":"2.0"}],
                    "Vulnerabilities":[
                        {"PkgName":"libtest","InstalledVersion":"1.0","VulnerabilityID":"CVE-2026-1234","Severity":"HIGH"},
                        {"PkgName":"libtest","InstalledVersion":"1.0","VulnerabilityID":"CVE-2026-1235","Severity":"LOW","FixedVersion":"1.1"},
                        {"PkgName":"other","InstalledVersion":"1.0","VulnerabilityID":"CVE-2026-1236","Severity":"CRITICAL"}]}]}
        plan={"image_id":image,"inventory":{"libtest:amd64":{"version":"1.0"},"other":{"version":"2.0"}}}
        return report,plan

    def test_raw_findings_not_vendor_thresholds(self):
        report,plan=self.fixture()
        rows,unmatched=v.targets(report,plan)
        self.assertEqual(unmatched,1)
        self.assertEqual(rows["libtest:amd64"]["advisory_ids"],["CVE-2026-1234","CVE-2026-1235"])
        self.assertEqual(rows["libtest:amd64"]["without_fixed_version_ids"],["CVE-2026-1234"])
        self.assertEqual(v.ordered_inventory(plan["inventory"],rows),["libtest:amd64","other"])
        catalog=v.annotate({"candidates":[{"package":"libtest:amd64","status":"signed_binary_found"},
                                          {"package":"other","status":"signed_binary_found"}]},rows,unmatched)
        self.assertEqual(catalog["version_target_summary"]["matched_binaries_with_signed_candidate"],1)
        self.assertFalse(catalog["version_target_summary"]["fixed_version_required"])
        self.assertEqual(catalog["candidates"][1]["original_advisory_ids"],[])
        plan["image_id"]="sha256:"+"b"*64
        with self.assertRaises(ValueError):
            v.targets(report,plan)

    def test_trial_observation_preserves_remaining_and_new(self):
        a,_=self.fixture()
        b,_=self.fixture()
        b["Results"][0]["Vulnerabilities"]=[
            {"PkgName":"libtest","InstalledVersion":"2.0","VulnerabilityID":"CVE-2026-1234"},
            {"PkgName":"libtest","InstalledVersion":"2.0","VulnerabilityID":"CVE-2026-1237"}]
        rows=v.observations([{"raw_report":a},{"raw_report":b}],{"libtest:amd64":{"before":"1.0","after":"2.0"}})
        self.assertEqual(rows[0]["remaining_advisory_ids"],["CVE-2026-1234"])
        self.assertEqual(rows[0]["no_longer_reported_ids"],["CVE-2026-1235"])
        self.assertEqual(rows[0]["newly_reported_ids"],["CVE-2026-1237"])
        self.assertFalse(rows[0]["verified_fixed"])
