import unittest
from appsecctl import source_remediation_plan as plan


def row(name, ident, threshold=None, source="util-linux", version="2.41.5-1"):
    return {"package":name,"advisory_id":ident,
            "before_identity":[version,source,version,"amd64"],
            "after_identity":[version,source,version,"amd64"],
            "after_occurrences":1,
            "thresholds":([{"release":"14","same_release":False,"fixed_source_version":threshold}] if threshold else [])}


class SourceRemediationPlanTests(unittest.TestCase):
    def test_dedup_occurrences_and_highest_threshold(self):
        rows=[row("mount","CVE-2026-76642","2.42.3-1"),
              row("libmount1","CVE-2026-76642","2.42.3-1"),
              row("util-linux","CVE-2026-78408","2.42.4-1")]
        r=plan.build(rows,"13",{})
        g=r["groups"][0]
        self.assertEqual((g["occurrences"],g["advisory_count"]),(3,2))
        self.assertEqual(g["release_leads"]["14"]["highest_observed_threshold"],"2.42.4-1")
        self.assertTrue(g["release_leads"]["14"]["all_observed_advisories_have_threshold"])
        self.assertIsNone(r["verified_fix_count"])
        self.assertFalse(r["publication_authorized"])

    def test_partial_coverage_and_identity_unknown(self):
        rows=[row("mount","CVE-2026-76642","2.42.3-1"),
              row("util-linux","CVE-2026-78408"),
              {**row("other","CVE-2026-78409"),"assessment":"identity_or_coverage_unknown"}]
        r=plan.build(rows,"13",{})
        self.assertEqual(r["unmapped_occurrences"],1)
        self.assertEqual(r["mapped_occurrences"],2)
        self.assertFalse(r["groups"][0]["release_leads"]["14"]["all_observed_advisories_have_threshold"])

    def test_tracker_lead_is_not_fix_credit(self):
        a=row("mount","CVE-2026-76642")
        before=a["before_identity"]
        captured={("mount",a["advisory_id"],before[0],before[1],before[2]):[
            {"vendor_release":{"status":"open","nodsa":"Minor issue"},
             "newer_releases":{"sid":{"status":"resolved","fixed_version":"2.42.3-1"}}}]}
        r=plan.build([a],"13",captured,False)
        self.assertEqual(r["groups"][0]["release_leads"]["sid"]["highest_observed_threshold"],"2.42.3-1")
        self.assertTrue(any("unverified" in x for x in r["groups"][0]["advisories"][0]["evidence"]))
        self.assertIsNone(r["verified_fix_count"])
