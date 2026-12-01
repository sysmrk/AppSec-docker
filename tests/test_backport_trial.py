import unittest
from unittest.mock import patch
from appsecctl import backport_trial as t

class TrialTests(unittest.TestCase):
    def test_select_and_reject(self):
        p={"mirror":"tuna","inventory":{"libtest":{"version":"1.0"}},"updates":{}}
        row={"package":"libtest","installed_source":"test","source_package":"test","before":"1.0","candidate":"2.0~bpo13+1","status":"signed_binary_found","security_status":"unverified","sha256":"a"*64,"threshold_leads":[{"id":"CVE-test"}],"original_advisory_ids":["CVE-test"],"original_no_fixed_version_ids":["CVE-test"]}
        c={"status":"completed","mirror":"tuna","vendor_snapshot_sha256":"b"*64,"candidates":[row],"simulations":{"test":{"status":"existing_package_upgrades_only","changes":{"libtest":{"before":"1.0","after":"2.0~bpo13+1"}}}}}
        self.assertEqual(t.select(p,c)["source"],"test")
        row["security_status"]="UPSTREAM_REGRESSION_LEAD"
        self.assertIsNone(t.select(p,c))
        row["security_status"]="unverified"
        c["simulations"]["test"]["status"]="dependency_additions_not_authorized"
        self.assertIsNone(t.select(p,c))
    def test_exact_script(self):
        s=t.archive_script("trixie")
        self.assertIn("apt-get -s --no-remove",s)
        self.assertIn("cmp",s)
        self.assertIn("apt-get download",s)
        with self.assertRaises(ValueError):
            t.archive_script("sid")

    def test_fallback_is_bounded_and_stops_at_accepted_candidate(self):
        plan={"mirror":"tuna"}
        stable={"candidate":"stable"}
        selected={"candidate":"new"}
        groups=[{"source":str(i)} for i in range(6)]
        rejected={"status":"rejected","source":"0","blockers":["no_incremental_reduction"]}
        accepted={"status":"selected_local_candidate","source":"1"}
        with patch.object(t,"enabled",return_value=True),patch.object(t.independent_scan,"enabled",return_value=True),patch.object(t,"ranked_candidates",return_value=groups),patch.object(t.job_watch,"checkpoint"),patch.object(t,"_attempt_one",side_effect=[(stable,rejected),(selected,accepted)]) as attempt:
            candidate,result=t.attempt(plan,{}, {},stable,["tuna"])
        self.assertIs(candidate,selected)
        self.assertEqual(attempt.call_count,2)
        self.assertEqual(len(result["attempts"]),2)
        with patch.object(t,"enabled",return_value=True),patch.object(t.independent_scan,"enabled",return_value=True),patch.object(t,"ranked_candidates",return_value=groups),patch.object(t.job_watch,"checkpoint"),patch.object(t,"_attempt_one",return_value=(stable,rejected)) as attempt:
            candidate,result=t.attempt(plan,{}, {},stable,["tuna"])
        self.assertIs(candidate,stable)
        self.assertEqual(attempt.call_count,t.MAX_TRIALS)
        self.assertEqual(result["eligible_groups"],6)

    def test_trial_does_not_require_fixed_version_or_tracker(self):
        plan={"mirror":"tuna","inventory":{"libtest":{"version":"1.0"}},"updates":{}}
        row={"package":"libtest","installed_source":"test","source_package":"test","before":"1.0",
             "candidate":"2.0~bpo13+1","status":"signed_binary_found","security_status":"unverified",
             "sha256":"a"*64,"threshold_leads":[],"original_advisory_ids":["CVE-2026-1234"],
             "original_no_fixed_version_ids":["CVE-2026-1234"]}
        catalog={"status":"completed","mirror":"tuna","candidates":[row],"simulations":{
            "test":{"status":"existing_package_upgrades_only","changes":{"libtest":{"before":"1.0","after":"2.0~bpo13+1"}}}}}
        selected=t.select(plan,catalog)
        self.assertEqual(selected["source"],"test")
        self.assertEqual(selected["unique_advisory_leads"],0)
        self.assertEqual(selected["original_no_fixed_version_ids"],["CVE-2026-1234"])
        row["original_advisory_ids"]=[]
        self.assertIsNone(t.select(plan,catalog))
