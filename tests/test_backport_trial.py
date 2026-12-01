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

    def test_fallback_accumulates_accepted_candidates_and_is_bounded(self):
        plan={"mirror":"tuna","updates":{}}
        stable={"candidate":"stable"}
        first={"candidate":"first","updated_packages":{"a":{"before":"1","after":"2"}}}
        second={"candidate":"second","updated_packages":{"a":{"before":"1","after":"2"},"b":{"before":"1","after":"2"}}}
        groups=[{"source":str(i)} for i in range(6)]
        rejected={"status":"rejected","blockers":["no_incremental_reduction"]}
        accepted={"status":"selected_local_candidate"}
        with patch.object(t,"enabled",return_value=True),patch.object(t.independent_scan,"enabled",return_value=True),patch.object(t,"ranked_candidates",return_value=groups),patch.object(t.job_watch,"checkpoint"),patch.object(t,"cleanup") as cleanup,patch.object(t,"_attempt_one",side_effect=[(first,accepted),(first,rejected),(second,accepted),(second,rejected)]) as attempt:
            candidate,result=t.attempt(plan,{}, {},stable,["tuna"])
        self.assertIs(candidate,second)
        self.assertEqual(attempt.call_count,t.MAX_TRIALS)
        self.assertEqual(len(result["attempts"]),4)
        self.assertEqual(result["accepted_groups"],["0","2"])
        self.assertEqual(result["unattempted_group_count"],2)
        self.assertIs(attempt.call_args_list[1].args[2],first)
        self.assertEqual(attempt.call_args_list[2].args[0]["updates"],first["updated_packages"])
        self.assertIs(attempt.call_args_list[3].args[2],second)
        cleanup.assert_called_once_with(first)
        self.assertEqual(plan["updates"],{})
        with patch.object(t,"enabled",return_value=True),patch.object(t.independent_scan,"enabled",return_value=True),patch.object(t,"ranked_candidates",return_value=groups),patch.object(t.job_watch,"checkpoint"),patch.object(t,"_attempt_one",return_value=(stable,rejected)) as attempt:
            candidate,result=t.attempt(plan,{}, {},stable,["tuna"])
        self.assertIs(candidate,stable)
        self.assertEqual(attempt.call_count,t.MAX_TRIALS)
        self.assertEqual(result["eligible_groups"],6)

    def test_cancellation_releases_only_owned_intermediate(self):
        from appsecctl.workflow_control import StopRequested
        plan={"mirror":"tuna","updates":{}}
        stable={"candidate":"stable"}
        first={"candidate":"first","updated_packages":{}}
        groups=[{"source":"a"},{"source":"b"}]
        with patch.object(t,"enabled",return_value=True),patch.object(t.independent_scan,"enabled",return_value=True),patch.object(t,"ranked_candidates",return_value=groups),patch.object(t.job_watch,"checkpoint",side_effect=[None,StopRequested("stopped")]),patch.object(t,"cleanup") as cleanup,patch.object(t,"_attempt_one",return_value=(first,{"status":"selected_local_candidate"})):
            with self.assertRaises(StopRequested):
                t.attempt(plan,{}, {},stable,["tuna"])
        cleanup.assert_called_once_with(first)

    def test_all_accepted_archives_remain_pinned(self):
        plan={"image_id":"sha256:"+"a"*64,"updates":{"a":{"before":"1","after":"2"}}}
        chosen={"updates":{"b":{"before":"1","after":"2"}},"archive_hashes":{"b":"b"*64}}
        stable={"base_image_id":plan["image_id"],"updated_packages":plan["updates"],
                "package_provenance":{"a":{"archive_sha256":"a"*64,"binary_version":"2","installed_identity_verified":True}}}
        self.assertEqual(t.cumulative_archive_pins(plan,stable,chosen),{"a":"a"*64,"b":"b"*64})
        stable["package_provenance"]["a"]["installed_identity_verified"]=False
        with self.assertRaises(ValueError):
            t.cumulative_archive_pins(plan,stable,chosen)
        with self.assertRaises(ValueError):
            t.cumulative_archive_pins(plan,None,chosen)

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
