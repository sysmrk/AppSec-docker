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

    def test_fallback_version_after_latest_rejected(self):
        plan={"mirror":"tuna","inventory":{"libtest":{"version":"1.0"}},"updates":{}}
        def catalog(rank,version,status="existing_package_upgrades_only"):
            row={"package":"libtest","installed_source":"test","source_package":"test","before":"1.0",
                 "candidate":version,"status":"signed_binary_found","security_status":"unverified",
                 "sha256":str(rank)*64,"threshold_leads":[],"original_advisory_ids":["CVE-2026-1234"],
                 "original_no_fixed_version_ids":["CVE-2026-1234"]}
            return {"status":"completed","mirror":"tuna","version_rank":rank,"candidates":[row],"simulations":{
                "test":{"status":status,"changes":{"libtest":{"before":"1.0","after":version}}}}}
        first=catalog(1,"3.0")
        second=catalog(2,"2.0")
        first["alternative_catalogs"]=[second]
        self.assertEqual([c["version_rank"] for c in t.ranked_candidates(plan,first)],[1,2])
        candidate={"candidate":"new","updated_packages":{"libtest":{"before":"1.0","after":"2.0"}}}
        accepted={"status":"selected_local_candidate"}
        rejected={"status":"rejected"}
        with patch.object(t,"enabled",return_value=True),patch.object(t.independent_scan,"enabled",return_value=True),patch.object(t.job_watch,"checkpoint"),patch.object(t,"_attempt_one",side_effect=[(None,rejected),(candidate,accepted)]) as attempt:
            result,summary=t.attempt(plan,{},first,None,["tuna"])
        self.assertIs(result,candidate)
        self.assertEqual(attempt.call_count,2)
        self.assertEqual([x["version_rank"] for x in summary["attempts"]],[1,2])
        self.assertEqual(summary["eligible_groups"],1)
        self.assertEqual(summary["eligible_version_options"],2)
        with patch.object(t,"enabled",return_value=True),patch.object(t.independent_scan,"enabled",return_value=True),patch.object(t.job_watch,"checkpoint"),patch.object(t,"_attempt_one",return_value=(candidate,accepted)) as attempt:
            _,summary=t.attempt(plan,{},first,None,["tuna"])
        self.assertEqual(attempt.call_count,1)
        self.assertEqual(summary["skipped_alternatives"],1)
        first["simulations"]["test"]["status"]="dependency_conflict"
        self.assertEqual(t.select(plan,first)["version_rank"],2)
        second["fallback_blocked_groups"]={"test":"incomplete_source_group"}
        self.assertIsNone(t.select(plan,first))

    def test_strictly_newer_backports_can_supersede_stable_pin(self):
        plan={"image_id":"sha256:"+"a"*64,"mirror":"tuna",
              "inventory":{"libtest":{"version":"1.0"},"other":{"version":"1.0"}},
              "updates":{"libtest":{"before":"1.0","after":"1.1"},
                         "other":{"before":"1.0","after":"1.1"}}}
        row={"package":"libtest","installed_source":"test","source_package":"test","before":"1.0",
             "candidate":"2.0~bpo13+1","status":"signed_binary_found","security_status":"unverified",
             "sha256":"c"*64,"threshold_leads":[],"original_advisory_ids":["CVE-2026-1234"]}
        catalog={"status":"completed","mirror":"tuna","candidates":[row],"simulations":{
            "test":{"status":"existing_package_upgrades_only","changes":{"libtest":{"before":"1.0","after":row["candidate"]}}}}}
        chosen=t.select(plan,catalog)
        self.assertIsNotNone(chosen)
        stable={"base_image_id":plan["image_id"],"updated_packages":plan["updates"],
                "package_provenance":{n:{"archive_sha256":digest*64,"binary_version":"1.1",
                    "installed_identity_verified":True} for n,digest in [("libtest","a"),("other","b")]}}
        self.assertEqual(t.cumulative_archive_pins(plan,stable,chosen),{"libtest":"c"*64,"other":"b"*64})
        self.assertEqual(t.incremental_updates(plan,chosen["updates"])["libtest"]["before"],"1.1")
        self.assertEqual(chosen["updates"]["libtest"]["before"],"1.0")
        for version in ("1.1","1.0"):
            row["candidate"]=version
            catalog["simulations"]["test"]["changes"]["libtest"]["after"]=version
            self.assertIsNone(t.select(plan,catalog))
        with self.assertRaises(ValueError):
            t.cumulative_archive_pins(plan,None,chosen)

    def test_v5_version_only_does_not_skip_reducing_alternative(self):
        plan={"mirror":"iut","mirror_priority":["iut"],"updates":{}}
        stable={"candidate":"stable","updated_packages":{}}
        newer={"candidate":"newer","updated_packages":{"a":{"before":"1","after":"3"}}}
        reducing={"candidate":"reducing","updated_packages":{"a":{"before":"1","after":"2"}}}
        groups=[{"source":"a","version_rank":1},{"source":"a","version_rank":2}]
        nofix={"status":"selected_local_version_only","trivy_net_reduction":0}
        fixed={"status":"selected_local_candidate","trivy_net_reduction":1}
        with patch.object(t,"comprehensive_v5",return_value=True),patch.object(t.independent_scan,"enabled",return_value=True),patch.object(t,"ranked_candidates",return_value=groups),patch.object(t.job_watch,"checkpoint"),patch.object(t,"cleanup") as cleanup,patch.object(t,"_attempt_one",side_effect=[(newer,nofix),(reducing,fixed)]) as attempt:
            candidate,result=t._attempt(plan,{}, {},stable,["iut"])
        self.assertIs(candidate,reducing)
        self.assertIs(attempt.call_args_list[1].args[2],stable)
        self.assertEqual(attempt.call_args_list[1].args[0]["updates"],{})
        cleanup.assert_called_once_with(newer)
        self.assertEqual(result["version_only_groups"],[])
        self.assertEqual(result["attempts"][0]["retention_decision"],"discarded_for_reducing_alternative")
        self.assertEqual(result["accepted_groups"],["a"])

    def test_v5_preserves_newest_version_only_when_all_alternatives_fail(self):
        plan={"mirror":"iut","mirror_priority":["iut"],"updates":{}}
        stable={"candidate":"stable","updated_packages":{}}
        newer={"candidate":"newer","updated_packages":{"a":{"before":"1","after":"3"}}}
        lower={"candidate":"lower","updated_packages":{"a":{"before":"1","after":"2"}}}
        groups=[{"source":"a","version_rank":1},{"source":"a","version_rank":2},{"source":"a","version_rank":3},{"source":"b"}]
        nofix={"status":"selected_local_version_only","trivy_net_reduction":0}
        reject={"status":"rejected"}
        with patch.object(t,"comprehensive_v5",return_value=True),patch.object(t.independent_scan,"enabled",return_value=True),patch.object(t,"ranked_candidates",return_value=groups),patch.object(t.job_watch,"checkpoint"),patch.object(t,"cleanup") as cleanup,patch.object(t,"_attempt_one",side_effect=[(newer,nofix),(lower,nofix),(stable,reject),(newer,reject)]) as attempt:
            candidate,result=t._attempt(plan,{}, {},stable,["iut"])
        self.assertIs(candidate,newer)
        self.assertIs(attempt.call_args_list[2].args[2],stable)
        self.assertIs(attempt.call_args_list[3].args[2],newer)
        cleanup.assert_called_once_with(lower)
        self.assertEqual(result["version_only_groups"],["a"])
        self.assertEqual(result["attempts"][0]["retention_decision"],"retained_version_only_no_reducing_alternative")

    def test_v5_cancellation_cleans_provisional_only(self):
        from appsecctl.workflow_control import StopRequested
        plan={"mirror":"iut","updates":{}}
        stable={"candidate":"stable","updated_packages":{}}
        newer={"candidate":"newer","updated_packages":{}}
        groups=[{"source":"a"},{"source":"a"}]
        with patch.object(t,"comprehensive_v5",return_value=True),patch.object(t.independent_scan,"enabled",return_value=True),patch.object(t,"ranked_candidates",return_value=groups),patch.object(t.job_watch,"checkpoint",side_effect=[None,StopRequested("stopped")]),patch.object(t,"cleanup") as cleanup,patch.object(t,"_attempt_one",return_value=(newer,{"status":"selected_local_version_only","trivy_net_reduction":0})):
            with self.assertRaises(StopRequested):
                t._attempt(plan,{}, {},stable,["iut"])
        cleanup.assert_called_once_with(newer)
