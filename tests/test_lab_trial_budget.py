import unittest
from unittest.mock import patch
from appsecctl import backport_trial as t


class LabTrialTests(unittest.TestCase):
    def test_budget(self):
        for value in ("1","4","12","24"):
            with patch.dict("os.environ",{"APPSEC_V4_BACKPORT_MAX_TRIALS":value}):
                self.assertEqual(t.trial_limit(),int(value))
        for value in ("0","25","-1","bad",""):
            with patch.dict("os.environ",{"APPSEC_V4_BACKPORT_MAX_TRIALS":value}):
                with self.assertRaises(ValueError):
                    t.trial_limit()
        groups=[{"source":str(i)} for i in range(10)]
        stable={"candidate":"stable"}
        with patch.dict("os.environ",{"APPSEC_V4_BACKPORT_MAX_TRIALS":"8"}),patch.object(t,"enabled",return_value=True),patch.object(t.independent_scan,"enabled",return_value=True),patch.object(t,"ranked_candidates",return_value=groups),patch.object(t.job_watch,"checkpoint"),patch.object(t,"_attempt_one",return_value=(stable,{"status":"rejected"})) as attempt:
            result,summary=t.attempt({"mirror":"tuna","updates":{}},{},{},stable,["tuna"])
        self.assertIs(result,stable)
        self.assertEqual(attempt.call_count,8)
        self.assertEqual(summary["trial_limit"],8)
        self.assertEqual(summary["unattempted_group_count"],2)

    def test_optional_upstream_feed_only_in_local_lab(self):
        plan={"mirror":"tuna","inventory":{"curl":{"version":"1.0"}},"updates":{}}
        row={"package":"curl","installed_source":"curl","source_package":"curl","before":"1.0",
             "candidate":"2.0","status":"signed_binary_found","security_status":"unverified",
             "sha256":"a"*64,"original_advisory_ids":["CVE-2026-1234"],"threshold_leads":[]}
        catalog={"status":"completed","mirror":"tuna","candidates":[row],"simulations":{
            "curl":{"status":"existing_package_upgrades_only","changes":{"curl":{"before":"1.0","after":"2.0"}}}}}
        with patch.object(t,"version_only_enabled",return_value=False):
            self.assertIsNone(t.select(plan,catalog))
        with patch.object(t,"version_only_enabled",return_value=True):
            self.assertEqual(t.select(plan,catalog)["upstream_review_status"],"unavailable")
            catalog["curl_upstream_review"]={"status":"completed","new_exposure_ids":["CVE-2026-1235"]}
            self.assertIsNone(t.select(plan,catalog))
            catalog["curl_upstream_review"]["new_exposure_ids"]=[]
            row["security_status"]="UPSTREAM_REGRESSION_LEAD"
            self.assertIsNone(t.select(plan,catalog))
