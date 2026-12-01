import unittest
from unittest.mock import patch
from appsecctl import dependency_trial as d, backport_trial as t


class DependencyTrialTests(unittest.TestCase):
    def fixture(self):
        plan={"mirror":"tuna","inventory":{"libtest":{"version":"1.0"}},"updates":{}}
        changes={"libtest":{"before":"1.0","after":"2.0"},"libdep":{"before":None,"after":"1.0"}}
        rows=[{"package":n,**u,"archive_metadata":{"architecture":"amd64","sha256":h*64,"size":100}}
              for (n,u),h in zip(changes.items(),("a","b"))]
        sim={"status":"dependency_additions_not_authorized","changes":changes,"removals":0,"additions":1,
             "closure_review":{"status":"exact_closure_review_ready","changes":rows,"blockers":[]}}
        candidate={"package":"libtest","installed_source":"test","source_package":"test","before":"1.0",
                   "candidate":"2.0","status":"signed_binary_found","security_status":"unverified",
                   "sha256":"a"*64,"original_advisory_ids":["CVE-2026-1234"],"threshold_leads":[]}
        catalog={"status":"completed","mirror":"tuna","candidates":[candidate],"simulations":{"test":sim}}
        return plan,catalog

    def test_exact_closure_default_deny_and_opt_in(self):
        plan,catalog=self.fixture()
        with patch.object(d,"enabled",return_value=False):
            self.assertIsNone(t.select(plan,catalog))
        with patch.object(d,"enabled",return_value=True):
            selected=t.select(plan,catalog)
            self.assertEqual(selected["updates"]["libdep"],{"before":None,"after":"1.0"})
            self.assertEqual(selected["archive_hashes"],{"libtest":"a"*64,"libdep":"b"*64})
            self.assertEqual(t.cumulative_archive_pins(plan,None,selected),selected["archive_hashes"])
            sim=catalog["simulations"]["test"]
            sim["closure_review"]["changes"][1]["archive_metadata"]["sha256"]="invalid"
            self.assertIsNone(t.select(plan,catalog))

    def test_exact_inventory_delta(self):
        before=[("os-pkgs","debian","test",("libtest",))]
        after=[("os-pkgs","debian","test",("libdep","libtest"))]
        self.assertTrue(d.inventory_matches(before,after,["libdep"]))
        self.assertFalse(d.inventory_matches(before,after,["other"]))
        self.assertFalse(d.inventory_matches(before,after,[]))
        self.assertFalse(d.inventory_matches(before,[("os-pkgs","debian","test",("libdep",))],["libdep"]))
        self.assertTrue(d.independent_inventory_matches({"deb":1},{"deb":2},["libdep"]))
        self.assertFalse(d.independent_inventory_matches({"deb":1},{"deb":2,"python":1},["libdep"]))

    def test_exact_script_opt_in_only(self):
        default=t.archive_script("trixie")
        enabled=t.archive_script("trixie",allow_additions=True)
        self.assertIn("0 newly installed",default)
        self.assertIn("[0-9]+ newly installed",enabled)
        self.assertIn('if old=$(dpkg-query',enabled)
        self.assertIn('v=$i;',enabled)
        self.assertIn('apt-get -s -t "$suite-backports" --no-remove',enabled)
        self.assertIn("cmp",enabled)
        self.assertNotIn("sid main",enabled)
