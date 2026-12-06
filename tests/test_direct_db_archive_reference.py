import unittest
from unittest.mock import patch
from appsecctl import archive_reference as ref


class ArchiveReferenceTests(unittest.TestCase):
    def test_same_suite_only_and_debian_order(self):
        data={"package":"curl","versions":[
            {"area":"main","suites":["trixie-backports"],"version":"8.23.0-2~bpo13+1"},
            {"area":"main","suites":["sid"],"version":"99.0-1"}]}
        r=ref.compare("curl","8.21.0-2~bpo13+1","13",data)
        self.assertEqual(r["status"],"newer_source_listed")
        self.assertEqual(r["newest_by_suite"],{"trixie-backports":"8.23.0-2~bpo13+1"})
        self.assertEqual(ref.compare("curl","8.23.0-2~bpo13+1","13",data)["status"],"no_newer_source_observed")
        self.assertEqual(ref.compare("curl","8.21.0-2~bpo13+1","12",data)["status"],"suite_coverage_unavailable")

    def test_wrong_source(self):
        with self.assertRaises(ValueError):
            ref.compare("curl","8.21.0-2","13",{"package":"other","versions":[]})

    @patch.dict("os.environ",{"APPSEC_V5_ARCHIVE_REFERENCE":"true"})
    @patch.object(ref.job_watch,"checkpoint")
    @patch.object(ref,"reference")
    def test_bounded_and_no_fix_credit(self, fetch, checkpoint):
        fetch.side_effect=ValueError("offline")
        rows=[{"after_identity":["1.0",s,"1.0","amd64"],"after_occurrences":i+1}
              for i,s in enumerate(["aa","bb","cc","dd","ee"])]
        result=ref.review(rows,"13")
        self.assertEqual(fetch.call_count,4)
        self.assertEqual(result["unselected_sources"],1)
        self.assertEqual(result["rows"][0]["source"],"ee")
        self.assertEqual(result["status"],"partial_or_unavailable")
        self.assertIsNone(result["verified_fix_count"])
        self.assertFalse(result["publication_authorized"])
