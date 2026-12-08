import unittest
from appsecctl import source_reference_selection as s

class ReferenceSelectionTests(unittest.TestCase):
    def fixture(self):
        cves=["CVE-2026-12345","CVE-2026-23456"]
        entry={"source":"example","source_version":"1.0-1","advisories":cves,
               "contract":{"source":"example","source_version":"1.0-1","release":"13"}}
        rows=[]
        for i,cve in enumerate(cves):
            rows.append({"after_identity":["1.0-1","example","1.0-1","amd64"],
                         "after_occurrences":2,"advisory_id":cve,
                         "thresholds":[{"release":"14","same_release":False,
                                        "fixed_source_version":"1.0-"+str(i+2),
                                        "unsupported_advisory_format":False}]})
        return entry,rows

    def test_complete_newer_source_requires_opt_in(self):
        e,rows=self.fixture()
        e["reference_options"]=s.options(e,rows)
        self.assertEqual(e["reference_options"][0]["reference_version"],"1.0-3")
        with self.assertRaises(ValueError):
            s.select(e)
        self.assertEqual(s.select(e,True)["reference_suite"],"forky")
        self.assertFalse(s.select(e,True)["cross_release_binary_installation_authorized"])

    def test_incomplete_or_unsupported_threshold_does_not_select(self):
        e,rows=self.fixture()
        rows[1]["thresholds"][0]["unsupported_advisory_format"]=True
        e["reference_options"]=s.options(e,rows)
        self.assertFalse(e["reference_options"][0]["complete"])
        with self.assertRaises(ValueError):
            s.select(e,True)

    def test_same_release_preferred_and_native_version_order(self):
        e,rows=self.fixture()
        for i,row in enumerate(rows):
            row["thresholds"].append({"release":"13","same_release":True,
                                    "fixed_source_version":("1.0-10" if i else "1.0-2"),
                                    "unsupported_advisory_format":False})
        e["reference_options"]=s.options(e,rows)
        self.assertEqual(s.select(e,True)["reference_version"],"1.0-10")
        self.assertEqual(s.select(e)["reference_suite"],"trixie")
