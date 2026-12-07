import copy
import unittest
from appsecctl import source_worklist as w, severity_scope

ID="sha256:"+"a"*64

class WorklistTests(unittest.TestCase):
    def fixture(self):
        rows=[]
        findings=[]
        for name,source,n in (("a","src-a",2),("b","src-b",1),("c",None,1)):
            findings.extend([{"PkgName":name,"VulnerabilityID":"CVE-2024-12345","InstalledVersion":"1","Severity":"HIGH"}]*n)
            rows.append({"package":name,"advisory_id":"CVE-2024-12345","after_occurrences":n,
                         "after_reported_versions":["1"],"after_identity":["1",source,"1","amd64"] if source else None,
                         "assessment":"same_release_fix_unknown" if source else "identity_or_coverage_unknown"})
        raw={"_appsec":{"image_id":ID,"scope":severity_scope.FOCUSED},"Results":[
            {"Class":"os-pkgs","Vulnerabilities":findings},
            {"Class":"lang-pkgs","Vulnerabilities":[{"Severity":"CRITICAL"}]}]}
        contract={"source":"src-a","source_version":"1","target_image_id":ID,
                  "required_binaries":[{"package":"a","architecture":"amd64"},{"package":"sibling","architecture":"all"}]}
        contracts={"status":"partial","target_image_id":ID,"contracts":[contract],
                   "blocked":[{"source":"src-b","reason":"Mixed versions"}]}
        return raw,{"rows":rows,"after_os_occurrences":4},contracts

    def test_every_occurrence_accounted_without_fix_credit(self):
        r,d,c=self.fixture()
        out=w.build(r,d,c)
        self.assertEqual(out["raw_remaining_os_occurrences"],4)
        self.assertEqual(out["awaiting_inputs_occurrences"],2)
        self.assertEqual(out["blocked_occurrences"],1)
        self.assertEqual(out["unresolved_occurrences"],1)
        self.assertEqual(out["non_os_occurrences_outside_source_adapter"],1)
        self.assertEqual(out["entries"][0]["contract"]["required_binaries"][1]["package"],"sibling")
        self.assertFalse(out["execution_authorized"])
        self.assertIsNone(out["verified_fix_count"])

    def test_missing_or_wrong_version_row_fails(self):
        r,d,c=self.fixture()
        for mutate in (lambda x:x["rows"].pop(),lambda x:x["rows"][0].update(after_reported_versions=["2"])):
            bad=copy.deepcopy(d)
            mutate(bad)
            with self.assertRaises(ValueError):
                w.build(r,bad,c)

    def test_wrong_image_rejected(self):
        r,d,c=self.fixture()
        c["target_image_id"]="sha256:"+"b"*64
        with self.assertRaises(ValueError):
            w.build(r,d,c)
