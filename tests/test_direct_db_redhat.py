import copy
import unittest
from unittest.mock import patch
from appsecctl import redhat_db_context as rh, rpm_db_identity as rpm, direct_db_review as review
from test_direct_db_rpm import scan, ge, HASH, CVE


def fixture():
    target=scan("b","3.0.2","redhat")["Results"][0]
    a=rh.contexts(target)
    key="openssl-libs"
    raw={"db_schema":2,"db_sha256":HASH,"verdict":"evidence_only",
         "redhat_mappings":[{"kind":"repository","key":k,"present":True,"indices":[i+1]} for i,k in enumerate(rh.DEFAULT)],
         "coverage":[{"bucket":"Red Hat","source_package":key,"package_present":True,"records":1}],
         "records":[{"bucket":"Red Hat","source_package":key,"advisory_id":"RHSA-2099:1234",
                     "raw_advisory":{"Entries":[
                         {"Affected":[1],"Arches":["x86_64"],"Cves":[{"ID":CVE}],"FixedVersion":"1:3.0.10-1.el9"},
                         {"Affected":[9],"Arches":["x86_64"],"Cves":[{"ID":CVE}],"FixedVersion":"1:3.0.99-1.el9"},
                         {"Affected":[2],"Arches":["aarch64"],"Cves":[{"ID":CVE}],"FixedVersion":"1:3.0.98-1.el9"}]}}]}
    return a,raw,[key]


class RedHatContextTests(unittest.TestCase):
    def test_rhsa_expands_and_excludes_other_cpe_and_arch(self):
        a,raw,packages=fixture()
        result=rh.normalize(raw,a,a,packages)
        self.assertEqual(result["records"][0]["advisory_id"],CVE)
        self.assertEqual(result["redhat_context_review"][0]["status"],"same_cpe_context")
        entries=rpm.advisory_entries(result["records"][0]["raw_advisory"],"redhat","x86_64")
        self.assertEqual([e["FixedVersion"] for e in entries],["1:3.0.10-1.el9"])
        self.assertEqual(entries[0]["VendorIDs"],["RHSA-2099:1234"])
        before=scan("b","3.0.2","redhat")
        after=scan("c","3.0.10","redhat",False)
        with patch.object(rpm,"comparison",return_value=ge):
            result=review.assess(before,after,result,HASH)
        self.assertEqual(result["db_fixed_original_occurrences"],1)
        self.assertIsNone(result["verified_fix_count"])

    def test_all_mappings_missing_is_unresolved(self):
        a,raw,packages=fixture()
        for row in raw["redhat_mappings"]:
            row.update(present=False,indices=[])
        normalized=rh.normalize(raw,a,a,packages)
        self.assertFalse(normalized["coverage"][0]["package_present"])
        self.assertEqual(normalized["records"],[])
        self.assertEqual(normalized["redhat_context_review"][0]["status"],"unresolved_context")

    def test_partial_union_matches_scanner_but_missing_keys_remain_visible(self):
        a,raw,packages=fixture()
        raw["redhat_mappings"][1].update(present=False,indices=[])
        normalized=rh.normalize(raw,a,a,packages)
        detail=normalized["redhat_context_review"][0]
        self.assertEqual(detail["status"],"same_cpe_context")
        self.assertFalse(detail["mapping_complete"])
        self.assertEqual(detail["before_unmapped_keys"],[{"kind":"repository","key":rh.DEFAULT[1]}])
        self.assertEqual(detail["before_cpe_indices"],[1])
        self.assertTrue(normalized["coverage"][0]["package_present"])
        self.assertEqual(len(normalized["records"][0]["raw_advisory"]["Entries"]),1)

    def test_changed_unmapped_keys_block_even_if_union_same(self):
        a,raw,packages=fixture()
        raw["redhat_mappings"][1].update(present=False,indices=[])
        b=copy.deepcopy(a)
        b["openssl-libs"]["repositories"]=(rh.DEFAULT[0],)
        normalized=rh.normalize(raw,a,b,packages)
        self.assertEqual(normalized["redhat_context_review"][0]["status"],"unresolved_context")
        self.assertEqual(normalized["records"],[])

    def test_changed_context_cannot_support_fix(self):
        a,raw,packages=fixture()
        b=copy.deepcopy(a)
        b["openssl-libs"]["repositories"]=(rh.DEFAULT[0],)
        normalized=rh.normalize(raw,a,b,packages)
        self.assertEqual(normalized["records"],[])
        self.assertFalse(normalized["coverage"][0]["package_present"])

    def test_buildinfo_suffix_normalization_preserves_eus(self):
        t=scan("b","3.0.2","redhat")["Results"][0]
        t["Packages"][0]["BuildInfo"]={"Nvr":"openssl-3.0.2-1.el9","Arch":"x86_64",
             "ContentSets":["repo__9","repo__9_DOT_2"]}
        context=rh.contexts(t)["openssl-libs"]
        self.assertEqual(context["repositories"],("repo","repo__9_DOT_2"))
        self.assertEqual(context["nvrs"],("openssl-3.0.2-1.el9-x86_64",))

    def test_unrecognized_coverage_rejected(self):
        a,raw,packages=fixture()
        raw["coverage"][0]["records"]=2
        with self.assertRaises(ValueError):
            rh.normalize(raw,a,a,packages)
