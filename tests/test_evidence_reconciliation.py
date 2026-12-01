import unittest
from appsecctl import evidence_reconciliation as r, consolidated_report as report


def scan(char, packages, findings):
    image="sha256:"+char*64
    raw={"ArtifactType":"container_image","Metadata":{"ImageID":image,"OS":{"Family":"debian","Name":"13.8"}},
         "_appsec":{"verified":True,"image_id":image,"scope":"os,library; all fix statuses"},
         "Results":[{"Class":"os-pkgs","Type":"debian","Target":"test","Packages":[
             {"Name":name,"Version":ver,"SrcName":src,"SrcVersion":ver,"Arch":"amd64"} for name,src,ver in packages],
             "Vulnerabilities":[{"PkgName":name,"InstalledVersion":ver,"VulnerabilityID":vid} for name,ver,vid in findings]}]}
    return {"status":"success","raw_report":raw}


class EvidenceTests(unittest.TestCase):
    def test_newer_release_threshold_remains_unverified(self):
        cve="CVE-2026-1234"
        a=scan("a",[("libtest","test","1.0")],[("libtest","1.0",cve)])
        b=scan("b",[("libtest","test","2.1~bpo13+1")],[("libtest","2.1~bpo13+1",cve)])
        a["raw_report"]["_appsec"]["fix_discovery"]={"status":"completed","snapshot_sha256":"c"*64,"findings":[
            {"scanner":"trivy","package":"libtest","id":cve,"installed_binary_version":"1.0","source_package":"test",
             "installed_source_version":"1.0","vendor_release":{"status":"open"},
             "newer_releases":{"sid":{"status":"resolved","fixed_version":"2.0"}}}]}
        result=r.reconcile(a,b,{})
        row=result["rows"][0]
        self.assertEqual(row["assessment"],"NEWER_RELEASE_THRESHOLD_MET_ORIGIN_UNVERIFIED")
        self.assertTrue(row["thresholds"][0]["threshold_met"])
        self.assertFalse(row["verified_fixed"])
        self.assertIsNone(result["verified_fix_count"])
        self.assertFalse(result["publication_authorized"])
        b["raw_report"]["_appsec"]["evidence_reconciliation"]=result
        self.assertIn("NEWER_RELEASE_THRESHOLD_MET_ORIGIN_UNVERIFIED",report.evidence_reconciliation_section(b,True))

    def test_sibling_migration_and_new_occurrence(self):
        cve="CVE-2026-1234"
        a=scan("a",[("libtest","test","1.0")],[("libtest","1.0",cve)])
        b=scan("b",[("libtest","test","2.0"),("libextra","test","2.0")],[("libextra","2.0",cve)])
        result=r.reconcile(a,b,{})
        rows={x["package"]:x for x in result["rows"]}
        self.assertEqual(rows["libtest"]["assessment"],"ADVISORY_STILL_REPORTED_ON_SOURCE_SIBLING")
        self.assertEqual(rows["libextra"]["assessment"],"NEW_BINARY_FINDING_EXISTING_ADVISORY")
        b=scan("b",[("libtest","other","2.0")],[])
        self.assertEqual(r.reconcile(a,b,{})["rows"][0]["assessment"],"SOURCE_OR_ARCHITECTURE_CHANGED_REVIEW")

    def test_archive_identity_is_bound_to_candidate_image(self):
        cve="CVE-2026-1234"
        a=scan("a",[("libtest","test","1.0")],[("libtest","1.0",cve)])
        b=scan("b",[("libtest","test","2.0")],[])
        execution={"native_candidate":{"candidate_image_id":"sha256:"+"b"*64,"package_provenance":{
            "libtest":{"architecture":"amd64","binary_version":"2.0","source_package":"test",
                       "source_version":"2.0","installed_identity_verified":True,"archive_sha256":"d"*64}}}}
        row=r.reconcile(a,b,execution)["rows"][0]
        self.assertTrue(row["installed_archive_identity_verified"])
        self.assertEqual(row["assessment"],"NO_LONGER_REPORTED_NOT_VERIFIED_FIXED")
        execution["native_candidate"]["candidate_image_id"]="sha256:"+"a"*64
        self.assertFalse(r.reconcile(a,b,execution)["rows"][0]["installed_archive_identity_verified"])
