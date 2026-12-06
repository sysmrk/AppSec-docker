import unittest
from appsecctl import direct_db_review as r, severity_scope, vendor_verification

HASH="a"*64
CVE="CVE-2099-1111"


def scan(digit, version, source_version, findings=True):
    image="sha256:"+digit*64
    return {"ArtifactType":"container_image","Metadata":{"ImageID":image,"OS":{"Family":"ubuntu","Name":"24.04.1"}},
            "_appsec":{"verified":True,"image_id":image,"scope":severity_scope.FOCUSED},
            "Results":[{"Class":"os-pkgs","Type":"ubuntu","Target":"test (ubuntu 24.04)",
                        "Packages":[{"Name":"libssl3t64","Version":version,"SrcName":"openssl","SrcVersion":source_version,"Arch":"amd64"}],
                        "Vulnerabilities":[{"PkgName":"libssl3t64","InstalledVersion":version,"VulnerabilityID":CVE,"Severity":"HIGH"}] if findings else []}]}


def lookup(fixed="",extra=None):
    return {"db_schema":2,"db_sha256":HASH,"verdict":"evidence_only",
            "records":[{"bucket":"Ubuntu 24.04","source_package":"openssl","advisory_id":CVE,
                        "raw_advisory":{"FixedVersion":fixed,**(extra or {})}},
                       {"bucket":"Ubuntu 26.04","source_package":"openssl","advisory_id":CVE,"raw_advisory":{"FixedVersion":"3.0.1"}}],
            "coverage":[{"bucket":"Ubuntu 24.04","source_package":"openssl","package_present":True,"records":1}]}


class UbuntuDirectDBTests(unittest.TestCase):
    def setUp(self):
        self.a=scan("b","3.0.2-0ubuntu1","3.0.2-0ubuntu1")
        self.b=scan("c","3.0.2-0ubuntu2","3.0.2-0ubuntu2",False)

    def test_same_release_source_version_threshold_crossed(self):
        result=r.assess(self.a,self.b,lookup("3.0.2-0ubuntu2"),HASH)
        self.assertEqual(result["os_family"],"ubuntu")
        self.assertEqual(result["os_release"],"24.04")
        self.assertEqual(result["db_fixed_original_occurrences"],1)
        self.assertEqual(result["after_os_occurrences"],0)
        self.assertFalse(result["rows"][0]["verified_fixed"])
        self.assertIsNone(result["verified_fix_count"])
        self.assertEqual(r.lookup_packages(self.a,self.b),["openssl"])

    def test_no_fix_or_unsupported_format_is_not_fixed(self):
        for fixed,extra in (("",None),("3.0.1",{"Entries":[{"FixedVersion":"3.0.9"}]}),("3.0.1",{"Arches":["arm64"]})):
            result=r.assess(self.a,self.b,lookup(fixed,extra),HASH)
            self.assertEqual(result["db_fixed_original_occurrences"],0)
        result=r.assess(self.a,self.b,lookup("",{"Entries":[{"FixedVersion":"3.0.9"}]}),HASH)
        self.assertEqual(result["db_unknown_original_occurrences"],1)

    def test_ubuntu_does_not_consume_debian_or_esm_bucket(self):
        for bucket in ("Debian 13","Ubuntu 24.04-ESM"):
            data=lookup("3.0.2-0ubuntu2")
            data["records"][0]["bucket"]=bucket
            with self.assertRaises(ValueError):
                r.assess(self.a,self.b,data,HASH)

    def test_no_esm_or_unsupported_ubuntu_release(self):
        for name in ("24.04-ESM","22.04","26.04"):
            self.a["Metadata"]["OS"]["Name"]=name
            with self.assertRaises(ValueError):
                r.target(self.a)

    def test_ubuntu_vendor_status_remains_separate(self):
        self.b["Results"][0]["Vulnerabilities"]=[dict(v) for v in self.a["Results"][0]["Vulnerabilities"]]
        self.b["Results"][0]["Vulnerabilities"][0]["InstalledVersion"]="3.0.2-0ubuntu2"
        result=r.assess(self.a,self.b,lookup(),HASH)
        result["status"]="observed"
        result=vendor_verification.attach(result,self.a,{})
        self.assertEqual(result["vendor_verification"]["status"],"unavailable")
        self.assertEqual(result["residual_review"]["remaining_occurrences"],1)
        self.assertEqual(result["after_os_occurrences"],1)
