import unittest
from unittest.mock import patch
from appsecctl import direct_db_review as r, alpine_db_identity as apk, severity_scope

HASH="a"*64
CVE="CVE-2099-1111"

def scan(ch, version, findings=True):
    image="sha256:"+ch*64
    return {"ArtifactType":"container_image","Metadata":{"ImageID":image,"OS":{"Family":"alpine","Name":"3.23.0"}},
            "_appsec":{"verified":True,"image_id":image,"scope":severity_scope.FOCUSED},
            "Results":[{"Class":"os-pkgs","Type":"alpine","Target":"alpine test",
                "Packages":[{"Name":"libssl3","Version":version,"SrcName":"openssl","SrcVersion":version,"Arch":"x86_64"}],
                "Vulnerabilities":[{"PkgName":"libssl3","InstalledVersion":version,"Severity":"HIGH","VulnerabilityID":CVE}] if findings else []}]}

def lookup(fixed):
    return {"db_schema":2,"db_sha256":HASH,"verdict":"evidence_only",
            "coverage":[{"bucket":"Alpine 3.23","source_package":"openssl","records":1,"package_present":True}],
            "records":[{"bucket":"Alpine 3.23","source_package":"openssl","advisory_id":CVE,"raw_advisory":{"FixedVersion":fixed}}]}

class AlpineDBTests(unittest.TestCase):
    def test_native_batch_ordering(self):
        with patch.object(apk.apt,"container",return_value=">\n<\n") as run:
            ge=apk.comparison("sha256:"+"a"*64,[("3.0.1-r2","3.0.1-r10"),("3.0.1-r10","3.0.1-r2")])
            # Sorted pairs order r10 then r2; mock order must reflect that.
            self.assertTrue(ge("3.0.1-r10","3.0.1-r2"))
            self.assertFalse(ge("3.0.1-r2","3.0.1-r10"))
            self.assertEqual(run.call_args.args[2],["3.0.1-r10","3.0.1-r2","3.0.1-r2","3.0.1-r10"])
            with self.assertRaises(ValueError):
                ge("1","2")

    def test_native_order_not_lexicographic(self):
        a,b=scan("b","3.0.1-r2"),scan("c","3.0.1-r10",False)
        def comparator(image,pairs):
            self.assertEqual(image,b["_appsec"]["image_id"])
            self.assertIn(("3.0.1-r2","3.0.1-r10"),pairs)
            return lambda x,y: int(x.rsplit("-r",1)[1])>=int(y.rsplit("-r",1)[1])
        with patch.object(apk,"comparison",side_effect=comparator),patch.object(r.vendor,"ge",side_effect=AssertionError("dpkg must not be used")):
            data=r.assess(a,b,lookup("3.0.1-r10"),HASH)
        self.assertEqual(data["db_fixed_original_occurrences"],1)
        self.assertEqual(data["after_os_occurrences"],0)
        self.assertIsNone(data["verified_fix_count"])
        self.assertEqual(r.lookup_packages(a,b),["openssl"])

    def test_origin_identity_must_match(self):
        a=scan("b","3.0.1-r2")
        with patch.object(apk,"native_inventory",return_value={"libssl3":{("3.0.1-r2","different","3.0.1-r2","x86_64")}}):
            with self.assertRaises(ValueError):
                r.verify_inventory(a)

    def test_repository_stream_restrictions(self):
        apk.repositories("https://dl-cdn.alpinelinux.org/alpine/v3.23/main\nhttps://dl-cdn.alpinelinux.org/alpine/v3.23/community","3.23")
        for line in ("https://dl-cdn.alpinelinux.org/alpine/edge/main","https://example.com/v3.22/main",
                     "@testing https://example.com/v3.23/main","/local",""):
            with self.assertRaises(ValueError):
                apk.repositories(line,"3.23")

    def test_other_distribution_rejected(self):
        a,b=scan("b","3.0.1-r2"),scan("c","3.0.1-r10")
        data=lookup("3.0.1-r10")
        data["records"][0]["bucket"]="Ubuntu 24.04"
        with self.assertRaises(ValueError):
            r.assess(a,b,data,HASH)

    def test_virtual_groups_reconcile_without_fabricating_origin(self):
        a=scan("b","3.0.1-r2")
        target=a["Results"][0]
        target["Packages"].append({"Name":".python-rundeps","Version":"20261208.123456",
                                   "Arch":"noarch","SrcVersion":"20261208.123456"})
        output=("libssl3\t3.0.1-r2\topenssl\tx86_64\t0\n"
                ".python-rundeps\t20261208.123456\t\tnoarch\t1\n"
                "@@REPOSITORIES\nhttps://dl-cdn.alpinelinux.org/alpine/v3.23/main\n")
        with patch.object(apk.apt,"container",return_value=output):
            self.assertEqual(r.verify_inventory(a)["package_identities"],2)
        self.assertEqual(r.lookup_packages(a,a),["openssl"])
        self.assertIsNone(r.identity(apk.package_index(target),".python-rundeps",family="alpine"))
        with patch.object(apk.apt,"container",return_value=output.replace("noarch\t1","noarch\t0")):
            with self.assertRaises(ValueError):
                r.verify_inventory(a)
