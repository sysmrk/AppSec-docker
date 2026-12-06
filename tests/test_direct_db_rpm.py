import unittest
from unittest.mock import patch
from appsecctl import direct_db_review as r, rpm_db_identity as rpm, severity_scope

HASH="a"*64
CVE="CVE-2099-1111"

def scan(ch,version,family="alma",findings=True):
    iid="sha256:"+ch*64
    return {"ArtifactType":"container_image","Metadata":{"ImageID":iid,"OS":{"Family":family,"Name":"9.3"}},
            "_appsec":{"verified":True,"image_id":iid,"scope":severity_scope.FOCUSED},
            "Results":[{"Class":"os-pkgs","Type":family,"Target":"rpm test",
                "Packages":[{"Name":"openssl-libs","Epoch":1,"Version":version,"Release":"1.el9","Arch":"x86_64"}],
                "Vulnerabilities":[{"PkgName":"openssl-libs","InstalledVersion":"1:"+version+"-1.el9","Severity":"HIGH","VulnerabilityID":CVE}] if findings else []}]}

def db(family,raw):
    return {"db_schema":2,"db_sha256":HASH,"verdict":"evidence_only",
            "coverage":[{"bucket":family+" 9","source_package":"openssl-libs","records":1,"package_present":True}],
            "records":[{"bucket":family+" 9","source_package":"openssl-libs","advisory_id":CVE,"raw_advisory":raw}]}

def ge(a,b):
    def value(s):
        e,v,r=rpm.split(s)
        return int(e),tuple(map(int,v.split("."))),r
    return value(a)>=value(b)

class RPMDirectDBTests(unittest.TestCase):
    def test_alma_uses_binary_evr_and_native_comparator(self):
        a,b=scan("b","3.0.2"),scan("c","3.0.10",findings=False)
        with patch.object(rpm,"comparison",return_value=ge),patch.object(r.vendor,"ge",side_effect=AssertionError("dpkg forbidden")):
            result=r.assess(a,b,db("alma",{"FixedVersion":"1:3.0.10-1.el9"}),HASH)
        self.assertEqual(result["advisory_package_kind"],"binary_module_evr")
        self.assertEqual(result["db_fixed_original_occurrences"],1)
        self.assertIsNone(result["verified_fix_count"])
        self.assertEqual(r.lookup_packages(a,b),["openssl-libs"])

    def test_rocky_architecture_threshold(self):
        a,b=scan("b","3.0.2","rocky"),scan("c","3.0.10","rocky",False)
        entries={"Entries":[{"Arches":["x86_64"],"FixedVersion":"1:3.0.10-1.el9"},
                           {"Arches":["aarch64"],"FixedVersion":"1:3.0.99-1.el9"}]}
        with patch.object(rpm,"comparison",return_value=ge):
            result=r.assess(a,b,db("rocky",entries),HASH)
            self.assertEqual(result["db_fixed_original_occurrences"],1)
            entries["Entries"].pop(0)
            result=r.assess(a,b,db("rocky",entries),HASH)
            self.assertEqual(result["db_fixed_original_occurrences"],0)
            self.assertEqual(result["db_unknown_original_occurrences"],1)

    def test_module_namespace_and_missing_module_label(self):
        self.assertEqual(rpm.key("npm","nodejs:20:123:abc","1.module_el9"),"nodejs:20::npm")
        with self.assertRaises(ValueError):
            rpm.key("npm","","1.module_el9")

    def test_native_inventory_module_must_match(self):
        a=scan("b","3.0.2")
        with patch.object(rpm,"native_inventory",return_value={"openssl-libs":{("1:3.0.2-1.el9","wrong","1:3.0.2-1.el9","x86_64")}}):
            with self.assertRaises(ValueError):
                r.verify_inventory(a)

    def test_epoch_in_native_comparison(self):
        with patch.object(rpm.apt,"container",return_value=">\n") as run:
            comparator=rpm.comparison("image",[("1:3.0.1-1.el9","3.0.99-1.el9")])
            self.assertTrue(comparator("1:3.0.1-1.el9","3.0.99-1.el9"))
            self.assertEqual(run.call_args.args[2][1:],["1","3.0.1","1.el9","0","3.0.99","1.el9"])

    def test_rpm_family_isolation(self):
        a,b=scan("b","3.0.2"),scan("c","3.0.10",findings=False)
        with self.assertRaises(ValueError):
            r.assess(a,b,db("rocky",{"FixedVersion":"1:3.0.10-1.el9"}),HASH)


    def test_oracle_architecture_and_flavor_are_both_required(self):
        raw={"FixedVersion":"1:3.0.99-1.el9","Entries":[
            {"Arches":["x86_64"],"FixedVersion":"1:3.0.10-1.el9"},
            {"Arches":["x86_64"],"FixedVersion":"1:3.0.99-1.el9_fips"},
            {"Arches":["x86_64"],"FixedVersion":"1:3.0.98-1.el9.ksplice1"},
            {"Arches":["aarch64"],"FixedVersion":"1:3.0.97-1.el9"}]}
        self.assertEqual(rpm.advisory_entries(raw,"oracle","x86_64","1:3.0.2-1.el9"),
                         [{"FixedVersion":"1:3.0.10-1.el9"}])
        self.assertEqual(rpm.advisory_entries(raw,"oracle","x86_64","1:3.0.2-1.el9_fips"),
                         [{"FixedVersion":"1:3.0.99-1.el9_fips"}])
        self.assertEqual(rpm.advisory_entries(raw,"oracle","x86_64","1:3.0.2-1.el9.ksplice2"),
                         [{"FixedVersion":"1:3.0.98-1.el9.ksplice1"}])
        self.assertEqual(rpm.advisory_entries({"FixedVersion":"1:3.0.10-1.el9"},"oracle","x86_64","1:3.0.2-1.el9"),
                         [{"UnsupportedRPM":True}])

    def test_oracle_flavor_change_cannot_prove_fix(self):
        a,b=scan("b","3.0.2","oracle"),scan("c","3.0.10","oracle",False)
        b["Results"][0]["Packages"][0]["Release"]="1.el9_fips"
        data=db("Oracle Linux",{"Entries":[{"Arches":["x86_64"],"FixedVersion":"1:3.0.10-1.el9"}]})
        with patch.object(rpm,"comparison",return_value=ge):
            result=r.assess(a,b,data,HASH)
        self.assertEqual(result["db_fixed_original_occurrences"],0)
        self.assertEqual(result["db_unknown_original_occurrences"],1)

    def test_oracle_same_flavor_threshold(self):
        a,b=scan("b","3.0.2","oracle"),scan("c","3.0.10","oracle",False)
        data=db("Oracle Linux",{"Entries":[{"Arches":["x86_64"],"FixedVersion":"1:3.0.10-1.el9"},
                                          {"Arches":["x86_64"],"FixedVersion":"1:3.0.99-1.el9_fips"}]})
        with patch.object(rpm,"comparison",return_value=ge):
            result=r.assess(a,b,data,HASH)
        self.assertEqual(result["db_fixed_original_occurrences"],1)
        self.assertIsNone(result["verified_fix_count"])
