import json
import unittest
from unittest.mock import patch
from appsecctl import native_rpm as r

class RPMTests(unittest.TestCase):
    def test_routing(self):
        for family,kind in r.FAMILIES.items():
            self.assertEqual(r.distro({"Metadata":{"OS":{"Family":family,"Name":"9.6"}}}),kind)
            self.assertFalse(r.supports({"Metadata":{"OS":{"Family":family,"Name":"8"}}}))
    def test_exact_closure(self):
        old=["bash","0","5.1","1.el9","x86_64"]
        new=["bash","0","5.1","2.el9","x86_64"]
        before=r.parse_inventory("\t".join(old))
        record={"before":old,"after":new,"filename":"bash-5.1-2.el9.x86_64.rpm","repo":"appsec-0"}
        updates=r.parse_plan("@@PLAN "+json.dumps([record]),before)
        r.validate_after(before,r.parse_inventory("\t".join(new)),updates)
        with self.assertRaises(ValueError): r.validate_after(before,{},updates)
        with self.assertRaises(ValueError): r.parse_plan("@@PLAN "+json.dumps([{**record,"repo":"untrusted"}]),before)
        with self.assertRaises(ValueError): r.parse_plan("@@PLAN "+json.dumps([record]),{})
    def test_effective_linux_environment(self):
        path=r.DEFAULT_LINUX_PATH
        self.assertTrue(r.runtime_env_matches(["container=oci"],[path,"container=oci"]))
        self.assertTrue(r.runtime_env_matches(["A=1",path],[path,"A=1"]))
        self.assertFalse(r.runtime_env_matches(["PATH=/custom"],[path]))
        self.assertFalse(r.runtime_env_matches(["A=1"],[path,"A=2"]))
        self.assertFalse(r.runtime_env_matches(["A=1","A=2"],["A=2",path]))

    def test_disabled(self):
        with patch.object(r,"enabled",return_value=False),patch.object(r,"build") as build:
            self.assertEqual(r.attempt("image",{})[1]["status"],"blocked")
            build.assert_not_called()

    def test_scoped_roots_require_exact_epoch_version_and_architecture(self):
        from appsecctl import severity_scope
        image="sha256:"+"a"*64
        raw={"Metadata":{"OS":{"Family":"rocky","Name":"9"}},
             "_appsec":{"image_id":image,"scope":severity_scope.FOCUSED},
             "Results":[{"Class":"os-pkgs","Type":"rocky","Vulnerabilities":[
                {"PkgName":"openssl-libs","InstalledVersion":"1:3.0.7-1.el9","Severity":"CRITICAL","FixedVersion":""}]}]}
        rows=r.parse_inventory("openssl-libs\t1\t3.0.7\t1.el9\tx86_64\nbash\t0\t5.1\t1.el9\tx86_64")
        self.assertEqual(r.focused_targets(raw,image,rows),["openssl-libs:x86_64"])
        raw["Results"][0]["Vulnerabilities"][0]["InstalledVersion"]="3.0.7-1.el9"
        with self.assertRaises(ValueError):
            r.focused_targets(raw,image,rows)
        raw["Results"][0]["Vulnerabilities"][0].update(PkgName="bash",InstalledVersion="5.1-1.el9")
        self.assertEqual(r.focused_targets(raw,image,rows),["bash:x86_64"])
        raw["Results"][0]["Vulnerabilities"][0]["Severity"]="UNKNOWN"
        with self.assertRaises(RuntimeError):
            r.focused_targets(raw,image,rows)
