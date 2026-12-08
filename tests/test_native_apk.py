import hashlib
import json
from pathlib import Path
import tempfile
import subprocess
import unittest
from unittest.mock import patch
from appsecctl import native_apk as apk

class NativeAPKTests(unittest.TestCase):
    def inventory(self):
        return apk.parse_inventory("busybox\t1.36.1-r1\tx86_64\n@@WORLD\t"+"a"*64+"\n@@REPOSITORIES\t"+"b"*64+"\n")

    def test_exact_transaction(self):
        before=self.inventory()
        changes=apk.changes("(1/1) Upgrading busybox (1.36.1-r1 -> 1.36.1-r2)\nOK: 7 MiB in 16 packages\n@@COMPLETE\n",before["packages"])
        self.assertEqual(apk.changes("( 1/14) Upgrading busybox (1.36.1-r1 -> 1.36.1-r2)\nOK: 7 MiB in 16 packages\n@@COMPLETE\n",before["packages"]),changes)
        after={**before,"packages":{"busybox":{"version":"1.36.1-r2","architecture":"x86_64"}}}
        apk.validate_after(before,after,changes)
        with self.assertRaises(ValueError):
            apk.validate_after(before,{**after,"world_sha256":"c"*64},changes)
        with self.assertRaises(ValueError):
            apk.changes("(1/1) Installing extra (1.0-r0)\n@@COMPLETE\n",before["packages"])

    def test_pinned_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/"alpine-keys").mkdir()
            key=root/"alpine-keys"/"test.rsa.pub"
            key.write_bytes(b"test")
            (root/"alpine-keys.json").write_text(json.dumps({"schema":"appsec.alpine-keys/v1","release":"3.22","keys":{"test.rsa.pub":hashlib.sha256(b"test").hexdigest()}}))
            self.assertEqual(apk.policy(root)[1]["test.rsa.pub"],b"test")
            key.write_bytes(b"changed")
            with self.assertRaises(ValueError):
                apk.policy(root)

    def test_stage_exact_set(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            arch=root/"x86_64";arch.mkdir()
            (arch/"APKINDEX.tar.gz").write_bytes(b"index")
            (arch/"busybox-1.36.1-r2.apk").write_bytes(b"archive")
            updates={"busybox":{"before":"1.36.1-r1","after":"1.36.1-r2"}}
            self.assertEqual(len(apk.verify_stage(root,updates)),2)
            (arch/"extra.apk").write_bytes(b"extra")
            with self.assertRaises(ValueError):
                apk.verify_stage(root,updates)

    def test_v2_fetch_name_and_frozen_index(self):
        self.assertIn('fetch --output /tmp/appsec-apk-output/x86_64 "$name"',apk.STAGE)
        self.assertNotIn('fetch --output /tmp/appsec-apk-output/x86_64 "$pin"',apk.STAGE)
        self.assertIn('test -s "/tmp/appsec-apk-output/x86_64/$name-$ver.apk"',apk.STAGE)
        self.assertIn('local-repositories',apk.STAGE)

    def test_supported_v3_releases(self):
        for release in ("3.23","3.24"):
            self.assertEqual(apk.SUPPORTED[release][0],"3")
            self.assertTrue(apk.supports({"Metadata":{"OS":{"Family":"alpine","Name":release+".0"}}}))
        self.assertFalse(apk.supports({"Metadata":{"OS":{"Family":"alpine","Name":"3.21.0"}}}))

    def test_disabled(self):
        with patch.object(apk,"enabled",return_value=False),patch.object(apk,"build") as build:
            self.assertEqual(apk.attempt("example",{})[1]["status"],"blocked")
            build.assert_not_called()

    def test_scoped_roots_require_exact_installed_version(self):
        from appsecctl import severity_scope
        image="sha256:"+"a"*64
        raw={"_appsec":{"image_id":image,"scope":severity_scope.FOCUSED},
             "Results":[{"Class":"os-pkgs","Type":"alpine","Vulnerabilities":[
                {"PkgName":"busybox","InstalledVersion":"1.37.0-r0","Severity":"HIGH","FixedVersion":""}]}]}
        rows={"busybox":{"version":"1.37.0-r0"},"musl":{"version":"1.2.5-r0"}}
        self.assertEqual(apk.focused_targets(raw,image,rows),["busybox"])
        self.assertIn('upgrade --simulate --no-self-upgrade "$@"',apk.STAGE)
        raw["Results"][0]["Vulnerabilities"][0]["InstalledVersion"]="1.37.0-r1"
        with self.assertRaises(ValueError):
            apk.focused_targets(raw,image,rows)
        raw["Results"][0]["Vulnerabilities"][0]["Severity"]="MEDIUM"
        with self.assertRaises(RuntimeError):
            apk.focused_targets(raw,image,rows)

    def test_missing_release_policy_is_distinguishable(self):
        from appsecctl.errors import safe_message
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(RuntimeError,"APK_KEY_POLICY_MISSING:") as caught:
                apk.policy(Path(tmp),"3.24")
            self.assertTrue(safe_message(caught.exception,"patch_build").startswith("APK_KEY_POLICY_MISSING:"))

    def test_safe_stage_does_not_leak_raw_diagnostic(self):
        from appsecctl.errors import safe_message
        with self.assertRaisesRegex(RuntimeError,"APK_INVENTORY_INVALID:") as caught:
            with apk.checked_stage("APK_INVENTORY_INVALID","Native inventory failed"):
                raise ValueError("secret=DO_NOT_EXPOSE")
        message=safe_message(caught.exception,"patch_build")
        self.assertTrue(message.startswith("APK_INVENTORY_INVALID:"))
        self.assertNotIn("DO_NOT_EXPOSE",message)

    def test_virtual_dependency_group_is_preserved_not_upgraded(self):
        raw=".postgresql-rundeps\t20261208.123456\tnoarch\t\t1\n"
        suffix="@@WORLD\t"+"a"*64+"\n@@REPOSITORIES\t"+"b"*64+"\n"
        inv=apk.parse_inventory(raw+suffix)
        self.assertTrue(inv["packages"][".postgresql-rundeps"]["virtual"])
        apk.validate_after(inv,inv,{})
        with self.assertRaises(ValueError):
            apk.parse_inventory(raw.replace("\t\t1","\t\t0")+suffix)
        with self.assertRaises(ValueError):
            apk.parse_inventory(raw.replace("noarch","x86_64")+suffix)
        with self.assertRaises(ValueError):
            apk.validate_after(inv,{**inv,"packages":{}},{})

    def test_data_volume_support_is_narrow_and_opt_in(self):
        image="sha256:"+"a"*64
        row={"Id":image,"Os":"linux","Architecture":"amd64",
             "Config":{"Volumes":{"/var/lib/postgresql/data":{}}}}
        with patch.object(apk.apt,"run",return_value=json.dumps([row])):
            with self.assertRaises(ValueError):
                apk.apt.inspect(image)
            self.assertEqual(apk.inspect(image),row)
            for path in ("/etc","/lib/apk","/usr","/tmp","/var/lib","/"):
                row["Config"]["Volumes"]={path:{}}
                with patch.object(apk.apt,"run",return_value=json.dumps([row])):
                    with self.assertRaisesRegex(RuntimeError,"APK_IMAGE_CONFIG_UNSUPPORTED:"):
                        apk.inspect(image)

    def test_observed_initial_index_404_only(self):
        url="https://mirror.mobinhost.com/alpine"
        raw=("APK_STAGE: update signed index\n"
             "WARNING: updating and opening "+url+"/v3.24/main/x86_64/APKINDEX.tar.gz: HTTP 404: Not Found\n"
             "1 unavailable, 0 stale; 45 distinct packages available\n")
        def error(stderr,stdout=""):
            return subprocess.CalledProcessError(1,["docker","start"],output=stdout,stderr=stderr)
        self.assertTrue(apk.missing_signed_index(error(raw),url,"3.24"))
        for invalid in (raw+"ERROR: UNTRUSTED signature\n",
                        raw.replace("HTTP 404: Not Found","HTTP 403: Forbidden"),
                        raw.replace("HTTP 404: Not Found","TLS certificate error"),
                        raw.replace("update signed index","fetch exact archive"),
                        raw.replace("APKINDEX.tar.gz","busybox-1.37.0-r32.apk"),
                        raw.replace("0 stale","1 stale")):
            self.assertFalse(apk.missing_signed_index(error(invalid),url,"3.24"))
        self.assertFalse(apk.missing_signed_index(error(raw,"@@COMPLETE\n"),url,"3.24"))
        self.assertFalse(apk.missing_signed_index(error(raw),url,"3.23"))

    def test_stage_translates_exact_404_and_cleans_container(self):
        url="https://mirror.mobinhost.com/alpine"
        raw=("APK_STAGE: update signed index\n"
             "WARNING: updating and opening "+url+"/v3.24/main/x86_64/APKINDEX.tar.gz: HTTP 404: Not Found\n"
             "1 unavailable, 0 stale; 45 distinct packages available\n")
        exc=subprocess.CalledProcessError(1,["docker","start"],output="",stderr=raw)
        with tempfile.TemporaryDirectory() as tmp, \
             patch.dict("os.environ",{"APPSEC_PACKAGE_REGION":"iran"}), \
             patch.object(apk.apt,"package_network",return_value="appsec-mtu-test"), \
             patch.object(apk.apt,"run",side_effect=["container","",exc]), \
             patch.object(apk.subprocess,"run") as cleanup:
            with self.assertRaises(apk.apt.package_mirrors.SignedIndexUnavailable):
                apk.stage("sha256:"+"a"*64,{"test.rsa.pub":b"test"},Path(tmp),
                          self.inventory()["packages"],"3.24",repository=url,targets=["busybox"])
            cleanup.assert_called_once()
            self.assertEqual(cleanup.call_args.args[0][:3],["docker","rm","-fv"])
