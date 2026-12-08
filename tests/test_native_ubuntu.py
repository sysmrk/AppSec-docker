import unittest
import json
import subprocess
from unittest.mock import patch
from appsecctl import native_ubuntu as u

class UbuntuTrialTests(unittest.TestCase):
    def test_release_routing(self):
        self.assertTrue(u.supports({"Metadata":{"OS":{"Family":"ubuntu","Name":"24.04"}}}))
        self.assertFalse(u.supports({"Metadata":{"OS":{"Family":"ubuntu","Name":"22.04"}}}))
        self.assertFalse(u.supports({"Metadata":{"OS":{"Family":"debian","Name":"24.04"}}}))

    def test_signed_isolated_source(self):
        self.assertIn("noble-security main",u.DOWNLOAD)
        self.assertIn("ubuntu-archive-keyring.gpg",u.DOWNLOAD)
        self.assertIn('APT::Get::AllowUnauthenticated "false"',u.DOWNLOAD)
        self.assertIn("apt-get -s --no-remove",u.DOWNLOAD)
        self.assertIn("apt-get -s --no-remove upgrade",u.DOWNLOAD)
        self.assertIn("cmp -s",u.DOWNLOAD)
        self.assertIn("apt-get download",u.DOWNLOAD)
        self.assertNotIn("trixie",u.DOWNLOAD)

    def test_transient_apt_breakage_annotation(self):
        from appsecctl import native_apt
        line="Inst libc6 [2.39-0ubuntu1] (2.39-0ubuntu2 Ubuntu:24.04/noble-updates [amd64]) [libc-bin:amd64 ]\n1 upgraded, 0 newly installed, 0 to remove and 1 not upgraded.\n"
        self.assertEqual(native_apt.changes(line,{"libc6":{"version":"2.39-0ubuntu1"}},allow_unchanged=True),{"libc6":{"before":"2.39-0ubuntu1","after":"2.39-0ubuntu2"}})
        with self.assertRaises(ValueError):
            native_apt.changes(line.replace("0 newly installed","1 newly installed"),{"libc6":{"version":"2.39-0ubuntu1"}},allow_unchanged=True)

    def test_multiple_transient_annotations(self):
        from appsecctl import native_apt
        line="Inst libext2fs2t64 [1.47.0-2.4~exp1ubuntu4] (1.47.0-2.4~exp1ubuntu4.1 Ubuntu:24.04/noble-updates [amd64]) [e2fsprogs:amd64 on libext2fs2t64:amd64] [e2fsprogs:amd64 ]\n1 upgraded, 0 newly installed, 0 to remove and 1 not upgraded.\n"
        self.assertEqual(native_apt.changes(line,{"libext2fs2t64":{"version":"1.47.0-2.4~exp1ubuntu4"}},allow_unchanged=True)["libext2fs2t64"]["after"],"1.47.0-2.4~exp1ubuntu4.1")
        with self.assertRaises(ValueError):
            native_apt.changes(line.replace("0 to remove","1 to remove"),{"libext2fs2t64":{"version":"1.47.0-2.4~exp1ubuntu4"}},allow_unchanged=True)

    def test_empty_transient_annotation(self):
        from appsecctl import native_apt
        line="Inst libncursesw6 [6.4+20240113-1ubuntu2] (6.4+20240113-1ubuntu2.2 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64]) []\n1 upgraded, 0 newly installed, 0 to remove and 1 not upgraded.\n"
        self.assertEqual(native_apt.changes(line,{"libncursesw6":{"version":"6.4+20240113-1ubuntu2"}},allow_unchanged=True)["libncursesw6"]["after"],"6.4+20240113-1ubuntu2.2")

    def test_disabled(self):
        with patch.object(u,"enabled",return_value=False),patch.object(u,"plan") as plan:
            self.assertEqual(u.attempt("image",{})[1]["status"],"blocked")
            plan.assert_not_called()

    def test_focused_target_selection_without_fixed_version(self):
        from appsecctl import severity_scope
        image="sha256:"+"a"*64
        raw={"_appsec":{"image_id":image,"scope":severity_scope.FOCUSED},
             "Results":[{"Class":"os-pkgs","Type":"ubuntu","Vulnerabilities":[
                {"PkgName":"libc6","InstalledVersion":"2.39-0ubuntu1","Severity":"HIGH","FixedVersion":""},
                {"PkgName":"libc6","InstalledVersion":"2.39-0ubuntu1","Severity":"CRITICAL","FixedVersion":""}]}]}
        rows={"libc6":{"version":"2.39-0ubuntu1"},"bash":{"version":"5.2"}}
        self.assertEqual(u.focused_targets(raw,image,rows),["libc6"])
        raw["Results"][0]["Vulnerabilities"][0]["InstalledVersion"]="wrong"
        with self.assertRaises(ValueError):
            u.focused_targets(raw,image,rows)
        raw["Results"][0]["Vulnerabilities"][0]["Severity"]="LOW"
        with self.assertRaises(RuntimeError):
            u.focused_targets(raw,image,rows)

    def test_targeted_scripts_never_use_global_upgrade(self):
        for script in (u.TARGET_PLAN,u.TARGET_DOWNLOAD):
            self.assertIn('apt-get -s --no-remove --only-upgrade --no-install-recommends install "$@"',script)
            self.assertNotIn("apt-get -s --no-remove upgrade",script)
        self.assertIn("cmp -s",u.TARGET_DOWNLOAD)
        self.assertIn("apt-get download",u.TARGET_DOWNLOAD)

    def test_targeted_plan_uses_only_vulnerable_roots(self):
        from appsecctl import severity_scope
        image="sha256:"+"a"*64
        raw={"Metadata":{"OS":{"Family":"ubuntu","Name":"24.04"}},
             "_appsec":{"image_id":image,"scope":severity_scope.FOCUSED},
             "Results":[{"Class":"os-pkgs","Type":"ubuntu","Vulnerabilities":[
                {"PkgName":"libc6","InstalledVersion":"2.39-0ubuntu1","Severity":"HIGH","FixedVersion":""}]}]}
        rows={"libc6":{"version":"2.39-0ubuntu1"},"libc-bin":{"version":"2.39-0ubuntu1"},"bash":{"version":"5.2"}}
        output="Inst libc6 [2.39-0ubuntu1] (2.39-0ubuntu2 Ubuntu:24.04 [amd64])\nInst libc-bin [2.39-0ubuntu1] (2.39-0ubuntu2 Ubuntu:24.04 [amd64])\n2 upgraded, 0 newly installed, 0 to remove and 1 not upgraded."
        with patch.object(u.audit,"verified",return_value=True),patch.object(u.apt,"inspect",return_value={"Config":{"User":""}}),patch.object(u.apt,"inventory",return_value=rows),patch.object(u.apt,"container",return_value="libc6 install"),patch.object(u,"_probe",return_value=output) as probe,patch.dict("os.environ",{"APPSEC_PACKAGE_REGION":"global"}):
            plan=u.plan(image,raw)
        probe.assert_called_once_with(image,u.ENDPOINTS,targets=["libc6"])
        self.assertEqual(plan["target_packages"],["libc6"])
        self.assertEqual(set(plan["updates"]),{"libc6","libc-bin"})
        self.assertNotIn("bash",plan["updates"])

    def test_replan_only_catalog_drift(self):
        cmd=["docker","start","-a","appsec-apt-download-test"]
        drift=subprocess.CalledProcessError(24,cmd,stderr="Ubuntu conservative upgrade plan changed before download")
        old={"plan_sha256":"old","mirror":"approved","updates":{"libzstd1":{"after":"1.1"}}}
        fresh={"plan_sha256":"fresh","mirror":"approved","updates":{"libzstd1":{"after":"1.2"}}}
        candidate={"candidate_image_id":"candidate"}
        with patch.object(u,"plan",side_effect=[old,fresh]) as p,patch.object(u,"build",side_effect=[drift,candidate]) as b,patch.object(u.job_watch,"checkpoint"),patch.object(u.job_watch,"emit"):
            data,built,history=u.plan_and_build("image",{})
        self.assertIs(data,fresh)
        self.assertIs(built,candidate)
        self.assertEqual([x["status"] for x in history],["catalog_plan_drift","candidate_prepared"])
        self.assertEqual(p.call_count,2)
        self.assertEqual(b.call_args_list[1].args,(fresh,))

    def test_no_retry_for_other_failure_or_second_drift(self):
        cmd=["docker","start","-a","appsec-apt-download-test"]
        drift=subprocess.CalledProcessError(24,cmd,stderr="Ubuntu conservative upgrade plan changed before download")
        other=subprocess.CalledProcessError(24,cmd,stderr="different failure")
        plan={"plan_sha256":"one","mirror":"approved","updates":{"x":{}}}
        for errors,expected in (([other],1),([drift,drift],2)):
            with patch.object(u,"plan",return_value=plan) as p,patch.object(u,"build",side_effect=errors),patch.object(u.job_watch,"checkpoint"),patch.object(u.job_watch,"emit"):
                with self.assertRaises(subprocess.CalledProcessError):
                    u.plan_and_build("image",{})
                self.assertEqual(p.call_count,expected)

    def test_mariadb_volume_allowed_only_in_ubuntu_adapter(self):
        image="sha256:"+"a"*64
        row={"Id":image,"Os":"linux","Architecture":"amd64",
             "Config":{"Volumes":{"/var/lib/mysql":{}},"User":""}}
        with patch.object(u.apt,"run",return_value=json.dumps([row])):
            with self.assertRaises(ValueError):
                u.apt.inspect(image)
            self.assertEqual(u.inspect(image),row)
        for path in ("/","/var/lib/dpkg","/usr","/etc","/tmp"):
            row["Config"]["Volumes"]={path:{}}
            with patch.object(u.apt,"run",return_value=json.dumps([row])):
                with self.assertRaisesRegex(RuntimeError,"UBUNTU_IMAGE_CONFIG_UNSUPPORTED:"):
                    u.inspect(image)

    def test_builder_receives_same_volume_scope(self):
        data={"backend":"native_ubuntu","mirror":"ubuntu-official","repository_endpoints":list(u.ENDPOINTS),
              "selection_scope":"critical_high_and_required_dependencies","updates":{}}
        data["plan_sha256"]=u.apt.plan_digest(data)
        with patch.dict("os.environ",{"APPSEC_PACKAGE_REGION":"global"}),patch.object(u.native_apt,"_build_exact") as build:
            u.build(data)
        self.assertEqual(build.call_args.kwargs["allowed_volume_paths"],u.DATA_VOLUMES)
