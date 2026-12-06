import copy
import unittest
from unittest.mock import patch

from appsecctl import severity_scope as scope, scan_evidence, remediation_audit as audit
from appsecctl import finding_comparison, native_apt, version_targets, direct_db_review
from appsecctl import apt_optimization as apt, openssl_cna as openssl
from appsecctl import benchmark, consolidated_report

FLAGS={"APPSEC_V5_NATIVE_TEST":"true","APPSEC_V4_FLEET_TEST":"true"}
ID="sha256:"+"a"*64
CVE="CVE-2099-1111"


def report():
    return {"ArtifactType":"container_image","Metadata":{"ImageID":ID,"OS":{"Family":"debian","Name":"12"}},
            "_appsec":{"verified":True,"image_id":ID,"scope":scope.FOCUSED},
            "Results":[{"Class":"os-pkgs","Type":"debian","Target":"test (debian 12)",
                "Packages":[{"Name":n,"Version":"1.0","SrcName":s,"SrcVersion":"1.0","Arch":"amd64"}
                            for n,s in (("curl","curl"),("libcurl4","curl"),("bash","bash"))],
                "Vulnerabilities":[{"PkgName":"curl","InstalledVersion":"1.0",
                                   "VulnerabilityID":CVE,"Severity":"HIGH","FixedVersion":""}]}]}


class FocusedScopeTests(unittest.TestCase):
    def test_scanner_arguments_and_inventory_preserved(self):
        from pathlib import Path
        with patch.dict("os.environ",FLAGS):
            self.assertEqual(scope.scanner_args(),["--severity","CRITICAL,HIGH"])
            cmd=benchmark.scanner_args("scanner",Path("/tmp/work"),"test")
            self.assertIn("--list-all-pkgs",cmd)
            self.assertEqual(cmd[cmd.index("--severity")+1],"CRITICAL,HIGH")
        raw=report()
        self.assertTrue(audit.verified({"status":"success","raw_report":raw}))
        metrics=finding_comparison.report_metrics({"status":"success","raw_report":raw})
        self.assertEqual(metrics["scope"],"critical_high")
        self.assertEqual(metrics["severity"],{"CRITICAL":0,"HIGH":1})
        self.assertEqual(len(raw["Results"][0]["Packages"]),3)

    def test_lower_or_missing_severity_is_not_valid_focused_evidence(self):
        for level in ("LOW","MEDIUM","UNKNOWN",None):
            raw=report()
            raw["Results"][0]["Vulnerabilities"][0]["Severity"]=level
            with self.assertRaises(RuntimeError):
                scope.validate(raw)
            self.assertFalse(audit.verified({"status":"success","raw_report":raw}))

    def test_cannot_compare_legacy_and_focused_scan(self):
        a,b=report(),report()
        b["Metadata"]["ImageID"]=b["_appsec"]["image_id"]="sha256:"+"b"*64
        b["_appsec"]["scope"]=scope.LEGACY
        rows=[{"id":"a","phase":"original","status":"success","raw_report":a},
              {"id":"b","phase":"patched","status":"success","raw_report":b}]
        with self.assertRaises(RuntimeError):
            scan_evidence.validate_pair(*rows)
        self.assertEqual(audit.analyze({"scans":rows},benchmark=True)["comparison"],"unavailable")

    def test_no_in_scope_findings_no_patch_even_with_native_mode(self):
        raw=report()
        raw["Results"][0]["Vulnerabilities"]=[]
        with patch.dict("os.environ",FLAGS):
            result=scan_evidence.patch_eligibility({"status":"success","raw_report":raw})
        self.assertFalse(result["eligible"])
        self.assertEqual(result["code"],"NO_FIXABLE_OS")

    def test_targeted_plan_and_same_source_companions(self):
        raw=report()
        inventory={n:{"version":"1.0"} for n in ("curl","libcurl4","bash")}
        simulated="Inst curl [1.0] (2.0 Debian:12 [amd64])\nInst libcurl4 [1.0] (2.0 Debian:12 [amd64])\n2 upgraded, 0 newly installed, 0 to remove and 1 not upgraded."
        availability={"status":"repository_checked","mirror":"iut","simulation":simulated}
        with patch.dict("os.environ",FLAGS),patch.object(apt,"inspect",return_value={"Config":{"User":""}}),patch.object(apt,"inventory",return_value=inventory),patch.object(native_apt.repo,"availability",return_value=availability) as probe,patch.object(apt,"container"):
            plan=native_apt.plan(ID,raw,["iut"],generic=True)
        probe.assert_called_once_with(ID,["iut"],targets=["curl"])
        self.assertEqual(set(plan["updates"]),{"curl","libcurl4"})
        self.assertEqual(plan["target_packages"],["curl"])
        self.assertEqual(plan["selection_scope"],"critical_high_and_required_dependencies")
        selected,unmatched=version_targets.targets(raw,plan)
        self.assertEqual(unmatched,0)
        self.assertEqual(set(version_targets.scoped_inventory(raw,inventory,selected)),{"curl","libcurl4"})
        self.assertEqual(direct_db_review.lookup_packages(raw,raw),["curl"])

    def test_probe_uses_targets_not_global_upgrade(self):
        with patch.object(apt,"inspect"),patch.object(apt.package_mirrors,"require_debian"),patch.object(apt,"package_network",return_value="bridge"),patch.object(apt,"progress"),patch.object(apt,"run",return_value="0 upgraded, 0 newly installed, 0 to remove and 5 not upgraded.") as run:
            apt.availability(ID,"iut",targets=["curl"])
        cmd=run.call_args.args[0]
        self.assertEqual(cmd[-1],"curl")
        script=cmd[cmd.index("-ec")+1]
        self.assertIn('--only-upgrade --no-install-recommends install "$@"',script)

    def test_focused_chart_does_not_render_lower_severities(self):
        html=consolidated_report.bars([],{"status":"success","raw_report":report()},None)
        self.assertIn(">HIGH<",html)
        self.assertIn(">CRITICAL<",html)
        for level in ("MEDIUM","LOW","UNKNOWN"):
            self.assertNotIn(">"+level+"<",html)


class OpenSSLCNATests(unittest.TestCase):
    def record(self):
        return {"dataType":"CVE_RECORD","dataVersion":"5.2",
                "cveMetadata":{"state":"PUBLISHED","cveId":CVE,"assignerOrgId":openssl.ORG},
                "containers":{"cna":{"providerMetadata":{"orgId":openssl.ORG},
                    "affected":[{"vendor":"OpenSSL","product":"OpenSSL","defaultStatus":"unaffected",
                        "versions":[{"version":"3.0.0","lessThan":"3.0.19","versionType":"semver","status":"affected"},
                                    {"version":"3.5.0","lessThan":"3.5.5","versionType":"semver","status":"affected"}]}]}}}

    def test_range_boundary_and_multiple_release_lines(self):
        rec=self.record()
        for v,want in (("3.0.18",True),("3.0.19",False),("3.5.4",True),("3.5.5",False)):
            self.assertIs(openssl.affected(rec,CVE,openssl.version(v)),want)

    def test_unknown_or_non_openssl_record_fails_closed(self):
        rec=self.record()
        rec["cveMetadata"]["assignerOrgId"]="other"
        self.assertIsNone(openssl.affected(rec,CVE,(3,0,20)))
        rec=self.record()
        rec["containers"]["cna"]["affected"][0]["versions"][0]["changes"]=[{"at":"3.0.4","status":"unaffected"}]
        self.assertIsNone(openssl.affected(rec,CVE,(3,0,20)))

    def test_exact_package_versions_produce_research_lead_only(self):
        review=openssl.Review()
        row={"before_identity":("3.0.17-1","openssl","3.0.17-1","amd64"),
             "after_identity":("3.0.22-1","openssl","3.0.22-1","amd64"),
             "advisory_id":CVE,"after_occurrences":1,"assessment":"same_release_fix_unknown"}
        with patch.object(review,"snapshot",return_value=(self.record(),"a"*64,"worker_https_cache")):
            evidence=review.compare(row)
        self.assertEqual(evidence["advisory"]["category"],"UPSTREAM_REMEDIATION_LEAD")
        self.assertNotIn("verified_fixed",evidence)


class AdditionalUpstreamTests(unittest.TestCase):
    def test_real_openssl_record_shape_mixed_legacy_versions(self):
        record=OpenSSLCNATests().record()
        versions=record["containers"]["cna"]["affected"][0]["versions"]
        versions.extend([{"version":"1.1.1","lessThan":"1.1.1ze","versionType":"custom","status":"affected"},
                         {"version":"1.0.2","lessThan":"1.0.2zn","versionType":"custom","status":"affected"}])
        self.assertIs(openssl.affected(record,CVE,(3,0,18)),True)
        self.assertIs(openssl.affected(record,CVE,(3,0,19)),False)
        versions.append({"version":"3.0.0","lessThan":"3.0.99","versionType":"custom","status":"affected"})
        self.assertIsNone(openssl.affected(record,CVE,(3,0,19)))

    def test_nginx_explicit_stable_branch_override_and_unknown(self):
        from appsecctl import nginx_upstream as nginx
        raw=b'<ul><li>Advisory<br><a>CVE-2099-1111</a><br>Not vulnerable: 1.31.9+, 1.30.7+<br>Vulnerable: 0.9.6-1.31.8</li></ul>'
        records=nginx.parse(raw)
        row=records[CVE]
        self.assertIs(nginx.affected(row,(1,30,6)),True)
        self.assertIs(nginx.affected(row,(1,30,7)),False)
        self.assertIs(nginx.affected(row,(1,31,8)),True)
        self.assertIs(nginx.affected(row,(1,31,9)),False)
        self.assertIsNone(nginx.affected(row,(1,32,0)))
        self.assertIsNone(nginx.affected(("1.30.7+","unparseable"),(1,30,7)))
        self.assertIsNone(nginx.parse(raw+raw)[CVE])

    def test_nginx_review_uses_exact_installed_source(self):
        from appsecctl import nginx_upstream as nginx
        review=nginx.Review()
        row={"before_identity":("1.30.6-1","nginx","1.30.6-1","amd64"),
             "after_identity":("1.30.7-1","nginx","1.30.7-1","amd64"),
             "advisory_id":CVE,"after_occurrences":1,"assessment":"same_release_fix_unknown"}
        with patch.object(review,"load",return_value=({CVE:("1.31.9+, 1.30.7+","0.9.6-1.31.8")},"a"*64,"worker_https_cache")):
            result=review.compare(row)
        self.assertEqual(result["advisory"]["category"],"UPSTREAM_REMEDIATION_LEAD")
        self.assertNotIn("verified_fixed",result)

    def test_curl_residual_comparison_even_without_upgrade_or_catalog(self):
        from appsecctl import upstream_snapshot as snapshots
        feed=[{"aliases":[CVE],"database_specific":{"package":"curl"},
               "affected":[{"ranges":[{"type":"SEMVER","events":[{"introduced":"7.0.0"},{"fixed":"8.1.0"}]}]}]}]
        row={"before_identity":("8.0.0-1","curl","8.0.0-1","amd64"),
             "after_identity":("8.0.0-1","curl","8.0.0-1","amd64"),
             "advisory_id":CVE,"after_occurrences":1,"assessment":"same_release_fix_unknown"}
        review=snapshots.CurlResidualReview()
        with patch.object(snapshots,"curl_feed",return_value=(b"feed",feed,"worker_https_cache")) as get:
            self.assertEqual(review.compare(row)["advisory"]["category"],"UPSTREAM_BOTH_AFFECTED")
            row["after_identity"]=("8.1.0-1","curl","8.1.0-1","amd64")
            self.assertEqual(review.compare(row)["advisory"]["category"],"UPSTREAM_REMEDIATION_LEAD")
            get.assert_called_once()

    def test_famaserver_pair_retains_domestic_security(self):
        from appsecctl import package_mirrors
        with patch.dict("os.environ",{"APPSEC_PACKAGE_REGION":"iran"}):
            self.assertEqual(package_mirrors.available_debian()["famaserver-iut"],
                ("https://mirror.famaserver.com/debian","https://repo.iut.ac.ir/repo/debian-security"))
            self.assertEqual(package_mirrors.effective_debian(["iut"]),["iut"])
            self.assertEqual(package_mirrors.effective_debian(["famaserver-iut"]),["famaserver-iut"])

    def test_full_focused_report_renders_without_lower_severity_chart(self):
        raw=report()
        html=consolidated_report.render("test",{"pipeline":{"requested_image":"nginx:test"},
            "scans":[{"id":"a","phase":"original","status":"success","raw_report":raw}]})
        self.assertIn("HIGH/CRITICAL only",html)
        self.assertNotIn("LOW-only finding details",html)
        self.assertNotIn("Maximum Medium",html)


if __name__=="__main__":
    unittest.main()
