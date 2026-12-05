import subprocess
import unittest
from unittest.mock import patch

from appsecctl import apt_repository_review as mirrors
from appsecctl import binary_discovery as binary
from appsecctl import backport_trial as trial

FLAGS={"APPSEC_V5_NATIVE_TEST":"true","APPSEC_V4_FLEET_TEST":"true","APPSEC_PACKAGE_REGION":"iran"}


class ComprehensiveDiscoveryTests(unittest.TestCase):
    def test_contiguous_version_rounds_not_limited_to_two(self):
        with patch.dict("os.environ", FLAGS):
            raw="".join("@@VERSIONROUND\t%d\n@@COMPLETE\n" % n for n in range(1,5))
            result=binary.parse_version_rounds(raw,{},[])
            self.assertEqual(result["version_round_count"],4)
            self.assertEqual([x["version_rank"] for x in result["alternative_catalogs"]],[2,3,4])
            with self.assertRaises(ValueError):
                binary.parse_version_rounds(raw.replace("@@VERSIONROUND\t3","@@VERSIONROUND\t5"),{},[])

    def test_all_suites_probe_generated(self):
        with patch.dict("os.environ", FLAGS):
            script=binary.probe_script()
            self.assertIn('seq 1 "$max_rank"',script)
            self.assertIn('sort -u > "$work/versions"',script)
            self.assertNotIn("for version_rank in 1 2; do",script)
            subprocess.run(["sh","-n"],input=script,text=True,check=True)
            self.assertTrue(trial.version_only_enabled())

    def test_later_version_rank_considered(self):
        catalog={"status":"completed","version_rank":1,"alternative_catalogs":[
            {"version_rank":2},{"version_rank":3},{"version_rank":4}]}
        def choices(plan,cat):
            rank=cat["version_rank"]
            return [{"source":"curl","version_rank":rank,"severity_rank":0,
                     "original_advisory_ids":["CVE-2099-1111"],"unique_advisory_leads":0}]
        with patch.dict("os.environ",FLAGS),patch.object(trial,"_ranked_catalog",side_effect=choices):
            self.assertEqual([c["version_rank"] for c in trial.ranked_candidates({},catalog)],[1,2,3,4])

    def test_newest_across_mirrors_with_priority_for_equal_version(self):
        plan={"mirror":"iut","mirror_priority":["iut","iranserver","arvan"],
              "inventory":{"curl":{"version":"1.0"}},"updates":{}}
        def cat(mirror,version):
            row={"package":"curl","installed_source":"curl","source_package":"curl",
                 "source_version":version,"before":"1.0","candidate":version,
                 "status":"signed_binary_found","security_status":"unverified","sha256":"a"*64,
                 "original_advisory_ids":["CVE-2099-1111"],"original_no_fixed_version_ids":["CVE-2099-1111"]}
            return {"status":"completed","mirror":mirror,"version_rank":1,"candidates":[row],
                    "simulations":{"curl":{"status":"existing_package_upgrades_only",
                                           "changes":{"curl":{"before":"1.0","after":version}}}}}
        catalog=cat("iut","2.0")
        catalog["additional_mirror_catalogs"]=[cat("iranserver","3.0"),cat("arvan","3.0")]
        with patch.dict("os.environ",FLAGS):
            ranked=trial.ranked_candidates(plan,catalog)
            self.assertEqual([(x["mirror"],x["source_version"]) for x in ranked],
                             [("iranserver","3.0"),("arvan","3.0"),("iut","2.0")])
            self.assertTrue(all(x["original_no_fixed_version_ids"] for x in ranked))
            reviews=trial.candidate_group_review(plan,catalog,ranked)
            self.assertEqual(len(reviews),3)
            self.assertTrue(all(x["status"]=="eligible" for x in reviews))
            plan["mirror_priority"]=["iut","arvan"]
            self.assertEqual(trial.select(plan,catalog)["mirror"],"arvan")

    def test_unavailable_mirror_does_not_hide_healthy_catalog(self):
        plan={"mirror":"iut","mirror_priority":["arvan","iut","iranserver"],
              "repository_attempts":[{"mirror":"arvan","status":"index_endpoint_unavailable"}]}
        def probe(image,report,p):
            if p["mirror"]=="iut":
                raise subprocess.TimeoutExpired(["docker"],30)
            return {"status":"completed","mirror":p["mirror"],"candidate_count":1}
        with patch.dict("os.environ",FLAGS),patch.object(binary.job_watch,"checkpoint"),patch.object(binary,"discover",side_effect=probe) as mocked:
            result=binary.discover_all("image",{},plan)
        self.assertEqual(mocked.call_count,2)
        self.assertEqual(result["mirror"],"iranserver")
        self.assertFalse(result["all_mirrors_completed"])
        self.assertEqual([x["status"] for x in result["mirror_checks"]],
                         ["index_endpoint_unavailable","transport_or_discovery_timeout","completed"])

    def test_cumulative_download_preserves_exact_mirror_origins(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from appsecctl import apt_provenance
        updates={"curl":{"before":"1","after":"2"},"openssl":{"before":"1","after":"3"}}
        pins={"curl":"a"*64,"openssl":"b"*64}
        origins={"curl":"iut","openssl":"iranserver"}
        def download(image,mirror,group,directory,**kw):
            self.assertIn("apt-get download",kw["script"])
            result={}
            for name in group:
                filename=name+".deb"
                (directory/filename).write_bytes(name.encode())
                result[filename]=pins[name]
            return result
        with TemporaryDirectory() as tmp:
            dest=Path(tmp)/"debs"
            dest.mkdir()
            with patch.dict("os.environ",FLAGS),patch.object(trial.job_watch,"checkpoint"),patch.object(trial.native_apt,"download",side_effect=download) as mocked,patch.object(apt_provenance,"archive_manifest") as manifest:
                hashes=trial.download_pinned_groups("image",updates,dest,release="trixie",
                      origins=origins,pins=pins,authorized=["iut","iranserver"])
                self.assertEqual(hashes,{"curl.deb":"a"*64,"openssl.deb":"b"*64})
                self.assertEqual([x.args[1] for x in mocked.call_args_list],["iut","iranserver"])
                self.assertEqual(manifest.call_count,2)
                with self.assertRaisesRegex(RuntimeError,"no longer authorized"):
                    trial.download_pinned_groups("image",updates,dest,release="trixie",
                        origins=origins,pins=pins,authorized=["iut"])
                self.assertEqual(mocked.call_count,2)

    def test_operator_package_network_is_bridge_only(self):
        import json
        with patch.dict("os.environ",{"APPSEC_PACKAGE_NETWORK":"appsec-mtu-test"}):
            with patch.object(mirrors.apt,"run",return_value=json.dumps([
                    {"Name":"appsec-mtu-test","Driver":"bridge","Internal":False}])) as inspect:
                self.assertEqual(mirrors.apt.package_network(),"appsec-mtu-test")
                inspect.assert_called_once_with(["docker","network","inspect","appsec-mtu-test"],30)
            with patch.object(mirrors.apt,"run",return_value=json.dumps([
                    {"Name":"appsec-mtu-test","Driver":"bridge","Internal":True}])):
                with self.assertRaises(ValueError):
                    mirrors.apt.package_network()
        for value in ("host","none","default","--privileged",""):
            with patch.dict("os.environ",{"APPSEC_PACKAGE_NETWORK":value}),patch.object(mirrors.apt,"run") as inspect:
                with self.assertRaises(ValueError):
                    mirrors.apt.package_network()
                inspect.assert_not_called()

    def test_socket_wait_timeout_is_transport_not_trust(self):
        diagnostic=("E: Failed to fetch https://repo.example/debian/dists/bookworm/InRelease  "
                    "Could not wait for server fd - select (11: Resource temporarily unavailable) "
                    "[IP: 192.0.2.1 443]\n"
                    "E: Some index files failed to download. They have been ignored, or old ones used instead.")
        self.assertTrue(mirrors.transport_error(diagnostic))
        self.assertFalse(mirrors.transport_error(diagnostic+"\nE: NO_PUBKEY ABC"))
        self.assertFalse(mirrors.transport_error(diagnostic+"\nE: Certificate verification failed"))

    def test_filtered_candidate_reason_visible(self):
        catalog={"status":"completed","version_rank":1,"candidates":[
            {"package":"curl","candidate":"2.0","installed_source":"curl","source_version":"2.0",
             "status":"signed_binary_found","original_advisory_ids":["CVE-2099-1111"]}],
             "simulations":{"curl":{"status":"dependency_conflict","reason":"Depends: libcurl (= 2.0)"}}}
        row=trial.candidate_group_review({},catalog,[])[0]
        self.assertEqual(row["status"],"blocked")
        self.assertIn("dependency_conflict",row["reasons"])

    def test_redirect_missing_mirror_fallback_keeps_trust(self):
        arvan=mirrors.apt.MIRRORS["arvan"][0]
        mobin=mirrors.apt.MIRRORS["mobinhost"][0]
        redirect=f"E: Failed to fetch {arvan}/dists/trixie/InRelease  301 Moved Permanently\nE: The repository '{arvan} trixie InRelease' is not signed."
        missing=f"Err:4 {mobin} trixie Release\n404 Not Found\nE: The repository '{mobin} trixie Release' does not have a Release file."
        with patch.dict("os.environ",FLAGS),patch.object(mirrors.apt,"availability",side_effect=[
            subprocess.CalledProcessError(100,["docker"],stderr=redirect),
            subprocess.CalledProcessError(100,["docker"],stderr=missing),
            {"status":"repository_checked","mirror":"iut"}]) as probe:
            result=mirrors.availability("image",["arvan","mobinhost","iut"])
            self.assertEqual(probe.call_count,3)
            self.assertEqual(result["mirror"],"iut")
            self.assertEqual(result["attempts"][0]["status"],"index_endpoint_unavailable")
        self.assertFalse(mirrors.endpoint_unavailable(redirect+"\nE: NO_PUBKEY ABC",mirrors.apt.MIRRORS["arvan"]))
        self.assertFalse(mirrors.endpoint_unavailable("E: The repository '"+arvan+" trixie InRelease' is not signed.",mirrors.apt.MIRRORS["arvan"]))
        self.assertFalse(mirrors.endpoint_unavailable(redirect,mirrors.apt.MIRRORS["iut"]))

if __name__=="__main__":
    unittest.main()
