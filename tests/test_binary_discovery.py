import unittest
from appsecctl import binary_discovery as b

class BinaryDiscoveryTests(unittest.TestCase):
    def fixture(self, added=True):
        inventory={"curl":{"version":"8.14.1-2"},"libcurl4t64:amd64":{"version":"8.14.1-2"}}
        out=""
        for name in inventory:
            out+="@@PACKAGE\t"+name+"\t8.14.1-2\tcurl\t8.14.1-2\t8.21.0-2~bpo13+1\n"
            out+="Package: "+name.split(":")[0]+"\nVersion: 8.21.0-2~bpo13+1\nArchitecture: amd64\nSource: curl\nSHA256: "+"a"*64+"\nSize: 100\nFilename: pool/main/c/curl/test.deb\n@@ENDPACKAGE\n"
        out+="@@SIM\tcurl\n@@EXIT 0\n"
        for name in inventory:
            out+="Inst "+name+" [8.14.1-2] (8.21.0-2~bpo13+1 Debian Backports [amd64])\n"
        if added:
            out+="Inst libngtcp2-16 (1.22.1-1~bpo13+1 Debian Backports [amd64])\n"
        out+=f"2 upgraded, {int(added)} newly installed, 0 to remove and 3 not upgraded.\n@@ENDSIM\n@@COMPLETE\n"
        findings=[{"scanner":"trivy","source_package":"curl","installed_source_version":"8.14.1-2","package":"curl","installed_binary_version":"8.14.1-2","id":"CVE-2026-1234","newer_releases":{"forky":{"fixed_version":"8.20.0-1"}}}]
        return out,inventory,findings

    def test_signed_catalog_and_dependency_addition_block(self):
        result=b.parse(*self.fixture())
        self.assertEqual(result["candidate_count"],2)
        self.assertEqual(result["threshold_lead_count"],1)
        self.assertEqual(result["automatic_selection_count"],0)
        self.assertEqual(result["simulations"]["curl"]["status"],"dependency_additions_not_authorized")

    def test_no_additions_not_security_approval(self):
        result=b.parse(*self.fixture(False))
        self.assertEqual(result["simulations"]["curl"]["status"],"existing_package_upgrades_only")
        self.assertEqual(result["automatic_selection_count"],0)

    def test_incomplete_and_ambiguous_metadata(self):
        out,inventory,findings=self.fixture()
        with self.assertRaises(ValueError):
            b.parse(out.replace("@@COMPLETE",""),inventory,findings)
        result=b.parse(out.replace("SHA256: "+"a"*64,"SHA256: invalid"),inventory,findings)
        self.assertEqual(result["candidates"][0]["status"],"binary_identity_unverified")
        self.assertEqual(result["threshold_lead_count"],0)

    def test_apt_solver_diagnostics_and_transient_annotations(self):
        result = b.simulation("  curl : Depends: libtest (>= 2) but 1 is to be installed", 1, {}, {}, set())
        self.assertIn("libtest (>= 2)", result["reason"])
        out, inventory, findings = self.fixture(False)
        result = b.parse(out.replace("[amd64])", "[amd64]) []"), inventory, findings)
        self.assertEqual(result["simulations"]["curl"]["status"], "existing_package_upgrades_only")

    def test_hold_downgrade_and_missing_pin(self):
        inventory={"curl":{"version":"2.0"}}
        line="1 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\nInst curl [2.0] (3.0 Debian Backports [amd64])"
        self.assertEqual(b.simulation(line,0,inventory,{"curl":"3.0"},{"curl"})["status"],"held_package_blocked")
        self.assertEqual(b.simulation(line.replace("(3.0","(1.0"),0,inventory,{"curl":"1.0"},set())["status"],"downgrade_or_reinstall_blocked")
        self.assertEqual(b.simulation(line,0,inventory,{"curl":"4.0"},set())["status"],"simulation_unverified")

    def test_dependency_closure_metadata_and_missing_archives(self):
        out,inventory,findings=self.fixture(True)
        baseline=b.parse(out,inventory,findings)["simulations"]["curl"]["closure_review"]
        self.assertEqual(baseline["status"],"blocked")
        self.assertIn("archive_metadata_missing:libngtcp2-16",baseline["blockers"])
        markers=""
        for name,version,digest in [
            ("curl","8.21.0-2~bpo13+1","a"*64),
            ("libcurl4t64:amd64","8.21.0-2~bpo13+1","a"*64),
            ("libngtcp2-16","1.22.1-1~bpo13+1","b"*64),
        ]:
            bare=name.split(":")[0]
            source="curl" if bare in ("curl","libcurl4t64") else "ngtcp2"
            markers+=f"@@CLOSURE\t{name}\t{version}\nPackage: {bare}\nVersion: {version}\nArchitecture: amd64\nSource: {source}\nSHA256: {digest}\nSize: 100\nFilename: pool/main/test/{bare}.deb\n@@ENDCLOSURE\n"
        complete=out.replace("@@ENDSIM\n","@@ENDSIM\n"+markers)
        sim=b.parse(complete,inventory,findings)["simulations"]["curl"]
        self.assertEqual(sim["status"],"dependency_additions_not_authorized")
        review=sim["closure_review"]
        self.assertEqual(review["status"],"exact_closure_review_ready")
        self.assertEqual(review["additions"],1)
        self.assertEqual(review["package_changes"],3)
        self.assertFalse(review["installation_authorized"])
        self.assertFalse(review["publication_authorized"])
        self.assertEqual(next(r for r in review["changes"] if r["package"]=="libngtcp2-16")["role"],"dependency_addition")
        with self.assertRaises(ValueError):
            b.parse(complete.replace("@@CLOSURE\tlibngtcp2-16\t1.22.1-1~bpo13+1","@@CLOSURE\tlibngtcp2-16\t9.0"),inventory,findings)

    def test_second_newer_version_keeps_complete_source_group(self):
        first,inventory,findings=self.fixture(False)
        second=first.replace("8.21.0-2~bpo13+1","8.20.0-2~bpo13+1")
        result=b.parse_version_rounds("@@VERSIONROUND\t1\n"+first+"@@VERSIONROUND\t2\n"+second,inventory,findings)
        self.assertEqual(result["version_rank"],1)
        fallback=result["alternative_catalogs"][0]
        self.assertEqual(fallback["version_rank"],2)
        self.assertEqual(fallback["fallback_blocked_groups"],{})
        self.assertEqual(fallback["candidates"][0]["candidate"],"8.20.0-2~bpo13+1")
        duplicate=b.parse_version_rounds("@@VERSIONROUND\t1\n"+first+"@@VERSIONROUND\t2\n"+first,inventory,findings)
        self.assertEqual(duplicate["alternative_catalogs"][0]["fallback_blocked_groups"]["curl"],"alternative_identity_or_order_unverified")
        start=second.index("@@PACKAGE\tlibcurl4t64:amd64")
        end=second.index("@@ENDPACKAGE\n",start)+len("@@ENDPACKAGE\n")
        incomplete=second[:start]+second[end:]
        incomplete="\n".join(line for line in incomplete.splitlines() if not line.startswith("Inst libcurl4t64:amd64"))+"\n"
        incomplete=incomplete.replace("2 upgraded","1 upgraded")
        result=b.parse_version_rounds("@@VERSIONROUND\t1\n"+first+"@@VERSIONROUND\t2\n"+incomplete,inventory,findings)
        self.assertEqual(result["alternative_catalogs"][0]["fallback_blocked_groups"]["curl"],"incomplete_source_group")
        with self.assertRaises(ValueError):
            b.parse_version_rounds("@@VERSIONROUND\t1\n"+first,inventory,findings)

    def test_official_repository_catalog_all_fix_statuses_and_versions(self):
        inventory={"libtest:amd64":{"version":"1:1.0"},"other":{"version":"1.0"}}
        selected={"libtest:amd64":{"advisory_ids":["CVE-2026-1234"]},"other":{"advisory_ids":["CVE-2026-1235"]}}
        data="\n".join(["@@REPO\tlibtest\t1:1.0\ttrixie/main\tamd64",
            "@@REPO\tlibtest\t1:1.1\ttrixie-security/main\tamd64",
            "@@REPO\tlibtest\t1:2.0~bpo13+1\ttrixie-backports/main\tamd64",
            "@@REPO\tlibtest\t1:2.1~bpo13+1\ttrixie-backports/main\tamd64",
            "@@REPO\tother\t1.0\ttrixie/main\tall"])
        result=b.parse_repository_catalog(data,inventory,selected,"trixie")
        self.assertEqual(result["vulnerable_binaries_with_newer_version"],1)
        self.assertEqual(result["vulnerable_binaries_without_newer_version"],1)
        self.assertEqual(result["packages"][0]["newer_versions"]["trixie-backports"],["1:2.1~bpo13+1","1:2.0~bpo13+1"])
        self.assertFalse(result["installation_authorized"])
        with self.assertRaises(ValueError):
            b.parse_repository_catalog(data.replace("trixie-security/main","sid/main"),inventory,selected,"trixie")
        self.assertEqual(b.parse_repository_catalog("@@REPO_LIMIT",inventory,selected,"trixie")["status"],"limit_exceeded")
