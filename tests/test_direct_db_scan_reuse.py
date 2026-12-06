import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from appsecctl import optimization as opt, severity_scope as scope, cli

FLAGS={"APPSEC_V5_NATIVE_TEST":"true","APPSEC_V4_FLEET_TEST":"true"}
A="sha256:"+"a"*64
B="sha256:"+"b"*64
C="sha256:"+"c"*64
SCANNER="sha256:"+"d"*64


class FrozenComparisonTests(unittest.TestCase):
    def test_repeated_baseline_reuses_actual_scan_evidence(self):
        with tempfile.TemporaryDirectory() as tmp,patch.dict("os.environ",FLAGS):
            root=Path(tmp)
            with opt.comparison_session() as session:
                session.root=root/"session"
                session.root.mkdir()
                frozen=session.root/"frozen"/"db"
                frozen.mkdir(parents=True)
                (frozen/"trivy.db").write_bytes(b"DB bytes")
                (frozen/"metadata.json").write_text("{}")
                session.name="session"
                session.volume="work"
                session.scanner=SCANNER
                session.scope=scope.FOCUSED
                session.hashes=opt.manifest(session.root/"frozen")
                calls=[]
                def platform(image):
                    return "linux/amd64",{"Id":image,"RootFS":{"Layers":[image]}}
                def docker(cmd,*args,**kwargs):
                    self.assertEqual(cmd[:3],["docker","image","save"])
                    output=Path(cmd[cmd.index("--output")+1])
                    output.write_text(cmd[-1])
                def scanner(cmd,*args,**kwargs):
                    rel=cmd[cmd.index("--output")+1]
                    folder=session.root/Path(rel).parent.name
                    image=(folder/"image.tar").read_text()
                    calls.append(image)
                    self.assertEqual(cmd[cmd.index("--severity")+1],"CRITICAL,HIGH")
                    raw={"ArtifactType":"container_image","Metadata":{"ImageID":image},
                         "Results":[{"Class":"os-pkgs","Type":"debian","Target":"test (debian 12)",
                                     "Packages":[{"Name":"curl","Version":"1.0"}],
                                     "Vulnerabilities":[{"VulnerabilityID":"CVE-2099-1111","PkgName":"curl",
                                                         "InstalledVersion":"1.0","Severity":"HIGH"}]}]}
                    (folder/"report.json").write_text(json.dumps(raw))
                with patch.object(opt.scan_evidence,"local_image_id",return_value=SCANNER),patch.object(opt.scan_evidence,"archive_platform",side_effect=platform),patch.object(opt.scan_evidence,"archive_identity",return_value={}),patch.object(opt.apt,"run",side_effect=docker),patch.object(cli,"run_trivy_command",side_effect=scanner),patch.object(opt.job_watch,"checkpoint"),patch.object(opt.job_watch,"emit"),patch.object(opt.audit,"verified",return_value=True):
                    first,hashes,_=opt.offline_compare([A,B],SCANNER)
                    first[1]["raw_report"]["Results"][0]["Vulnerabilities"].clear()
                    second,hashes2,_=opt.offline_compare([B,C],SCANNER)
                    self.assertEqual(calls,[A,B,C])
                    self.assertEqual(hashes,hashes2)
                    self.assertEqual(second[0]["phase"],"original")
                    self.assertEqual(second[0]["id"],"0")
                    self.assertEqual(len(second[0]["raw_report"]["Results"][0]["Vulnerabilities"]),1)
                    self.assertEqual(session.metrics()["actual_trial_scans"],3)
                    self.assertEqual(session.metrics()["reused_trial_scans"],1)
                    with patch.dict("os.environ",{"APPSEC_V5_NATIVE_TEST":"false"}):
                        with self.assertRaisesRegex(ValueError,"scope changed"):
                            opt.offline_compare([B,C],SCANNER)
                    (frozen/"trivy.db").write_bytes(b"changed")
                    with self.assertRaisesRegex(ValueError,"Frozen scanner DB changed"):
                        opt.offline_compare([B,C],SCANNER)
                path=session.root
            self.assertFalse(path.exists())
            self.assertIsNone(opt._COMPARE_SESSION.get())

    def test_session_never_initializes_until_first_comparison(self):
        with patch.object(opt.apt,"run") as docker:
            with opt.comparison_session() as session:
                self.assertEqual(session.metrics(),{"actual_trial_scans":0,"reused_trial_scans":0,"frozen_db_snapshots":0})
            docker.assert_not_called()

    def test_session_cleanup_on_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(RuntimeError):
                with opt.comparison_session() as session:
                    path=Path(tmp)/"private"
                    path.mkdir()
                    session.root=path
                    raise RuntimeError("cancelled")
            self.assertFalse(path.exists())
            self.assertIsNone(opt._COMPARE_SESSION.get())
