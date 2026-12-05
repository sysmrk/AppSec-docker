import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from appsecctl import advisory_transport as transport, upstream_snapshot as snapshot


class AdvisorySourceTests(unittest.TestCase):
    def test_upstream_cache_refresh_and_reuse(self):
        data=json.dumps([{"database_specific":{"package":"curl"},"aliases":["CVE-2099-1111"]}]).encode()
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            def fetch(url,path,**kwargs):
                self.assertEqual(url,snapshot.URL)
                path.write_bytes(data)
            with patch.object(snapshot,"HOST",root/"host.json"),patch.object(snapshot,"ROOT",root/"cache"),patch.object(snapshot,"_last_failure",0),patch.object(snapshot.job_watch,"checkpoint"),patch.object(transport,"fetch",side_effect=fetch) as download:
                self.assertEqual(snapshot.curl_feed()[2],"worker_https_download")
                self.assertEqual(snapshot.curl_feed(),(data,json.loads(data),"worker_https_cache"))
                download.assert_called_once()

    def test_invalid_feed_is_not_cached(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            def fetch(url,path,**kwargs):
                path.write_text("{}")
            with patch.object(snapshot,"HOST",root/"host.json"),patch.object(snapshot,"ROOT",root/"cache"),patch.object(snapshot,"_last_failure",0),patch.object(snapshot.job_watch,"checkpoint"),patch.object(transport,"fetch",side_effect=fetch):
                with self.assertRaises(ValueError):
                    snapshot.curl_feed()
                self.assertFalse((root/"cache"/"curl-vuln.json").exists())

    def test_egress_helper_uses_immutable_runner_not_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"feed"
            def execute(cmd,**kwargs):
                if cmd[:2]==["docker","run"]:
                    kwargs["stdout"].write(b"[]")
            with patch.object(transport.apt,"package_network",return_value="appsec-mtu-test"),patch.object(transport.socket,"gethostname",return_value="a"*12),patch.object(transport.apt,"run",return_value="a"*64+" sha256:"+"b"*64),patch.object(transport.subprocess,"run",side_effect=execute) as run:
                transport.fetch(snapshot.URL,path,max_bytes=1024,connect_timeout=5,max_time=10)
                cmd=run.call_args_list[0].args[0]
                self.assertIn("appsec-mtu-test",cmd)
                self.assertIn("sha256:"+"b"*64,cmd)
                self.assertIn("--read-only",cmd)
                self.assertIn("--cap-drop",cmd)
                self.assertIn("--pull=never",cmd)
                self.assertNotIn("--volume",cmd)
                self.assertNotIn("-v",cmd)
                self.assertNotIn("--privileged",cmd)
                self.assertNotIn("--insecure",cmd)
                self.assertEqual(path.read_bytes(),b"[]")

    def test_unapproved_url_rejected_before_network(self):
        with patch.object(transport.apt,"package_network") as network:
            with self.assertRaises(ValueError):
                transport.fetch("https://example.invalid/",Path("/tmp/unused"),max_bytes=1024,connect_timeout=5,max_time=10)
            network.assert_not_called()


if __name__=="__main__":
    unittest.main()
