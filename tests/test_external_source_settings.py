import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch
from appsecctl import external_source_settings as s

class ActivationTests(unittest.TestCase):
    def test_host_key_and_stale_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            key=root/"vendor.gpg";key.write_bytes(b"key")
            doc={"schema":"appsec.approved-binaries/v1","repositories":[
                {"id":"vendor","url":"https://example.org/repo","suite":"trixie","component":"main","keyring_sha256":hashlib.sha256(b"key").hexdigest(),"packages":["curl"]}]}
            (root/"approved-binaries.json").write_text(json.dumps(doc))
            host=s.host_policy(root)
            self.assertTrue(host["repositories"][0]["key_digest_matches"])
            active={"generation":1,"selected":["vendor"],"policy_sha256":host["policy_sha256"]}
            self.assertEqual(s.effective(host,active),["vendor"])
            self.assertEqual(s.effective(host,{**active,"policy_sha256":"0"*64}),[])
            key.write_bytes(b"changed")
            self.assertEqual(s.effective(s.host_policy(root),active),[])

    def test_activation_audit_priority_and_revocation(self):
        conn=MagicMock()
        host={"policy_sha256":"a"*64,"repositories":[{"id":"one","key_digest_matches":True},{"id":"two","key_digest_matches":True}]}
        current={"generation":2,"policy_sha256":None,"selected":[]}
        user={"id":"user","role":"admin"}
        with patch.object(s,"host_policy",return_value=host),patch.object(s,"state",return_value=current),patch.object(s.db,"insert_audit") as audit:
            result=s.activate(conn,user,2,"a"*64,["two","one"])
            self.assertEqual(result["selected"],["two","one"])
            self.assertEqual(result["generation"],3)
            audit.assert_called_once()
            with self.assertRaises(s.Conflict):s.activate(conn,user,1,"a"*64,["one"])
            with self.assertRaises(s.Conflict):s.activate(conn,user,2,"b"*64,["one"])
            with self.assertRaises(ValueError):s.activate(conn,user,2,"a"*64,["unknown"])
            with self.assertRaises(PermissionError):s.activate(conn,{"role":"operator"},2,"a"*64,["one"])
            self.assertEqual(s.activate(conn,user,2,None,[])["selected"],[])

    def test_inflight_generation_revocation(self):
        with patch.object(s,"snapshot",return_value={"generation":3,"selected":["one"]}):
            s.require_current("a"*64,3,"one")
            with self.assertRaises(ValueError):s.require_current("a"*64,2,"one")
            with self.assertRaises(ValueError):s.require_current("a"*64,3,"two")
