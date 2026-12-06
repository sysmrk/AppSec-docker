import subprocess
import unittest
from unittest.mock import patch
from appsecctl import package_mirrors as m

class PackageMirrorTests(unittest.TestCase):
    def test_domestic_order_and_legacy_settings(self):
        with patch.dict("os.environ",{"APPSEC_PACKAGE_REGION":"iran"}):
            self.assertEqual(list(m.available_debian()),["arvan","mobinhost","iut","iranserver","famaserver-iut"])
            self.assertEqual(m.effective_debian(["tuna"]),list(m.DEBIAN_IRAN))
            self.assertEqual(m.effective_debian([]),[])
            self.assertEqual(m.effective_debian(["iut","arvan"]),["iut","arvan"])
            with self.assertRaises(ValueError):
                m.require_debian("debian")
            self.assertEqual(list(m.ubuntu()),["arvan","mobinhost","iut","iranserver"])
            self.assertNotIn("famaserver-iut",m.ubuntu())
            self.assertEqual(list(m.alpine()),["mobinhost","iut","arvan"])
            for kind in ("rhel","ol"):
                with self.assertRaises(ValueError):
                    m.rpm(kind,("https://foreign.invalid",)*2)
            self.assertIn("iut",m.rpm("rocky",()))
        with patch.dict("os.environ",{"APPSEC_PACKAGE_REGION":"global"}):
            self.assertEqual(m.effective_debian(["tuna"]),["tuna"])
    def test_transport_fallback_and_integrity_failure(self):
        err=subprocess.CalledProcessError(100,["docker"],stderr="Could not resolve mirror")
        calls=[]
        def execute(name,urls):
            calls.append(name)
            if name=="arvan":
                raise err
            return "checked"
        result,provider,endpoints,attempts=m.try_ordered(m.DEBIAN_IRAN,execute)
        self.assertEqual((result,provider),("checked","mobinhost"))
        self.assertEqual(calls,["arvan","mobinhost"])
        for message in ("Certificate verification failed","BADSIG connection timed out","Hash Sum mismatch","404 not found","Dependency conflict"):
            exc=subprocess.CalledProcessError(100,["docker"],stderr=message)
            with self.assertRaises(subprocess.CalledProcessError):
                m.try_ordered(m.DEBIAN_IRAN,lambda *_: (_ for _ in ()).throw(exc))
