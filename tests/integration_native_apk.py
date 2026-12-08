"""Real official Alpine APK staging and offline build; scanner gate tested separately."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch
from uuid import uuid4
from appsecctl import native_apk as apk, scan_evidence, backport_trial

def main():
    release=sys.argv[1] if len(sys.argv)>1 else "3.22"
    assert release in apk.SUPPORTED
    base="alpine:"+release+".0"
    subprocess.run(["docker","pull","--platform","linux/amd64",base],check=True,timeout=180)
    # Real locally generated virtual runtime dependency group, as used
    # by postgres, Python, Redis and other official Alpine-based images.
    fixture="appsec-ci-apk-virtual:"+uuid4().hex
    subprocess.run(["docker","build","--network=none","--pull=false","-t",fixture,"-"],
        input=("FROM "+base+"\nRUN apk --no-network add --virtual .appsec-rundeps busybox && mkdir -p /var/lib/appsec-ci/data && echo sentinel > /var/lib/appsec-ci/data/sentinel\nVOLUME [\"/var/lib/appsec-ci/data\"]\n").encode(),check=True,timeout=180)
    image=scan_evidence.local_image_id(fixture)
    before=apk.inventory(image,release)
    assert before["packages"][".appsec-rundeps"]["virtual"]
    candidate=None
    container="appsec-ci-apk-keys-"+uuid4().hex
    try:
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            prefix="alpine-keys" if release=="3.22" else "alpine-"+release+"-keys"
            keys=root/prefix;keys.mkdir()
            # CI fixture uses trust roots from the explicitly pulled official
            # base; operators must independently verify their own key policy.
            subprocess.run(["docker","create","--name",container,"--pull=never",image],check=True,timeout=60)
            subprocess.run(["docker","cp",container+":/etc/apk/keys/.",str(keys)],check=True,timeout=60)
            policy={"schema":"appsec.alpine-keys/v1","release":release,"keys":{
                p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in keys.iterdir()
                if p.is_file() and apk.KEY.fullmatch(p.name)}}
            assert policy["keys"],"No official APK v2 fixture keys"
            (root/(prefix+".json")).write_text(json.dumps(policy))
            report={"Metadata":{"OS":{"Family":"alpine","Name":release+".0"}},"_appsec":{"image_id":image}}
            # This test is specifically the native package transaction. Original
            # scan evidence and dual scanner selection are separate boundaries.
            with patch.object(apk.audit,"verified",return_value=True):
                candidate,plan=apk.build(image,report,root)
            assert candidate and plan["updates"],plan
            assert apk.inventory(image,release)==before
            apk.validate_after(before,apk.inventory(candidate["candidate_image_id"],release),plan["updates"])
            assert plan["signed_index_sha256"]
            assert not candidate["publication_authorized"]
            assert apk.inspect(candidate["candidate_image_id"])["Config"]["Volumes"]==apk.inspect(image)["Config"]["Volumes"]
            subprocess.run(["docker","run","--rm","--pull=never","--network=none",
                "--entrypoint","/bin/sh",candidate["candidate_image_id"],"-ec",
                "test \"$(cat /var/lib/appsec-ci/data/sentinel)\" = sentinel"],check=True,timeout=60)
            subprocess.run(["docker","run","--rm","--pull=never","--network=none",candidate["candidate_image_id"],"/bin/sh","-ec","apk --version && busybox true"],check=True,timeout=60)
            print("Real signed APK download and offline upgrade passed:",len(plan["updates"]))
            backport_trial.cleanup(candidate)
            candidate=None
            from appsecctl import severity_scope
            target=next((n for n in ("libssl3","busybox","musl") if n in plan["updates"]),sorted(plan["updates"])[0])
            scoped={**report,"_appsec":{"image_id":image,"scope":severity_scope.FOCUSED},
                    "Results":[{"Class":"os-pkgs","Type":"alpine","Vulnerabilities":[
                        {"PkgName":target,"InstalledVersion":before["packages"][target]["version"],"Severity":"HIGH","VulnerabilityID":"CVE-2099-1111"}]}]}
            with patch.object(apk.audit,"verified",return_value=True):
                candidate,plan=apk.build(image,scoped,root)
            assert candidate and target in plan["updates"],plan
            assert plan["target_packages"]==[target]
            apk.validate_after(before,apk.inventory(candidate["candidate_image_id"],release),plan["updates"])
            assert apk.inventory(image,release)==before
            print("Real targeted Alpine signed offline transaction:",target,len(plan["updates"]))

    finally:
        backport_trial.cleanup(candidate)
        subprocess.run(["docker","rm","-fv",container],check=False,timeout=30)
        subprocess.run(["docker","image","rm",fixture],check=False,timeout=30)

if __name__=="__main__":
    main()
