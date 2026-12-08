#!/usr/bin/env python3
"""Prepare a local disposable Debian builder using exact signed DSC dependencies.

Only authenticated APT packages execute maintainer scripts here. Source
packaging code is not executed. Use an isolated lab VM with egress policy.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tempfile
import uuid

SCRIPTS=Path(__file__).resolve().parent
sys.path.insert(0,str(SCRIPTS.parent/"runner"))
from appsecctl import apt_optimization as apt, package_mirrors, scan_evidence

ID=re.compile(r"sha256:[a-f0-9]{64}")
TAG=re.compile(r"appsec-lab/source-builder:[a-f0-9]{32}")
TOOLS=("ca-certificates","python3","dpkg-dev","gpgv","git","xz-utils",
       "build-essential","debhelper","fakeroot","binutils")
INSTALL=r'''
test "$mode" = builder
test "$#" = 1
test "$1" = /appsec-source.dsc
export DEBIAN_FRONTEND=noninteractive
export DEB_BUILD_PROFILES=""
created_policy=no
if test ! -e /usr/sbin/policy-rc.d && test ! -L /usr/sbin/policy-rc.d; then
  printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d
  chmod 755 /usr/sbin/policy-rc.d
  created_policy=yes
fi
cleanup() {
  if test "$created_policy" = yes; then rm -f /usr/sbin/policy-rc.d; fi
  rm -rf "$work"
}
trap cleanup EXIT
apt-get -y --no-install-recommends --no-remove install ca-certificates python3 dpkg-dev gpgv git xz-utils build-essential debhelper fakeroot binutils
# Local signed DSC, never the repository's currently selected source version.
apt-get -y --no-install-recommends --no-remove build-dep "$1"
dpkg-checkbuilddeps "$1"
test -z "$(dpkg --audit)"
'''
CHECK=r'''
set -eu
export LC_ALL=C
export DEB_BUILD_PROFILES=""
. /etc/os-release
test "$ID" = debian
test "$VERSION_ID" = "$1"
test "$(dpkg --print-architecture)" = amd64
dpkg-checkbuilddeps /appsec-source.dsc
for tool in python3 dpkg-source dpkg-buildpackage gpgv git readelf; do
    command -v "$tool" >/dev/null
done
dpkg-query -W -f='${binary:Package}\t${Version}\t${db:Status-Status}\n'
'''.replace(r"\$", "$")


def remove_tag(tag,image):
    if not TAG.fullmatch(tag) or not ID.fullmatch(image):
        return False
    try:
        if scan_evidence.local_image_id(tag)!=image:
            return False
        subprocess.run(["docker","image","rm",tag],check=True,timeout=30,
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        return True
    except (OSError,RuntimeError,subprocess.SubprocessError):
        return False


def verify_builder(image,base_info,dsc,release):
    info=apt.inspect(image)
    layers=base_info["RootFS"]["Layers"]
    observed=info["RootFS"]["Layers"]
    if not layers or observed[:len(layers)]!=layers:
        raise ValueError("Prepared builder lineage mismatch")
    trial=runpy.run_path(str(SCRIPTS/"source-patch-trial.py"))
    name="appsec-builder-check-"+uuid.uuid4().hex
    try:
        raw=apt.run(["docker","run","--rm","--pull=never","--name",name,"--network","none",
            "--read-only","--user","65534:65534","--cap-drop","ALL",
            "--security-opt","no-new-privileges:true","--pids-limit","96","--memory","512m","--cpus","2",
            *trial["mount"](dsc,"/appsec-source.dsc"),"--entrypoint","/bin/sh",image,
            "-ec",CHECK,"lab",release],120)
    finally:
        subprocess.run(["docker","rm","-f",name],check=False,timeout=30,
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    if len(raw)>2*1024*1024:
        raise ValueError("Builder inventory output exceeds limit")
    packages={}
    for line in raw.splitlines():
        p,v,status=line.split("\t")
        if status!="installed":
            continue
        if (not re.fullmatch(r"[a-z0-9][a-z0-9+.-]*(?::[a-z0-9-]+)?",p)
                or not re.fullmatch(r"[0-9][A-Za-z0-9.+:~-]{0,191}",v) or p in packages):
            raise ValueError("Invalid builder inventory identity")
        packages[p]=v
    if not packages or len(packages)>10000:
        raise ValueError("Invalid builder inventory count")
    return dict(sorted(packages.items()))


def provision_once(base,base_info,release,dsc,endpoints):
    acquire=runpy.run_path(str(SCRIPTS/"source-acquire.py"))
    trial=runpy.run_path(str(SCRIPTS/"source-patch-trial.py"))
    name="appsec-builder-prepare-"+uuid.uuid4().hex
    tag="appsec-lab/source-builder:"+uuid.uuid4().hex
    image=None
    try:
        apt.run(["docker","create","--pull=never","--name",name,"--network",apt.package_network(),
            "--user","0:0","--security-opt","no-new-privileges:true",
            "--pids-limit","256","--memory","3g","--cpus","2",
            *trial["mount"](dsc,"/appsec-source.dsc"),"--entrypoint","/bin/sh",base,
            "-ec",acquire["APT_SETUP"]+INSTALL,"lab",release,*endpoints,"builder","/appsec-source.dsc"],60)
        apt.run(["docker","start","-a",name],1200,capture=False)
        apt.run(["docker","commit","--pause=false","--change","ENTRYPOINT []",
                 "--change",'CMD ["/bin/false"]',name,tag],180)
        image=scan_evidence.local_image_id(tag)
        packages=verify_builder(image,base_info,dsc,release)
        return {"builder_tag":tag,"builder_image_id":image,"installed_packages":packages,
                "offline_build_dependency_check":True}
    except BaseException:
        if image is not None:
            remove_tag(tag,image)
        raise
    finally:
        subprocess.run(["docker","rm","-f",name],check=False,timeout=30,
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)


def prepare(base,contract,dsc,keyring,fingerprint,mirror_names):
    gate=runpy.run_path(str(SCRIPTS/"source-build-target.py"))
    contract=gate["validate"](contract,contract["source"],contract["source_version"])
    if contract["architecture"]!="amd64":
        raise ValueError("Only amd64 builder preparation supported")
    base_info=apt.inspect(base)
    if base==contract["target_image_id"]:
        raise ValueError("Builder base must not be the remediation target")
    acquire=runpy.run_path(str(SCRIPTS/"source-acquire.py"))
    catalog=acquire["authorized"](mirror_names)
    verifier=runpy.run_path(str(SCRIPTS/"verify-source-bundle.py"))
    evidence=verifier["verify"](dsc,keyring,fingerprint,contract["source"],contract["source_version"])
    # Copy only the already authenticated DSC metadata to the provisioning
    # container. Do not mount its source tree, patches, or host credentials.
    with tempfile.TemporaryDirectory(prefix="appsec-builder-dsc-") as tmp:
        root=Path(tmp)
        signed=root/"signed.dsc"
        with Path(dsc).open("rb") as stream:
            raw=stream.read(1024*1024+1)
        if len(raw)>1024*1024 or hashlib.sha256(raw).hexdigest()!=evidence["dsc_sha256"]:
            raise ValueError("DSC changed during staging")
        signed.write_bytes(raw)
        # dpkg-checkbuilddeps rejects a clearsigned control file; use only
        # the cleartext returned by another pinned signature verification.
        clear=verifier["verify_signature"](signed,keyring,fingerprint,root)
        if verifier["manifest"](clear,contract["source"],contract["source_version"])!=evidence["archives"]:
            raise ValueError("Verified DSC manifest changed")
        staged=root/"source.dsc"
        staged.write_text(clear,encoding="utf-8")
        staged.chmod(0o444)
        control_sha256=hashlib.sha256(staged.read_bytes()).hexdigest()
        result,mirror,_,attempts=package_mirrors.try_ordered(catalog,
            lambda name,endpoints:provision_once(base,base_info,contract["release"],staged,endpoints))
    return {"schema":"appsec.source-builder-preparation/v1","status":"builder_prepared",
            "base_image_id":base,"target_contract":contract,"source_dsc_sha256":evidence["dsc_sha256"],
            "verified_dependency_control_sha256":control_sha256,
            "region":package_mirrors.region(),"mirror":mirror,"mirror_attempts":attempts,
            **result,"apt_authenticated_dependencies":True,
            "independent_dependency_archive_digest_binding":False,
            "source_packaging_code_executed":False,"verified_fix_count":None,
            "publication_authorized":False}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("base-image","fingerprint"):
        p.add_argument("--"+k,required=True)
    for k in ("dsc","keyring","target-contract"):
        p.add_argument("--"+k,type=Path,required=True)
    p.add_argument("--mirror",action="append",required=True)
    p.add_argument("--allow-lab-builder",action="store_true",required=True)
    a=p.parse_args()
    os.umask(0o077)
    helper=runpy.run_path(str(SCRIPTS/"source-binary-inspect.py"))
    try:
        result=prepare(a.base_image,helper["read_json"](a.target_contract,65536),a.dsc,a.keyring,a.fingerprint,a.mirror)
    except (OSError,ValueError,KeyError,TypeError,RuntimeError,subprocess.SubprocessError) as exc:
        result={"schema":"appsec.source-builder-preparation/v1","status":"review_required",
                "reason":str(exc)[:512],"verified_fix_count":None,"publication_authorized":False}
    print(json.dumps(result,indent=2))
    return 0 if result["status"]=="builder_prepared" else 2


if __name__=="__main__":
    sys.exit(main())
