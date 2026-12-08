#!/usr/bin/env python3
"""Acquire exact Debian lab inputs from explicitly approved package mirrors.

Never build, extract source, install packages or run the target image.
Use a dedicated lab host, trusted acquisition image and pinned upload keys.
"""
import argparse
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import sys
import tempfile
import uuid

SCRIPTS=Path(__file__).resolve().parent
sys.path.insert(0,str(SCRIPTS.parent/"runner"))
from appsecctl import apt_optimization as apt, package_mirrors as mirrors

APT_SETUP=r'''
set -eu
export LC_ALL=C
. /etc/os-release
test "$ID" = debian
test "$VERSION_ID" = "$1"
test "$(dpkg --print-architecture)" = amd64
main="$2"; security="$3"; mode="$4"; shift 4
case "$VERSION_ID" in 12) suite=bookworm;; 13) suite=trixie;; *) exit 21;; esac
key=/usr/share/keyrings/debian-archive-keyring.pgp
test -f "$key" || key=/usr/share/keyrings/debian-archive-keyring.gpg
test -f "$key"
work=$(mktemp -d)
chmod 755 "$work"
mkdir -p "$work/empty" "$work/lists/partial" "$work/cache" /tmp/appsec-input
for kind in deb deb-src; do
    printf '%s [signed-by=%s] %s %s main\n' "$kind" "$key" "$main" "$suite"
    printf '%s [signed-by=%s] %s %s-updates main\n' "$kind" "$key" "$main" "$suite"
    printf '%s [signed-by=%s] %s %s-security main\n' "$kind" "$key" "$security" "$suite"
    printf '%s [signed-by=%s] %s %s-backports main\n' "$kind" "$key" "$main" "$suite"
done > "$work/sources"
cat > "$work/apt.conf" <<EOF
Dir::Etc::parts "$work/empty";
Dir::Etc::main "/dev/null";
Dir::Etc::sourcelist "$work/sources";
Dir::Etc::sourceparts "$work/empty";
Dir::Etc::preferences "/dev/null";
Dir::Etc::preferencesparts "$work/empty";
Dir::State::lists "$work/lists";
Dir::Cache "$work/cache";
Acquire::Languages "none";
Acquire::Retries "1";
Acquire::https::Timeout "30";
Acquire::https::AllowRedirect "false";
Acquire::http::AllowRedirect "false";
Acquire::Check-Valid-Until "true";
Acquire::AllowInsecureRepositories "false";
Acquire::https::Verify-Peer "true";
Acquire::https::Verify-Host "true";
APT::Get::AllowUnauthenticated "false";
APT::Update::Error-Mode "any";
EOF
export APT_CONFIG="$work/apt.conf"
if test "$mode" = reference; then
    # Other-release source indices ONLY. Never add binary sources from
    # another release to the dependency builder or target transaction.
    ref_suite="$1"; shift
    case "$ref_suite" in trixie|forky) ;; *) exit 21;; esac
    printf 'deb-src [signed-by=%s] %s %s main\n' "$key" "$main" "$ref_suite" > "$work/sources"
fi
apt-get update >&2
'''

SCRIPT=APT_SETUP+r'''
cd /tmp/appsec-input
case "$mode" in
 source|reference) apt-get source --download-only --only-source "$@" ;;
 binary) apt-get download "$@" ;;
 *) exit 21 ;;
esac
'''
MAX_TOTAL=1024*1024*1024


def authorized(selected):
    if not selected or len(selected)!=len(set(selected)):
        raise ValueError("Explicit unique ordered mirror names required")
    for name in selected:
        mirrors.require_debian(name)
    return {name:mirrors.available_debian()[name] for name in selected}


def absent(exc):
    # Only exact package/version absence. Signature, TLS and hash errors
    # are never interpreted as absence or a reason to switch trust domains.
    message=str(exc.stderr or "")
    lines=[line for line in message.splitlines() if line.startswith("E: ")]
    return bool(lines) and all(re.fullmatch(
        r"E: (?:Can not find version '[^']+' of package '[^']+'|Unable to find a source package for [A-Za-z0-9+.-]+|Version '[^']+' for '[^']+' was not found|Unable to locate package [A-Za-z0-9+.:=-]+)",line)
        for line in lines)


def acquire_once(image,release,endpoints,mode,pins,dest):
    name="appsec-source-acquire-"+uuid.uuid4().hex
    try:
        apt.run(["docker","create","--pull=never","--name",name,"--network",apt.package_network(),
                 "--user","0:0","--security-opt","no-new-privileges:true","--pids-limit","96",
                 "--memory","1g","--cpus","2","--entrypoint","/bin/sh",image,
                 "-ec",SCRIPT,"lab",release,*endpoints,mode,*pins],60)
        apt.run(["docker","start","-a",name],600)
        # Only the trusted acquisition image executes, not any target package.
        apt.run(["docker","cp",name+":/tmp/appsec-input/.",str(dest)],180)
        files=list(dest.iterdir())
        if (not 1<=len(files)<=128 or any(p.is_symlink() or not p.is_file() or
               not 0<p.stat().st_size<=512*1024*1024 for p in files)
                or sum(p.stat().st_size for p in files)>MAX_TOTAL):
            raise ValueError("Downloaded input exceeds file or size policy")
    finally:
        subprocess.run(["docker","rm","-f",name],check=False,timeout=30,
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)


def ordered(image,release,catalog,mode,pins,dest,check):
    attempts=[]
    for name,endpoints in catalog.items():
        dest.mkdir(mode=0o700)
        try:
            acquire_once(image,release,endpoints,mode,pins,dest)
            result=check(dest)
        except (subprocess.CalledProcessError,subprocess.TimeoutExpired) as exc:
            # Only failures during acquisition qualify. Verification failures
            # are converted to ValueError by check() below.
            if not (mirrors.transport_error(exc) or
                    (isinstance(exc,subprocess.CalledProcessError) and absent(exc))):
                raise
            attempts.append({"mirror":name,"status":"exact_version_unavailable" if isinstance(exc,subprocess.CalledProcessError) and absent(exc) else "transport_unavailable"})
            shutil.rmtree(dest)
            continue
        attempts.append({"mirror":name,"status":"acquired"})
        return result,attempts
    raise ValueError("No exact input on approved mirrors: "+json.dumps(attempts,separators=(",",":")))


def source_check(folder,source,version,keyring,fingerprint):
    verify=runpy.run_path(str(SCRIPTS/"verify-source-bundle.py"))["verify"]
    files=list(folder.glob("*.dsc"))
    if len(files)!=1:
        raise ValueError("Exactly one DSC required")
    try:
        evidence=verify(files[0],keyring,fingerprint,source,version)
    except subprocess.SubprocessError as exc:
        raise ValueError("Source signature verification failed") from exc
    if {p.name for p in folder.iterdir()}!={files[0].name,*evidence["archives"]}:
        raise ValueError("Unexpected source bundle files")
    return {"dsc":files[0].name,"verification":evidence}


def baseline_check(folder,contract):
    inspector=runpy.run_path(str(SCRIPTS/"source-build-gate.py"))["inspect_deb"]
    gate=runpy.run_path(str(SCRIPTS/"source-build-target.py"))
    pins=gate["baseline_versions"](contract)
    rows=[]
    for path in sorted(folder.iterdir()):
        if not path.name.endswith(".deb"):
            raise ValueError("Unexpected baseline input")
        try:
            row=inspector(path,contract["source"],None,contract["architecture"],source_version=contract["source_version"]) if gate["mixed_versions"](contract) else inspector(path,contract["source"],contract["source_version"],contract["architecture"])
            if pins.get((row["package"],row["architecture"]))!=row["version"]:
                raise ValueError("Baseline version differs from contract")
        except subprocess.SubprocessError as exc:
            raise ValueError("Baseline binary metadata rejected") from exc
        rows.append({k:row[k] for k in ("package","architecture","version","file","sha256")})
    keys={(r["package"],r["architecture"]) for r in rows}
    if len(rows)!=len(keys) or keys!={(r["package"],r["architecture"]) for r in contract["required_binaries"]}:
        raise ValueError("Incomplete or unexpected baseline archive identities")
    manifest={"target_contract":contract,"binaries":rows}
    (folder/"baseline.json").write_text(json.dumps(manifest,indent=2),encoding="utf-8")
    return manifest


def prepare(a):
    gate=runpy.run_path(str(SCRIPTS/"source-build-target.py"))
    reader=runpy.run_path(str(SCRIPTS/"source-binary-inspect.py"))["read_json"]
    raw=reader(a.target_contract,65536)
    contract=gate["validate"](raw,raw["source"],raw["source_version"])
    if contract["architecture"]!="amd64":
        raise ValueError("Only amd64 acquisition currently supported")
    version,source,release=contract["source_version"],contract["source"],contract["release"]
    if not gate["VERSION"].fullmatch(a.reference_version):
        raise ValueError("Invalid reference version")
    if subprocess.run(["dpkg","--compare-versions",version,"lt",a.reference_version],timeout=10).returncode:
        raise ValueError("Explicit newer reference version required")
    apt.inspect(a.acquisition_image)
    from appsecctl import source_reference_selection as selection
    reference_suite=getattr(a,"reference_suite",None) or selection.SUITES[release]
    newer={suite for rel,suite in selection.SUITES.items() if int(rel)>int(release)}
    if reference_suite!=selection.SUITES[release] and reference_suite not in newer:
        raise ValueError("Unsupported reference source suite")
    reference_mode="source" if reference_suite==selection.SUITES[release] else "reference"
    reference_pins=([reference_suite] if reference_mode=="reference" else [])+[source+"="+a.reference_version]
    catalog=authorized(a.mirror)
    # Stage privately. The final destination appears only after all checks.
    output=a.output.resolve()
    if output.exists():
        raise ValueError("New output directory required")
    with tempfile.TemporaryDirectory(prefix=".appsec-acquire-",dir=output.parent) as tmp:
        root=Path(tmp)/"inputs";root.mkdir(mode=0o700)
        original,oa=ordered(a.acquisition_image,release,catalog,"source",[source+"="+version],root/"original",
                            lambda p:source_check(p,source,version,a.original_keyring,a.original_fingerprint))
        reference,ra=ordered(a.acquisition_image,release,catalog,reference_mode,reference_pins,root/"reference",
                             lambda p:source_check(p,source,a.reference_version,a.reference_keyring,a.reference_fingerprint))
        pins=[r["package"]+(":"+r["architecture"] if r["architecture"]!="all" else "")+"="+r.get("binary_version",version)
              for r in contract["required_binaries"]]
        baseline,ba=ordered(a.acquisition_image,release,catalog,"binary",pins,root/"baseline",
                            lambda p:baseline_check(p,contract))
        receipt={"schema":"appsec.source-input-acquisition/v1","status":"exact_inputs_acquired",
                 "target_contract":contract,"reference_version":a.reference_version,"reference_suite":reference_suite,
                 "cross_release_binary_installation_authorized":False,
                 "region":mirrors.region(),"approved_mirror_priority":list(catalog),
                 "original":original,"reference":reference,"baseline":baseline,
                 "mirror_attempts":{"original":oa,"reference":ra,"baseline":ba},
                 "apt_authenticated_acquisition":True,"independent_index_digest_binding":False,
                 "patch_selection_performed":False,"build_authorized":False,
                 "verified_fix_count":None,"publication_authorized":False}
        (root/"acquisition.json").write_text(json.dumps(receipt,indent=2),encoding="utf-8")
        (root/"target-contract.json").write_text(json.dumps(contract,indent=2),encoding="utf-8")
        # Private output requires operator staging for unprivileged bind mounts.
        root.rename(output)
    return receipt


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("target-contract","original-keyring","reference-keyring","output"):
        p.add_argument("--"+k,required=True,type=Path)
    for k in ("acquisition-image","original-fingerprint","reference-fingerprint","reference-version"):
        p.add_argument("--"+k,required=True)
    p.add_argument("--mirror",action="append",required=True)
    p.add_argument("--reference-suite",choices=("bookworm","trixie","forky"),help="Explicit source-only reference suite")
    p.add_argument("--allow-lab-acquisition",action="store_true",required=True)
    a=p.parse_args()
    os.umask(0o077)
    try:
        receipt=prepare(a)
    except (OSError,ValueError,RuntimeError,KeyError,TypeError,subprocess.SubprocessError) as exc:
        receipt={"schema":"appsec.source-input-acquisition/v1","status":"review_required",
                 "reason":str(exc)[:512],"build_authorized":False,
                 "verified_fix_count":None,"publication_authorized":False}
    print(json.dumps(receipt,indent=2))
    return 0 if receipt["status"]=="exact_inputs_acquired" else 2


if __name__=="__main__":
    sys.exit(main())
