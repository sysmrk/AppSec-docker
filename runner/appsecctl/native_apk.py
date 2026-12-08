"""Opt-in Alpine 3.22 / APK v2 local-only signed native transaction."""
from datetime import date
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from uuid import uuid4

from . import alpine_discovery as discovery, approved_binaries as ab
from . import apt_optimization as apt, backport_trial, independent_scan, job_watch
from . import native_apt, remediation_audit as audit, severity_scope, alpine_db_identity
from .workflow_control import StopRequested

RELEASE="3.22"
SUPPORTED={"3.22":("2",date(2027,5,1)),"3.23":("3",date(2027,11,1)),"3.24":("3",date(2028,6,1))}
ROOT=Path("/vendor-snapshots")
NAME=re.compile(r"[A-Za-z0-9][A-Za-z0-9+_.-]{0,127}")
VERSION=re.compile(r"[0-9][A-Za-z0-9+_.~-]{0,191}")
KEY=re.compile(r"[A-Za-z0-9@._+-]{1,160}\.rsa\.pub")
MAX_BYTES=512*1024*1024

def enabled():
    return os.getenv("APPSEC_V4_APK_TRIAL","false").lower()=="true"

def release_for(report):
    info=(report.get("Metadata") or {}).get("OS") or {}
    release=".".join(str(info.get("Name","")).split(".")[:2])
    return release if info.get("Family")=="alpine" and release in SUPPORTED and date.today()<SUPPORTED[release][1] else None

def supports(report):
    return release_for(report) is not None

def digest(path):
    h=hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda:stream.read(1024*1024),b""):
            h.update(block)
    return h.hexdigest()

@contextmanager
def checked_stage(code,detail):
    """Preserve a fixed diagnostic without exposing arbitrary tool output."""
    try:
        yield
    except StopRequested:
        raise
    except (OSError,ValueError,RuntimeError,TypeError,KeyError,subprocess.SubprocessError) as exc:
        raise RuntimeError(code+": "+detail) from exc


def policy(root=ROOT,release=RELEASE):
    if release not in SUPPORTED:
        raise ValueError("Unsupported Alpine key scope")
    prefix="alpine-keys" if release==RELEASE else "alpine-"+release+"-keys"
    path=root/(prefix+".json")
    if not path.exists():
        raise RuntimeError("APK_KEY_POLICY_MISSING: Required release-specific operator trust manifest is missing")
    data=ab.read_bounded(path,65536)
    doc=json.loads(data)
    if not isinstance(doc,dict) or set(doc)!={"schema","release","keys"} or doc["schema"]!="appsec.alpine-keys/v1" or doc["release"]!=release:
        raise ValueError("Invalid Alpine trust policy")
    keys=doc["keys"]
    if not isinstance(keys,dict) or not 1<=len(keys)<=32:
        raise ValueError("Alpine signing keys required")
    content={}
    for name,sha in keys.items():
        if not KEY.fullmatch(name) or not isinstance(sha,str) or not ab.DIGEST.fullmatch(sha):
            raise ValueError("Invalid Alpine key identity")
        raw=ab.read_bounded(root/prefix/name,65536)
        if hashlib.sha256(raw).hexdigest()!=sha:
            raise ValueError("Alpine key digest mismatch")
        content[name]=raw
    return hashlib.sha256(data).hexdigest(),content

def inventory(image,release=RELEASE):
    output=apt.container(image,r'''
export LC_ALL=C
test "$(cut -d. -f1,2 /etc/alpine-release)" = "$1"
test "$(apk --print-arch)" = x86_64
apk --version | grep -Eq "(^| )$2\\.[0-9]"
awk -F: '/^P:/{p=substr($0,3)} /^V:/{v=substr($0,3)} /^A:/{a=substr($0,3)} /^o:/{o=substr($0,3)} /^T:/{virtual=(substr($0,3)=="virtual meta package")}
  /^$/{if(p!=""){print p "\t" v "\t" a "\t" o "\t" (virtual?1:0)};p=v=a=o="";virtual=0} END{if(p!=""){print p "\t" v "\t" a "\t" o "\t" (virtual?1:0)}}' /lib/apk/db/installed
printf '@@WORLD\t'; sha256sum /etc/apk/world | cut -d' ' -f1
printf '@@REPOSITORIES\t'; sha256sum /etc/apk/repositories | cut -d' ' -f1
''',[release,SUPPORTED[release][0]])
    return parse_inventory(output)

def parse_inventory(output):
    rows={}
    state={}
    for line in output.splitlines():
        parts=line.split("\t")
        if len(parts)==2 and parts[0] in ("@@WORLD","@@REPOSITORIES"):
            if parts[0] in state or not ab.DIGEST.fullmatch(parts[1]):
                raise ValueError("Ambiguous APK config evidence")
            state[parts[0]]=parts[1]
        elif len(parts) in (3,5):
            name,version,arch=parts[:3]
            virtual=(len(parts)==5 and parts[3]=="" and parts[4]=="1"
                     and alpine_db_identity.virtual_name(name) and arch=="noarch")
            if (name in rows or not (NAME.fullmatch(name) or virtual)
                    or not VERSION.fullmatch(version) or arch not in ("x86_64","noarch")):
                raise ValueError("Invalid APK package inventory")
            rows[name]={"version":version,"architecture":arch}
            if virtual:
                rows[name]["virtual"]=True
        else:
            raise ValueError("Unexpected APK inventory")
    if not rows or len(rows)>2000 or len(state)!=2:
        raise ValueError("Incomplete APK inventory")
    return {"packages":rows,"world_sha256":state["@@WORLD"],"repositories_sha256":state["@@REPOSITORIES"]}

def focused_targets(report,image,rows):
    if report["_appsec"]["image_id"]!=image:
        raise ValueError("Alpine report identity mismatch")
    severity_scope.validate(report)
    targets=[t for t in report["Results"] if t.get("Class")=="os-pkgs" and t.get("Type")=="alpine"]
    if len(targets)!=1:
        raise ValueError("Expected one Alpine OS target")
    selected=set()
    for finding in targets[0].get("Vulnerabilities") or []:
        name=finding["PkgName"]
        if not NAME.fullmatch(name) or name not in rows or rows[name]["version"]!=finding["InstalledVersion"]:
            raise ValueError("Unmatched HIGH/CRITICAL Alpine package identity")
        selected.add(name)
    if not selected:
        raise audit.scan_evidence.NoFixableOS("No HIGH/CRITICAL Alpine OS targets")
    return sorted(selected)


def changes(output,rows):
    parsed=discovery.parse(output)
    if parsed["status"]!="completed":
        raise ValueError("APK simulation contains unsupported actions: "+str(parsed.get("blockers"))+"; bounded output: "+output[-2048:])
    result={}
    for c in parsed["candidates"]:
        n=c["package"]; old=c["before"]; new=c["candidate"]
        if n not in rows or rows[n]["version"]!=old or not VERSION.fullmatch(new):
            raise ValueError("APK plan inventory mismatch")
        result[n]={"before":old,"after":new}
    return result

# The networked disposable container stages one signed index and exact archives.
# Trust is supplied by the operator; do not use the image's key store.
STAGE=r'''
export LC_ALL=C
unset SSL_NO_VERIFY_HOSTNAME
. /etc/os-release
test "$ID" = alpine
test "$(cut -d. -f1,2 /etc/alpine-release)" = "$1"
test "$(apk --print-arch)" = x86_64
apk --version | grep -Eq "(^| )$2\\.[0-9]"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
test ! -e /tmp/appsec-apk-output
mkdir -p "$work/cache" /tmp/appsec-apk-output/x86_64
repository="$3/v$1/main"
release_format="$2"
shift 3
printf '%s\n' "$repository" > "$work/repositories"
apk_safe() {
    apk --keys-dir /tmp/appsec-apk-keys --repositories-file "$work/repositories" --cache-dir "$work/cache" --no-progress "$@"
}
echo "APK_STAGE: update signed index" >&2
apk_safe update >&2
echo "APK_STAGE: preserve signed index" >&2
if test "$release_format" = 2; then
    # Keep positional parameters as the requested package roots.
    index_count=0
    for index in "$work/cache"/APKINDEX.*.tar.gz; do
        test -f "$index"
        index_count=$((index_count+1))
        cp "$index" /tmp/appsec-apk-output/x86_64/APKINDEX.tar.gz
    done
    test "$index_count" -eq 1
else
    # APK v3 on these releases still serves signed v2 index/package format.
    # The local APK solver validates that index; never bypass signature checks.
    wget -q -O /tmp/appsec-apk-output/x86_64/APKINDEX.tar.gz "$repository/x86_64/APKINDEX.tar.gz"
fi
printf '%s\n' /tmp/appsec-apk-output > "$work/local-repositories"
echo "APK_STAGE: simulate transaction against frozen local index" >&2
if test "$release_format" = 3 && test "$#" -gt 0; then
    apk --keys-dir /tmp/appsec-apk-keys --repositories-file "$work/local-repositories" --cache-dir "$work/cache" --no-network --no-progress add --simulate --upgrade "$@" > "$work/plan"
else
    apk --keys-dir /tmp/appsec-apk-keys --repositories-file "$work/local-repositories" --cache-dir "$work/cache" --no-network --no-progress upgrade --simulate --no-self-upgrade "$@" > "$work/plan"
fi
cat "$work/plan"
echo '@@COMPLETE'
echo "APK_STAGE: validate transaction" >&2
# Only fetch recognizable upgrades, never resolve extra packages.
awk '/^\([[:space:]]*[0-9]+\/[0-9]+\)[[:space:]]/ {
  sub(/^\([[:space:]]*[0-9]+\/[0-9]+\)[[:space:]]+/, "");
  if ($1!="Upgrading" || NF!=5 || $4!="->") exit 1;
  v=$5;sub(/\)$/,"",v);print $2 "=" v
}' "$work/plan" > "$work/pins"
count=$(wc -l < "$work/pins")
test "$count" -le 128
if test "$count" -eq 0; then exit 0; fi
for pin in $(cat "$work/pins"); do
    name=${pin%%=*}; ver=${pin#*=}
    old=$(awk -v n="$name" '/^P:/{p=substr($0,3)} /^V:/ && p==n {print substr($0,3)}' /lib/apk/db/installed)
    test -n "$old"
    test "$(apk version -t "$old" "$ver")" = '<'
    echo "APK_STAGE: fetch exact archive" >&2
    # APK v2 fetch takes package names, not name=version constraints.
    # Fail closed if the selected remote archive changed since simulation.
    apk_safe fetch --output /tmp/appsec-apk-output/x86_64 "$name" >&2
    test -s "/tmp/appsec-apk-output/x86_64/$name-$ver.apk"
done
apk --keys-dir /tmp/appsec-apk-keys verify /tmp/appsec-apk-output/x86_64/*.apk >&2
test "$(du -sk /tmp/appsec-apk-output | cut -f1)" -le 524288
'''

def missing_signed_index(exc,repository,release):
    """Only the observed APK v3 initial index HTTP 404 is eligible.

    Never interpret a later fetch, signature, TLS or solver failure as
    mirror absence. Unexpected/mixed diagnostics remain fail-closed.
    """
    if not isinstance(exc,subprocess.CalledProcessError) or exc.stdout:
        return False
    url=repository+"/v"+release+"/main/x86_64/APKINDEX.tar.gz"
    lines=[line.strip() for line in str(exc.stderr or "").splitlines() if line.strip()]
    return (len(lines)==3 and lines[0]=="APK_STAGE: update signed index"
            and lines[1]=="WARNING: updating and opening "+url+": HTTP 404: Not Found"
            and re.fullmatch(r"1 unavailable, 0 stale; [0-9]+ distinct packages available",lines[2]) is not None)


def stage(image,keys,dest,rows,release=RELEASE,*,repository=None,targets=None):
    if targets is not None and (not targets or any(not NAME.fullmatch(n) or n not in rows for n in targets)):
        raise ValueError("Invalid Alpine package roots")
    repository=repository or next(iter(apt.package_mirrors.alpine().values()))
    if repository not in apt.package_mirrors.alpine().values():
        raise ValueError("Alpine mirror not allowed in active region")
    name="appsec-apk-stage-"+uuid4().hex
    try:
        with tempfile.TemporaryDirectory(prefix="appsec-apk-keys-") as tmp:
            keydir=Path(tmp)/"keys";keydir.mkdir()
            for k,data in keys.items():
                (keydir/k).write_bytes(data)
            apt.run(["docker","create","--name",name,"--pull=never","--network",apt.package_network(),"--user","0:0",
                     "--security-opt","no-new-privileges:true","--pids-limit","128","--memory","1g",
                     "--entrypoint","/bin/sh",image,"-ec",STAGE,"stage",release,SUPPORTED[release][0],repository,*(targets or [])],60)
            apt.run(["docker","cp",str(keydir),name+":/tmp/appsec-apk-keys"],30)
            try:
                output=apt.run(["docker","start","-a",name],420)
            except subprocess.CalledProcessError as exc:
                if missing_signed_index(exc,repository,release):
                    raise apt.package_mirrors.SignedIndexUnavailable(
                        "Approved Alpine mirror has no signed index for the requested release and architecture") from exc
                if apt.package_mirrors.transport_error(exc):
                    raise
                # CI prints the bounded diagnostic; worker safe_message sanitizes it.
                raise RuntimeError("APK staging failed: "+str(exc.stderr or "")[-4096:]) from exc
            if apt.run(["docker","inspect","--format","{{.State.ExitCode}}",name]).strip()!="0":
                raise ValueError("APK staging failed")
            updates=changes(output,rows)
            if updates:
                apt.run(["docker","cp",name+":/tmp/appsec-apk-output/.",str(dest)],180)
            return updates
    finally:
        # Docker create allocates anonymous volumes for declared data paths.
        # This is our unique disposable staging container, never a workload.
        subprocess.run(["docker","rm","-fv",name],check=False,timeout=30,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)

def verify_stage(dest,updates):
    arch=dest/"x86_64"
    if arch.is_symlink() or not arch.is_dir() or set(p.name for p in dest.iterdir())!={"x86_64"}:
        raise ValueError("Unexpected APK stage layout")
    names={"APKINDEX.tar.gz",*(n+"-"+v["after"]+".apk" for n,v in updates.items())}
    paths=list(arch.iterdir())
    if {p.name for p in paths}!=names or any(p.is_symlink() or not p.is_file() or not 0<p.stat().st_size<=MAX_BYTES for p in paths) or sum(p.stat().st_size for p in paths)>MAX_BYTES:
        raise ValueError("APK archive set or size mismatch")
    return {p.name:digest(p) for p in paths}

def validate_after(before,after,updates):
    expected={n:{**v,"version":updates.get(n,{}).get("after",v["version"])} for n,v in before["packages"].items()}
    if after["packages"]!=expected or any(before[k]!=after[k] for k in ("world_sha256","repositories_sha256")):
        raise ValueError("APK inventory or configuration differs from exact plan")

# Explicit application-data paths only; never permit a VOLUME over the
# APK database, keys, shell, installed binaries, or staging directories.
# Add new application paths only after reviewing the runtime contract.
DATA_VOLUMES=("/var/lib/postgresql/data","/var/lib/postgresql","/var/lib/mysql",
              "/data","/var/lib/redis","/var/lib/appsec-ci/data")

def inspect(image):
    with checked_stage("APK_IMAGE_CONFIG_UNSUPPORTED",
                       "Local image identity, platform or declared volume is outside the approved Alpine data-volume scope"):
        return apt.inspect(image,allowed_volume_paths=DATA_VOLUMES)

def build(image,report,root=ROOT):
    if not supports(report) or not audit.verified({"status":"success","raw_report":report}) or report["_appsec"]["image_id"]!=image:
        raise ValueError("Verified supported Alpine report required")
    base=inspect(image)
    if base["Config"].get("User") not in ("","root","0","0:0",None):
        raise ValueError("Root-default Alpine images only")
    release=release_for(report)
    prefix="alpine-keys" if release==RELEASE else "alpine-"+release+"-keys"
    if not (root/(prefix+".json")).exists():
        raise RuntimeError("APK_KEY_POLICY_MISSING: Required release-specific operator trust manifest is missing")
    with checked_stage("APK_KEY_POLICY_INVALID","Pinned signing key manifest or key file failed validation"):
        trust,keys=policy(root,release)
    with checked_stage("APK_INVENTORY_INVALID","Local image release, APK version, architecture or installed package inventory failed verification"):
        before=inventory(image,release)
    focused=severity_scope.focused(report)
    with checked_stage("APK_TARGET_INVALID","Scoped scanner package identities do not match native inventory"):
        targets=focused_targets(report,image,before["packages"]) if focused else None
    uid=uuid4().hex
    tag="appsec-lab/apk-base:"+uid
    output="appsec-lab/apk-upgraded:"+uid
    accepted=False
    try:
        with tempfile.TemporaryDirectory(prefix="appsec-native-apk-") as tmp:
            ctx=Path(tmp)
            repo=ctx/"repository";repo.mkdir()
            job_watch.emit("apk_plan")
            with checked_stage("APK_REPOSITORY_STAGE_FAILED","Approved mirror index authentication, simulation or exact archive staging failed"):
                updates,provider,repository,attempts=apt.package_mirrors.try_ordered(
                    apt.package_mirrors.alpine(),lambda name,url:stage(image,keys,repo,before["packages"],release,repository=url,targets=targets))
            if not updates:
                return None,{"status":"no_updates","backend":"native_apk","release":release,"target_packages":targets,"mirror":provider,"repository":repository,"mirror_attempts":attempts,"publication_authorized":False}
            with checked_stage("APK_ARCHIVES_INVALID","Staged archive set or size did not match the exact plan"):
                hashes=verify_stage(repo,updates)
            if policy(root,release)[0]!=trust:
                raise ValueError("Alpine trust policy changed")
            keydir=ctx/"keys";keydir.mkdir()
            for k,data in keys.items():
                (keydir/k).write_bytes(data)
            (ctx/"checksums").write_text("".join(sha+"  /tmp/appsec-repository/x86_64/"+n+"\n" for n,sha in sorted(hashes.items())))
            (ctx/"Dockerfile").write_text(
                "ARG BASE_IMAGE\nFROM ${BASE_IMAGE}\n"
                "RUN --mount=type=bind,source=repository,target=/tmp/appsec-repository,readonly "
                "--mount=type=bind,source=keys,target=/tmp/appsec-keys,readonly "
                "--mount=type=bind,source=checksums,target=/tmp/appsec-checksums,readonly "
                "set -eu; sha256sum -c /tmp/appsec-checksums; "
                "work=$(mktemp -d); trap 'rm -rf \"$work\"' EXIT; mkdir \"$work/cache\"; "
                "printf '%s\\n' /tmp/appsec-repository > \"$work/repositories\"; "
                "apk --keys-dir /tmp/appsec-keys verify /tmp/appsec-repository/x86_64/*.apk; "+
                ("cp /etc/apk/world \"$work/original-world\"; " if focused and SUPPORTED[release][0]=="3" else "")+
                "apk --keys-dir /tmp/appsec-keys --repositories-file \"$work/repositories\" --cache-dir \"$work/cache\" --no-network "+("add --upgrade" if focused and SUPPORTED[release][0]=="3" else "upgrade --no-self-upgrade")+(" "+" ".join(targets) if focused else "")+
                ("; cat \"$work/original-world\" > /etc/apk/world" if focused and SUPPORTED[release][0]=="3" else "")+"\n")
            plan={"backend":"native_apk","release":release,"image_id":image,"updates":updates,"inventory":before,
                  "mirror":provider,"repository":repository,"mirror_attempts":attempts,
                  "key_policy_sha256":trust,"signed_index_sha256":hashes["APKINDEX.tar.gz"],"archives_sha256":hashes,
                  "publication_authorized":False}
            if focused:
                plan.update(selection_scope="critical_high_and_required_dependencies",target_packages=targets,
                            unchanged_target_packages=sorted(set(targets)-set(updates)))
            plan["plan_sha256"]=apt.plan_digest(plan)
            apt.run(["docker","tag",image,tag])
            job_watch.emit("apk_build")
            apt.run(["docker","buildx","build","--builder","default","--progress","plain","--load","--pull=false","--network=none","--no-cache","--build-arg","BASE_IMAGE="+tag,"-t",output,tmp],1800,capture=False)
        iid=apt.run(["docker","image","inspect","--format","{{.Id}}",output]).strip()
        after=inspect(iid)
        layers=base["RootFS"]["Layers"]
        if iid==image or after["RootFS"]["Layers"][:len(layers)]!=layers or any(base["Config"].get(k)!=after["Config"].get(k) for k in native_apt.CONFIG_KEYS):
            raise ValueError("APK candidate lineage or runtime configuration changed")
        validate_after(before,inventory(iid,release),updates)
        if inventory(image,release)!=before or policy(root,release)[0]!=trust:
            raise ValueError("Original image or trust policy changed")
        candidate={"schema":"appsec.native-apk-candidate/v1","candidate":output,"candidate_image_id":iid,
                   "base_image_id":image,"updated_packages":updates,"approved_plan_sha256":plan["plan_sha256"],
                   "downloaded_archives_sha256":hashes,"functional_test_passed":False,"publication_authorized":False}
        accepted=True
        return candidate,{**plan,"status":"candidate_prepared"}
    finally:
        subprocess.run(["docker","image","rm",tag],check=False,timeout=30,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        if not accepted:
            subprocess.run(["docker","image","rm",output],check=False,timeout=30,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)

def attempt(image,report):
    focused=severity_scope.focused(report)
    trivy_only=focused and backport_trial.v5_trivy_only()
    if not enabled() or (not independent_scan.enabled() and not trivy_only):
        return None,{"status":"blocked","backend":"native_apk","message":"APK trial and independent scan must be enabled","publication_authorized":False}
    candidate=None
    accepted=False
    try:
        candidate,plan=build(image,report)
        if not candidate:
            return None,plan
        from .optimization import offline_compare
        reports,hashes,scanner=offline_compare([image,candidate["candidate_image_id"]],report["_appsec"]["scanner_image"])
        a,b={},{}
        if not trivy_only:
            a,_,_=independent_scan.scan(image,reports[0]["raw_report"])
            b,_,_=independent_scan.scan(candidate["candidate_image_id"],reports[1]["raw_report"])
        result=backport_trial.gate(reports,a,b,allow_version_only=focused,trivy_only=trivy_only)
        result.update(trivy_db_files_sha256=hashes,trivy_image_id=scanner,independent_db_files_sha256=a.get("db_files_sha256"))
        plan["validation"]=result
        plan["status"]=result["status"]
        job_watch.checkpoint()
        if result["status"]=="selected_local_candidate" or (focused and result["status"]=="selected_local_version_only"):
            accepted=True
            return candidate,plan
        return None,plan
    except StopRequested:
        raise
    except (OSError,ValueError,RuntimeError,TypeError,KeyError,subprocess.SubprocessError) as exc:
        from .errors import safe_message
        return None,{"status":"blocked","backend":"native_apk","message":safe_message(exc,"patch_build"),"publication_authorized":False}
    finally:
        if candidate and not accepted:
            backport_trial.cleanup(candidate)
