"""Opt-in Ubuntu 24.04 LTS local binary remediation (official main only)."""
from contextlib import contextmanager
import hashlib
import os
import subprocess
from uuid import uuid4
from pathlib import Path
from . import apt_optimization as apt, native_apt, remediation_audit as audit
from . import backport_trial, independent_scan, job_watch, severity_scope
from .workflow_control import StopRequested

MIRROR="ubuntu-official"
CA_BUNDLE=Path("/etc/ssl/certs/ca-certificates.crt")
ENDPOINTS=("https://archive.ubuntu.com/ubuntu","https://security.ubuntu.com/ubuntu")
PREFIX=r'''
export LC_ALL=C
. /etc/os-release
test "$ID" = ubuntu
test "$VERSION_CODENAME" = noble
test "$(dpkg --print-architecture)" = amd64
test -z "$(dpkg --print-foreign-architectures)"
key=/usr/share/keyrings/ubuntu-archive-keyring.gpg
test -f "$key"
test -s /tmp/appsec-ubuntu-ca.pem
main="$1"; security="$2"; shift 2
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
chmod 755 "$work"
mkdir "$work/empty" "$work/lists" "$work/cache"
printf 'deb [signed-by=%s] %s noble main\ndeb [signed-by=%s] %s noble-updates main\ndeb [signed-by=%s] %s noble-security main\n' "$key" "$main" "$key" "$main" "$key" "$security" > "$work/sources.list"
cat > "$work/apt.conf" <<EOF
Dir::Etc::parts "$work/empty";
Dir::Etc::main "/dev/null";
Dir::Etc::sourcelist "$work/sources.list";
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
Acquire::https::CaInfo "/tmp/appsec-ubuntu-ca.pem";
Acquire::https::Verify-Peer "true";
Acquire::https::Verify-Host "true";
APT::Get::AllowUnauthenticated "false";
APT::Update::Error-Mode "any";
EOF
export APT_CONFIG="$work/apt.conf"
apt-get update >&2
'''
PLAN=PREFIX+'apt-get -s --no-remove upgrade\n'
TARGET_PLAN=PREFIX+'apt-get -s --no-remove --only-upgrade --no-install-recommends install "$@"\n'
# Re-run the identical conservative solver before fetching exact pins.
# Using apt install for this second check can change the solver's behavior.
DOWNLOAD=PREFIX+r'''
: > "$work/expected"
for pin do
    name=${pin%%=*}
    ver=${pin#*=}
    old=$(dpkg-query -W -f='${Version}' "$name")
    dpkg --compare-versions "$old" lt "$ver"
    selection=$(dpkg --get-selections "$name")
    if printf '%s\n' "$selection" | grep -Eq '[[:space:]]hold$'; then exit 23; fi
    printf '%s=%s\n' "${name%:amd64}" "$ver" >> "$work/expected"
done
sort "$work/expected" -o "$work/expected"
apt-get -s --no-remove upgrade > "$work/sim"
awk '/^Inst /{
    if($3 !~ /^\[/ || $4 !~ /^\(/)exit 1;
    p=$2;sub(/:amd64$/,"",p);v=$4;sub(/^\(/,"",v);print p "=" v
} /^Remv |^Purg /{exit 1}' "$work/sim" > "$work/actual"
sort "$work/actual" -o "$work/actual"
if ! cmp -s "$work/expected" "$work/actual"; then
    echo 'Ubuntu conservative upgrade plan changed before download' >&2
    diff -u "$work/expected" "$work/actual" >&2 || true
    exit 24
fi
grep -Eq '^[0-9]+ upgraded, 0 newly installed, 0 to remove and [0-9]+ not upgraded\.$' "$work/sim" || exit 25
mkdir -p /tmp/appsec-download
cd /tmp/appsec-download
apt-get download "$@"
'''

# Re-simulate the exact approved closure, never a global upgrade in V5.
TARGET_DOWNLOAD=DOWNLOAD.replace("apt-get -s --no-remove upgrade > ",
    'apt-get -s --no-remove --only-upgrade --no-install-recommends install "$@" > ')


def focused_targets(report,image,rows):
    if report["_appsec"]["image_id"]!=image:
        raise ValueError("Ubuntu report identity mismatch")
    severity_scope.validate(report)
    targets=[t for t in report["Results"] if t.get("Class")=="os-pkgs" and t.get("Type")=="ubuntu"]
    if len(targets)!=1:
        raise ValueError("Expected one Ubuntu OS target")
    selected=set()
    for finding in targets[0].get("Vulnerabilities") or []:
        name=apt.resolve(finding["PkgName"],rows)
        if rows[name]["version"]!=finding["InstalledVersion"] or not apt.PKG.fullmatch(name):
            raise ValueError("Unmatched HIGH/CRITICAL Ubuntu package identity")
        selected.add(name)
    if not selected:
        raise audit.scan_evidence.NoFixableOS("No HIGH/CRITICAL Ubuntu OS targets")
    return sorted(selected)


def enabled():
    return os.getenv("APPSEC_V4_UBUNTU_TRIAL","false").lower()=="true"

def supports(report):
    info=(report.get("Metadata") or {}).get("OS") or {}
    return info.get("Family")=="ubuntu" and ".".join(str(info.get("Name","")).split(".")[:2])=="24.04"

# Only explicitly reviewed application-data volumes. Never allow a mount
# over APT/dpkg state, trusted keyrings, executables or staging paths.
DATA_VOLUMES=("/var/lib/mysql","/var/lib/postgresql/data","/var/lib/postgresql",
              "/var/lib/redis","/data")

@contextmanager
def checked_stage(code,detail):
    try:
        yield
    except (StopRequested,audit.scan_evidence.NoFixableOS):
        raise
    except (OSError,ValueError,RuntimeError,KeyError,TypeError,subprocess.SubprocessError) as exc:
        raise RuntimeError(code+": "+detail) from exc

def inspect(image):
    with checked_stage("UBUNTU_IMAGE_CONFIG_UNSUPPORTED",
                       "Local image identity, platform or declared volume is outside the approved Ubuntu data-volume scope"):
        base=apt.inspect(image,allowed_volume_paths=DATA_VOLUMES)
        if base["Config"].get("User") not in ("","root","0","0:0",None):
            raise ValueError("Only root-default Ubuntu images supported")
        return base

def plan(image,report):
    if not supports(report) or not audit.verified({"status":"success","raw_report":report}) or report["_appsec"]["image_id"]!=image:
        raise ValueError("Verified Ubuntu 24.04 scan required")
    inspect(image)
    with checked_stage("UBUNTU_INVENTORY_INVALID","Native dpkg package inventory could not be verified"):
        rows=apt.inventory(image)
    focused=severity_scope.focused(report)
    with checked_stage("UBUNTU_TARGET_INVALID","Scanner package identities did not match native inventory"):
        targets=focused_targets(report,image,rows) if focused else None
    def probe(provider,endpoints):
        return _probe(image,endpoints,targets=targets) if focused else _probe(image,endpoints)
    with checked_stage("UBUNTU_REPOSITORY_STAGE_FAILED","Approved Ubuntu repository authentication or focused simulation failed"):
        output,mirror,endpoints,attempts=apt.package_mirrors.try_ordered(apt.package_mirrors.ubuntu(),probe)
    with checked_stage("APT_TRANSACTION_BLOCKED","Ubuntu exact solver plan would violate package preservation or cannot be verified"):
        updates=native_apt.changes(output,rows,allow_unchanged=True)
    for n,v in updates.items():
        apt.container(image,'dpkg --compare-versions "$1" lt "$2"',[v["before"],v["after"]])
        selection=apt.container(image,'dpkg --get-selections "$1"',[n])
        if selection.split()[-1]!="install":
            raise ValueError("Ubuntu package not eligible for upgrade")
    result={"schema":native_apt.SCHEMA,"backend":"native_ubuntu","release":"24.04","image_id":image,
            "mirror":mirror,"mirror_priority":[mirror],"repository_endpoints":list(endpoints),"mirror_attempts":attempts,
            "updates":updates,"inventory":rows,
            "report_sha256":hashlib.sha256(audit.input_bytes(report)).hexdigest(),"publication_authorized":False}
    if focused:
        result.update(selection_scope="critical_high_and_required_dependencies",target_packages=targets,
                      unchanged_target_packages=sorted(set(targets)-set(updates)))
    result["plan_sha256"]=apt.plan_digest(result)
    return result


def _probe(image,endpoints,*,targets=None):
    if targets is not None and (not targets or any(not apt.PKG.fullmatch(n) for n in targets)):
        raise ValueError("Invalid Ubuntu package roots")
    name="appsec-ubuntu-probe-"+uuid4().hex
    try:
        if not CA_BUNDLE.is_file() or not CA_BUNDLE.stat().st_size:
            raise ValueError("Trusted worker CA bundle unavailable")
        apt.run(["docker","create","--pull=never","--name",name,"--network",apt.package_network(),"--user","0:0",
                 "--security-opt","no-new-privileges:true","--pids-limit","128","--memory","1g",
                 "--entrypoint","/bin/sh",image,"-ec",TARGET_PLAN if targets is not None else PLAN,"lab",*endpoints,*(targets or [])],60)
        apt.run(["docker","cp",str(CA_BUNDLE),name+":/tmp/appsec-ubuntu-ca.pem"],30)
        output=apt.run(["docker","start","-a",name],300)
        if apt.run(["docker","inspect","--format","{{.State.ExitCode}}",name]).strip()!="0":
            raise ValueError("Ubuntu repository probe failed")
    finally:
        subprocess.run(["docker","rm","-fv",name],check=False,timeout=30,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    return output

def build(data):
    if data["plan_sha256"]!=apt.plan_digest(data) or data.get("backend")!="native_ubuntu":
        raise ValueError("Ubuntu exact plan digest mismatch")
    endpoints=apt.package_mirrors.ubuntu().get(data["mirror"])
    if endpoints is None or list(endpoints)!=data.get("repository_endpoints"):
        raise ValueError("Ubuntu mirror authorization changed")
    script=TARGET_DOWNLOAD if data.get("selection_scope")=="critical_high_and_required_dependencies" else DOWNLOAD
    if severity_scope.enabled() and script!=TARGET_DOWNLOAD:
        raise ValueError("Focused Ubuntu plan required in V5")
    return native_apt._build_exact(data,generic=True,allowed_volume_paths=DATA_VOLUMES,
        downloader=lambda image,updates,dest:native_apt.download(image,data["mirror"],updates,dest,script=script,endpoints=endpoints,ca_bundle=CA_BUNDLE))

def plan_drift(exc):
    """Only the exact Ubuntu downloader re-simulation rejection is retryable."""
    cmd=exc.cmd
    return (exc.returncode==24 and isinstance(cmd,(list,tuple)) and len(cmd)==4
            and list(cmd[:3])==["docker","start","-a"]
            and isinstance(cmd[3],str) and cmd[3].startswith("appsec-apt-download-")
            and "Ubuntu conservative upgrade plan changed before download" in (exc.stderr or ""))


def plan_and_build(image,report):
    """Automatic trials only. A changed signed catalog requires a fresh plan.

    Never retry an externally approved exact build, relax pins or broaden
    the focused roots. One retry, using the current authorized mirror list.
    """
    history=[]
    for attempt_no in range(2):
        job_watch.checkpoint()
        job_watch.emit("ubuntu_plan")
        data=plan(image,report)
        entry={"plan_sha256":data["plan_sha256"],"mirror":data["mirror"],
               "update_count":len(data["updates"])}
        if not data["updates"]:
            history.append({**entry,"status":"no_updates"})
            return data,None,history
        job_watch.checkpoint()
        job_watch.emit("ubuntu_build")
        try:
            candidate=build(data)
        except subprocess.CalledProcessError as exc:
            if attempt_no!=0 or not plan_drift(exc):
                raise
            history.append({**entry,"status":"catalog_plan_drift"})
            job_watch.emit("ubuntu_plan")
            continue
        history.append({**entry,"status":"candidate_prepared"})
        return data,candidate,history
    raise RuntimeError("Ubuntu replan exhausted")


def attempt(image,report):
    focused=severity_scope.focused(report)
    trivy_only=focused and backport_trial.v5_trivy_only()
    if not enabled() or (not independent_scan.enabled() and not trivy_only):
        return None,{"status":"blocked","backend":"native_ubuntu","message":"Ubuntu trial and independent scan must be enabled","publication_authorized":False}
    candidate=None
    accepted=False
    try:
        data,candidate,history=plan_and_build(image,report)
        if not candidate:
            return None,{**data,"status":"no_updates","automatic_plan_attempts":history}
        data["automatic_plan_attempts"]=history
        from .optimization import offline_compare
        reports,hashes,scanner=offline_compare([image,candidate["candidate_image_id"]],report["_appsec"]["scanner_image"])
        a,b={},{}
        if not trivy_only:
            a,_,_=independent_scan.scan(image,reports[0]["raw_report"])
            b,_,_=independent_scan.scan(candidate["candidate_image_id"],reports[1]["raw_report"])
        result=backport_trial.gate(reports,a,b,allow_version_only=focused,trivy_only=trivy_only)
        result.update(trivy_db_files_sha256=hashes,trivy_image_id=scanner,independent_db_files_sha256=a.get("db_files_sha256"))
        data.update(status=result["status"],validation=result)
        job_watch.checkpoint()
        if result["status"]=="selected_local_candidate" or (focused and result["status"]=="selected_local_version_only"):
            accepted=True
            return candidate,data
        return None,data
    except StopRequested:
        raise
    except (ValueError,OSError,RuntimeError,KeyError,TypeError,subprocess.SubprocessError) as exc:
        from .errors import safe_message
        return None,{"status":"blocked","backend":"native_ubuntu","message":safe_message(exc,"patch_build"),"publication_authorized":False}
    finally:
        if candidate and not accepted:
            backport_trial.cleanup(candidate)
