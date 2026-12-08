"""Debian 12/13 native APT upgrade candidate, initial trusted nginx lab only.

Plan exact existing-package upgrades using signed configured sources; refuse
new packages, removals, downgrades and held packages. Download via APT in a
disposable networked container; install local .deb archives in a networkless
build. Never mutate original image, APT config, existing patch or registry.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile
from uuid import uuid4

from . import apt_optimization as apt, apt_repository_review as repo, remediation_audit as audit, apt_provenance

SCHEMA="appsec.native-apt-plan/v1"
VERSION=re.compile(r"[0-9][A-Za-z0-9.+:~\-]{0,191}")
INST=re.compile(r"^Inst ([a-z0-9][a-z0-9+.-]*(?::[a-z0-9-]+)?) \[([^\]]+)\] \(([^ ]+)(?: [^\r\n]*)?\)(?: \[[A-Za-z0-9+.:~ _-]*\])*$",re.M)
CONFIG_KEYS=("Entrypoint","Cmd","User","Env","WorkingDir","ExposedPorts","Healthcheck","Volumes","StopSignal","Labels")


def changes(simulation, rows, *, allow_unchanged=False):
    summary=re.findall(r"^(\d+) upgraded, (\d+) newly installed, (\d+) to remove and (\d+) not upgraded\.$",simulation,re.M)
    if len(summary)!=1:
        raise ValueError("APT summary unavailable")
    n,added,removed,held=map(int,summary[0])
    if added or removed or (held and not allow_unchanged) or re.search(r"^(?:Remv|Purg) ",simulation,re.M):
        raise ValueError("Native upgrade would add/remove/hold packages; manual review required")
    result={}
    for line in simulation.splitlines():
        if not line.startswith("Inst "):
            continue
        match=INST.fullmatch(line)
        if not match:
            raise ValueError("Unsupported APT upgrade line: "+line[:512])
        name=apt.resolve(match[1],rows)
        old,new=match[2],match[3]
        if name in result or old!=rows[name]["version"] or not VERSION.fullmatch(old) or not VERSION.fullmatch(new) or old==new:
            raise ValueError("Ambiguous upgrade version")
        result[name]={"before":old,"after":new}
    if len(result)!=n:
        raise ValueError("APT upgrade count mismatch")
    return result


def plan(image,report,mirrors,*,generic=False):
    base=apt.inspect(image)
    if generic and base["Config"].get("User") not in ("","root","0","0:0",None):
        raise ValueError("Fleet APT test supports root-default Debian images only")
    if not audit.verified({"status":"success","raw_report":report}) or report["_appsec"]["image_id"]!=image:
        raise ValueError("Verified exact base report required")
    os_info=report.get("Metadata",{}).get("OS") or {}
    if os_info.get("Family")!="debian" or str(os_info.get("Name","")).split(".")[0] not in ("12","13"):
        raise ValueError("Native backend supports Debian 12/13 only")
    rows=apt.inventory(image)
    if not generic and "nginx" not in rows:
        raise ValueError("Initial native backend is limited to trusted nginx images")
    from . import severity_scope, version_targets
    focused=severity_scope.focused(report)
    selected=None
    if focused:
        selected,unmatched=version_targets.targets(report,{"image_id":image,"inventory":rows})
        if unmatched:
            raise ValueError("Unmatched HIGH/CRITICAL package identities; no broad upgrade permitted")
        if not selected:
            raise audit.scan_evidence.NoFixableOS("No HIGH/CRITICAL OS targets")
    available=repo.availability(image,mirrors,targets=sorted(selected)) if focused else repo.availability(image,mirrors)
    if available["status"]!="repository_checked":
        checked=", ".join(str(x.get("mirror")) for x in available.get("attempts",[]))
        raise RuntimeError("APT_REPOSITORIES_UNAVAILABLE: Checked approved mirrors: "+checked)
    bulk_blocked=False
    try:
        if available.get("target_solver_blocked"):
            raise ValueError("Native upgrade would add/remove/hold packages; manual review required")
        updates=changes(available["simulation"],rows,allow_unchanged=True) if focused else changes(available["simulation"],rows)
    except ValueError as exc:
        # A valid authenticated probe can propose a bulk transaction that
        # violates our preservation policy. Do not abandon every package:
        # V5 discovery will try independent signed source-group closures.
        if (not generic or os.getenv("APPSEC_V5_NATIVE_TEST","false").strip().lower()!="true"
                or str(exc)!="Native upgrade would add/remove/hold packages; manual review required"):
            raise
        updates={}
        bulk_blocked=True
    # Use native Debian ordering, not lexical or PEP 440 comparison.
    for row in updates.values():
        apt.container(image,'dpkg --compare-versions "$1" lt "$2"',[row["before"],row["after"]])
    result={"schema":SCHEMA,"image_id":image,"mirror":available["mirror"],"mirror_priority":list(mirrors),
            "updates":updates,"inventory":rows,"repository_attempts":available.get("attempts",[]),
            "report_sha256":hashlib.sha256(audit.input_bytes(report)).hexdigest(),
            "approval_required":bool(updates),"publication_authorized":False}
    if focused:
        result.update(selection_scope="critical_high_and_required_dependencies",target_packages=sorted(selected))
    if bulk_blocked:
        result["bulk_upgrade_status"]="blocked_preservation_policy_individual_trials_required"
    result["plan_sha256"]=apt.plan_digest(result)
    return result


# This script is run only in a disposable trusted image. Existing source lists
# are not used. APT checks signed indices and downloaded package hashes.
DOWNLOAD=r'''
export LC_ALL=C
. /etc/os-release
test "$ID" = debian
case "$VERSION_CODENAME" in bookworm|trixie) ;; *) exit 21;; esac
key=/usr/share/keyrings/debian-archive-keyring.pgp
test -f "$key" || key=/usr/share/keyrings/debian-archive-keyring.gpg
test -f "$key"
main="$1"; security="$2"; shift 2
mkdir -p /tmp/appsec-apt-empty /tmp/appsec-download
printf 'deb [signed-by=%s] %s %s main\ndeb [signed-by=%s] %s %s-updates main\ndeb [signed-by=%s] %s %s-security main\n' "$key" "$main" "$VERSION_CODENAME" "$key" "$main" "$VERSION_CODENAME" "$key" "$security" "$VERSION_CODENAME" > /tmp/appsec-apt.list
rm -rf /var/lib/apt/lists/*
apt_safe() {
  apt-get -o Dir::Etc::sourcelist=/tmp/appsec-apt.list -o Dir::Etc::sourceparts=/tmp/appsec-apt-empty -o Acquire::https::AllowRedirect=false -o Acquire::http::AllowRedirect=false -o Acquire::Check-Valid-Until=true -o Acquire::AllowInsecureRepositories=false -o APT::Get::AllowUnauthenticated=false -o Acquire::https::Verify-Peer=true -o Acquire::https::Verify-Host=true -o Acquire::Retries=1 -o Acquire::https::Timeout=30 "$@"
}
apt_safe -o APT::Update::Error-Mode=any update
cd /tmp/appsec-download
apt_safe download "$@"
'''


def download(image,mirror,updates,dest,*,script=DOWNLOAD,endpoints=None,ca_bundle=None):
    apt.progress("apt_download")
    args=[]
    for name,row in sorted(updates.items()):
        if not apt.PKG.fullmatch(name) or not VERSION.fullmatch(row["after"]):
            raise ValueError("Invalid package pin")
        args.append(name+"="+row["after"])
    if endpoints is None:
        apt.package_mirrors.require_debian(mirror)
    main,security=endpoints if endpoints is not None else apt.MIRRORS[mirror]
    container="appsec-apt-download-"+uuid4().hex
    try:
        apt.run(["docker","create","--name",container,"--pull=never","--network",apt.package_network(),"--user","0:0",
                 "--security-opt","no-new-privileges:true","--pids-limit","128","--memory","1g",
                 "--entrypoint","/bin/sh",image,"-ec",script,"lab",main,security,*args],60)
        if ca_bundle is not None:
            apt.run(["docker","cp",str(ca_bundle),container+":/tmp/appsec-ubuntu-ca.pem"],30)
        apt.run(["docker","start","-a",container],600)
        state=apt.run(["docker","inspect","--format","{{.State.ExitCode}}",container]).strip()
        if state!="0":
            raise ValueError("APT download failed")
        apt.run(["docker","cp",container+":/tmp/appsec-download/.",str(dest)],180)
        files=sorted(dest.iterdir())
        if len(files)!=len(updates) or any(p.is_symlink() or not p.is_file() or p.suffix!=".deb" for p in files):
            raise ValueError("Downloaded archive set differs from approved pins")
        # Exact package identity is verified in an offline container using
        # dpkg-deb; never trust file name alone. The install result is checked too.
        hashes={}
        for p in files:
            # Stream hashing also works with Python 3.10 on Ubuntu 22.04.
            digest=hashlib.sha256()
            with p.open("rb") as stream:
                for block in iter(lambda:stream.read(1024*1024),b""):
                    digest.update(block)
            hashes[p.name]=digest.hexdigest()
        return hashes
    finally:
        subprocess.run(["docker","rm","-fv",container],check=False,timeout=30,
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)


def build(plan_data,report,approved,authorized_mirrors,*,generic=False):
    if plan_data.get("schema")!=SCHEMA or plan_data.get("plan_sha256")!=approved or apt.plan_digest(plan_data)!=approved:
        raise ValueError("Plan digest mismatch")
    if not set(plan_data["mirror_priority"])<=set(authorized_mirrors):
        raise ValueError("Approved mirror authorization revoked")
    image=plan_data["image_id"]
    # Recheck the chosen mirror only. Never silently change source after approval.
    fresh=plan(image,report,[plan_data["mirror"]],generic=generic) if generic else plan(image,report,[plan_data["mirror"]])
    if not fresh["updates"] or any(fresh[k]!=plan_data[k] for k in ("image_id","mirror","updates","inventory","report_sha256")):
        raise ValueError("Upgrade plan changed; request new approval")
    candidate = _build_exact(plan_data, generic=generic)
    # This public entry point only uses DOWNLOAD: exact pins retrieved by
    # authenticated APT from the configured Debian stable/updates/security
    # suites. Never apply this marker to alternate downloaders or backports.
    os_info=(report.get("Metadata") or {}).get("OS") or {}
    release=str(os_info.get("Name","")).split(".")[0]
    if os_info.get("Family")=="debian" and release in ("12","13") and audit.verified({"status":"success","raw_report":report}):
        for record in candidate.get("package_provenance", {}).values():
            record["repository_origin_status"] = "debian_stable_authenticated_apt"
            record["repository_release"] = release
            record["repository_mirror"] = plan_data["mirror"]
    return candidate


def _build_exact(plan_data, *, generic=False, archive_script=None, required_hashes=(), downloader=None, required_archive_sha256=None, allow_additions=False, allowed_volume_paths=()):
    """Internal exact transaction builder; callers must validate authorization."""
    image=plan_data["image_id"]
    approved=plan_data["plan_sha256"]
    additions={n for n,u in plan_data["updates"].items() if u["before"] is None}
    if additions:
        from . import dependency_review
        if (not allow_additions or len(additions)>dependency_review.MAX_ADDITIONS
                or set(required_archive_sha256 or {})!=set(plan_data["updates"])):
            raise ValueError("New dependencies require an explicitly authorized exact archive closure")
        if any(n.split(":")[0]==k.split(":")[0] for n in additions for k in plan_data["inventory"]):
            raise ValueError("Dependency addition overlaps existing inventory")
    for n,u in plan_data["updates"].items():
        if not apt.PKG.fullmatch(n) or not VERSION.fullmatch(u["after"]):
            raise ValueError("Invalid transaction pin")
    base=(apt.inspect(image,allowed_volume_paths=allowed_volume_paths)
          if allowed_volume_paths else apt.inspect(image))
    if base["Config"].get("User") not in ("","root","0","0:0",None):
        raise ValueError("Only root-default build images supported")
    uid=uuid4().hex
    tag="appsec-lab/native-base:"+uid
    output="appsec-lab/native-upgraded:"+uid
    apt.run(["docker","tag",image,tag])
    try:
        with tempfile.TemporaryDirectory(prefix="appsec-native-apt-") as tmp:
            root=Path(tmp)
            dest=root/"debs";dest.mkdir()
            if downloader is not None:
                if archive_script is not None:
                    raise ValueError("Ambiguous archive download strategy")
                hashes=downloader(image,plan_data["updates"],dest)
            else:
                hashes=(download(image,plan_data["mirror"],plan_data["updates"],dest,script=archive_script) if archive_script else download(image,plan_data["mirror"],plan_data["updates"],dest))
            if not set(required_hashes)<=set(hashes.values()):
                raise ValueError("Backports archive hash changed")
            archive_records=apt_provenance.archive_manifest(dest,plan_data["updates"],hashes,apt.run,required_archive_sha256)
            # BuildKit bind mount keeps downloaded archives out of the final
            # layer. No network and no downloads while installing.
            # Validate every .deb name/version/arch before invoking dpkg.
            checks=[]
            for name,row in sorted(plan_data["updates"].items()):
                bare=name.split(":")[0]
                checks.append(bare+"="+row["after"])
            if len(set(checks))!=len(checks):
                raise ValueError("Ambiguous multiarch upgrade")
            expected=" ".join(sorted(checks))
            # Names/versions were validated above; compare package metadata from
            # the actual archives, not filenames.
            dockerfile=(
                "ARG BASE_IMAGE=appsec-lab/base:invalid\nFROM ${BASE_IMAGE}\n"
                "RUN --mount=type=bind,source=debs,target=/tmp/appsec-debs,readonly "
                "set -eu; export LC_ALL=C; "
                "actual=$(for f in /tmp/appsec-debs/*.deb; do "
                "p=$(dpkg-deb -f \"$f\" Package); v=$(dpkg-deb -f \"$f\" Version); "
                "a=$(dpkg-deb -f \"$f\" Architecture); test \"$a\" = amd64 || test \"$a\" = all; "
                "printf '%s=%s\\n' \"$p\" \"$v\"; done | sort | paste -sd ' '); "
                "test \"$actual\" = '"+expected+"'; "
                "audit_before=$(dpkg --audit); test -z \"$audit_before\"; "
                # Let APT order Pre-Depends. The only candidates come from
                # the checked local archives plus the installed dpkg database.
                # The build runs with --network=none, including maintainer scripts.
                "work=$(mktemp -d); mkdir -p \"$work/lists/partial\" \"$work/empty\"; "
                "if test -f /var/lib/apt/extended_states; then "
                "cp /var/lib/apt/extended_states \"$work/extended_states\"; fi; "
                "DEBIAN_FRONTEND=noninteractive apt-get -y --no-remove --no-install-recommends "
                "-o Dir::Etc::sourcelist=/dev/null -o Dir::Etc::sourceparts=\"$work/empty\" "
                "-o Dir::State::extended_states=\"$work/extended_states\" "
                "-o Dir::State::lists=\"$work/lists\" -o Dir::Cache::pkgcache= "
                "-o Dir::Cache::srcpkgcache= install /tmp/appsec-debs/*.deb; "
                "rm -rf \"$work\"; "
                "audit_after=$(dpkg --audit); test -z \"$audit_after\"; "
                "apt-get check" + ("; nginx -t" if not generic or "nginx" in plan_data["inventory"] else "") + "\n")
            (root/"Dockerfile").write_text(dockerfile)
            apt.run(["docker","buildx","build","--builder","default","--progress","plain","--load",
                     "--pull=false","--network=none","--no-cache","--build-arg","BASE_IMAGE="+tag,
                     "-t",output,tmp],1800,capture=False)
        candidate_id=apt.run(["docker","image","inspect","--format","{{.Id}}",output]).strip()
        candidate=(apt.inspect(candidate_id,allowed_volume_paths=allowed_volume_paths)
                   if allowed_volume_paths else apt.inspect(candidate_id))
        layers=base["RootFS"]["Layers"]
        if candidate_id==image or candidate["RootFS"]["Layers"][:len(layers)]!=layers:
            raise ValueError("Candidate lineage mismatch")
        if any(base["Config"].get(k)!=candidate["Config"].get(k) for k in CONFIG_KEYS):
            raise ValueError("Runtime config changed")
        expected={p:v["version"] for p,v in plan_data["inventory"].items()}
        actual={p:v["version"] for p,v in apt.inventory(candidate_id).items()}
        expected.update({p:v["after"] for p,v in plan_data["updates"].items() if p not in additions})
        for name in additions:
            expected[apt.resolve(name,actual)]=plan_data["updates"][name]["after"]
        if actual!=expected:
            raise ValueError("Actual installed versions differ from approved upgrade")
        installed_metadata=apt.container(candidate_id,
            'fmt=$1; shift; dpkg-query -W -f="$fmt" "$@"',
            [apt_provenance.INSTALLED_FORMAT,*sorted(archive_records)])
        archive_records=apt_provenance.verify_installed(archive_records,installed_metadata)
        return {"schema":"appsec.native-apt-candidate/v1","status":"candidate_prepared",
                "base_image_id":image,"candidate":output,"candidate_image_id":candidate_id,
                "approved_plan_sha256":approved,"mirror":plan_data["mirror"],"updated_packages":plan_data["updates"],
                "downloaded_archives_sha256":hashes,"package_provenance":archive_records,"added_dependencies":sorted(additions),"rescan_required":True,
                "functional_test_passed":False,"publication_authorized":False,"historical_layers_removed":False}
    except BaseException:
        # Remove only the unique failed candidate alias, never the source.
        subprocess.run(["docker","image","rm",output],check=False,timeout=30,
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        raise
    finally:
        subprocess.run(["docker","image","rm",tag],check=False,timeout=30,
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
