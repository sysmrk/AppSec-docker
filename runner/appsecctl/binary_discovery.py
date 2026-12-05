"""Read-only official Debian Backports binary and dependency review.
No binary installation, source compilation, or automatic approval.
Only the existing trusted local-image pilot is supported.
"""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import os
import re
import subprocess
import time
from uuid import uuid4
from . import apt_optimization as apt, fix_discovery as vendor, native_apt, upstream_curl, job_watch, dependency_review, version_targets

PROBE=r'''
export LC_ALL=C
. /etc/os-release
test "$ID" = debian
test "$VERSION_CODENAME" = "$3"
case "$VERSION_CODENAME" in bookworm|trixie) ;; *) exit 21;; esac
test -z "$(dpkg --print-foreign-architectures)"
key=/usr/share/keyrings/debian-archive-keyring.pgp
test -f "$key" || key=/usr/share/keyrings/debian-archive-keyring.gpg
test -f "$key"
main=$1; security=$2; suite=$3; shift 3
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
chmod 755 "$work"
mkdir "$work/empty" "$work/lists" "$work/cache"
printf 'deb [signed-by=%s] %s %s main\ndeb [signed-by=%s] %s %s-updates main\ndeb [signed-by=%s] %s %s-security main\ndeb [signed-by=%s] %s %s-backports main\n' "$key" "$main" "$suite" "$key" "$main" "$suite" "$key" "$security" "$suite" "$key" "$main" "$suite" > "$work/sources.list"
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
Acquire::https::Verify-Peer "true";
Acquire::https::Verify-Host "true";
APT::Get::AllowUnauthenticated "false";
APT::Update::Error-Mode "any";
EOF
export APT_CONFIG="$work/apt.conf"
apt-get update >&2
apt-cache madison "$@" > "$work/madison"
# Catalog the authenticated source memberships independently of trial selection.
# This is not an assertion that the package is fixed or installable.
awk -F '|' -v main="$main" -v security="$security" -v suite="$suite" '
function trim(x){gsub(/^[[:space:]]+|[[:space:]]+$/,"",x);return x}
NF==3 {s=trim($3);n=split(s,a,/[[:space:]]+/);
if(n!=4 || (a[3]!="amd64" && a[3]!="all") || a[4]!="Packages")next;
if(((a[1]==main || a[1]==main "/") &&
(a[2]==suite "/main" || a[2]==suite "-updates/main" || a[2]==suite "-backports/main")) ||
((a[1]==security || a[1]==security "/") && a[2]==suite "-security/main"))
printf "@@REPO\t%s\t%s\t%s\t%s\n",trim($1),trim($2),a[2],a[3]}' "$work/madison" > "$work/catalog"
if test "$(wc -l < "$work/catalog")" -gt 12000; then
    echo '@@REPO_LIMIT'
else
    cat "$work/catalog"
fi
echo '@@ENDREPOSITORIES'
awk -F '|' -v origin="$main" -v suite="$suite-backports/main" '
function trim(x){gsub(/^[[:space:]]+|[[:space:]]+$/,"",x);return x}
NF==3 {s=trim($3);n=split(s,a,/[[:space:]]+/);
if(n==4 && (a[1]==origin || a[1]==origin "/") && a[2]==suite &&
(a[3]=="amd64" || a[3]=="all") && a[4]=="Packages")
print trim($1),trim($2)}' "$work/madison" > "$work/versions"
printf '%s\n' "$@" > "$work/inventory-names"
for version_rank in 1 2; do
echo "@@VERSIONROUND	$version_rank"
: > "$work/pins"
dpkg --get-selections | awk '$2=="hold"{print "@@HOLD\t"$1}'
count=0
while IFS= read -r name; do
  bare=${name%%:*}
  old=$(dpkg-query -W -f='${Version}' "$name")
  src=$(dpkg-query -W -f='${source:Package}' "$name")
  srcver=$(dpkg-query -W -f='${source:Version}' "$name")
  best=
  previous=
  for step in $(seq "$version_rank"); do
    best=
    for ver in $(awk -v p="$name" -v b="$bare" '$1==p || $1==b {print $2}' "$work/versions"); do
      if dpkg --compare-versions "$ver" gt "$old" &&
         { test -z "$previous" || dpkg --compare-versions "$previous" gt "$ver"; } &&
         { test -z "$best" || dpkg --compare-versions "$ver" gt "$best"; }; then best=$ver; fi
    done
    test -n "$best" || break
    previous=$best
  done
  test -n "$best" || continue
  count=$((count+1))
  if test "$count" -gt 256; then echo '@@LIMIT'; break; fi
  printf '@@PACKAGE\t%s\t%s\t%s\t%s\t%s\n' "$name" "$old" "$src" "$srcver" "$best"
  apt-cache show "$name=$best" > "$work/show"
  awk '/^(Package|Version|Architecture|Source|SHA256|Size|Filename): /{print}
       /^$/{print ""}' "$work/show"
  echo '@@ENDPACKAGE'
  printf '%s %s=%s\n' "$src" "$name" "$best" >> "$work/pins"
done < "$work/inventory-names"
groups=0
for src in $(awk '!seen[$1]++ {print $1}' "$work/pins"); do
  groups=$((groups+1))
  if test "$groups" -gt 24; then echo '@@SIMLIMIT'; break; fi
  printf '@@SIM\t%s\n' "$src"
  set -- $(awk -v s="$src" '$1==s{print $2}' "$work/pins")
  if apt-get -s --no-remove --no-install-recommends install "$@" > "$work/sim" 2>&1; then
    echo '@@EXIT 0'
  elif apt-get -s -t "$suite-backports" --no-remove --no-install-recommends install "$@" > "$work/sim" 2>&1; then
    echo '@@EXIT 0'
  else
    echo '@@EXIT 1'
  fi
  cat "$work/sim"
  echo '@@ENDSIM'
  # Inspect metadata for the exact proposed transaction, including dependencies.
  # This is read-only and does not change APT policy or install packages.
  awk '/^Inst /{i=3;if($i~/^\[/)i++;if($i!~/^\(/)exit 1;v=$i;sub(/^\(/,"",v);print $2,v}' "$work/sim" > "$work/closure"
  if test "$(wc -l < "$work/closure")" -le 16; then
    while read -r name ver; do
      printf '@@CLOSURE\t%s\t%s\n' "$name" "$ver"
      if apt-cache show "$name=$ver" > "$work/closure-show"; then
        awk '/^(Package|Version|Architecture|Source|SHA256|Size|Filename): /{print} /^$/{print ""}' "$work/closure-show"
      fi
      echo '@@ENDCLOSURE'
    done < "$work/closure"
  fi
done
echo '@@COMPLETE'
done
'''

def comprehensive_enabled():
    return (os.getenv("APPSEC_V5_NATIVE_TEST","false").strip().lower()=="true"
            and os.getenv("APPSEC_V4_FLEET_TEST","false").strip().lower()=="true")


def probe_script():
    if not comprehensive_enabled():
        return PROBE
    # Number of rows for the most represented package is an upper bound
    # on distinct available version ranks. Stop once a rank is empty.
    # Preserve the legacy PROBE prefix used by archive_script.
    script = PROBE.replace("for version_rank in 1 2; do",
        """max_rank=$(awk '{n[$1]++} END{m=1;for(p in n)if(n[p]>m)m=n[p];print m}' "$work/versions")
for version_rank in $(seq 1 "$max_rank"); do""")
    # Include every authenticated suite in the exact-pin trial universe.
    # The legacy bulk stable plan still runs first; already installed pins
    # are excluded later by incremental_updates.
    script = script.replace('printf \'%s\\n\' "$@" > "$work/inventory-names"',
        """awk -F '\\t' '$1=="@@REPO"{print $2,$3}' "$work/catalog" | sort -u > "$work/versions"
printf '%s\\n' "$@" > "$work/inventory-names" """.rstrip())
    script = script.replace('apt-cache show "$name=$best" > "$work/show"',
                            'apt-cache show "$name=$best" > "$work/show" || : > "$work/show"')
    script = script.replace('if test "$count" -gt 256;', 'if test "$count" -gt 2000;')
    script = script.replace('if test "$groups" -gt 24;', 'if test "$groups" -gt 2000;')
    script = script.replace("echo '@@COMPLETE'\ndone", "echo '@@COMPLETE'\nif test \"$count\" -eq 0; then break; fi\ndone")
    return script


def metadata(text,name,version):
    records=set()
    for block in re.split(r"\n\s*\n",text.strip()):
        fields={}
        for line in block.splitlines():
            k,sep,v=line.partition(": ")
            if not sep or k in fields:
                raise ValueError("Malformed archive metadata")
            fields[k]=v
        if fields.get("Package")!=name.split(":")[0] or fields.get("Version")!=version:
            continue
        arch=fields.get("Architecture")
        if arch not in ("amd64","all") or (":" in name and arch!=name.split(":")[1]):
            continue
        source=fields.get("Source",fields["Package"])
        match=re.fullmatch(r"([a-z0-9][a-z0-9+.-]*)(?: \(([^()]+)\))?",source)
        digest=fields.get("SHA256","")
        filename=fields.get("Filename","")
        size=fields.get("Size","")
        if not match or not re.fullmatch(r"[0-9a-f]{64}",digest) or not re.fullmatch(r"pool/[A-Za-z0-9+./_~%-]+\.deb",filename) or ".." in filename.split("/") or not size.isdigit() or not 0<int(size)<2**40:
            continue
        sv=match[2] or version
        if native_apt.VERSION.fullmatch(sv):
            records.add((arch,match[1],sv,digest,filename,int(size)))
    if len(records)!=1:
        raise ValueError("Exact archive metadata missing or ambiguous")
    return dict(zip(("architecture","source_package","source_version","sha256","filename","size"),next(iter(records))))

def simulation(text,exit_code,inventory,pins,holds):
    counts=re.findall(r"^(\d+) upgraded, (\d+) newly installed, (\d+) to remove and (\d+) not upgraded\.$",text,re.M)
    result={"status":"dependency_conflict","updates":None,"additions":None,"removals":None,"not_upgraded":None}
    if len(counts)==1:
        result.update(zip(("updates","additions","removals","not_upgraded"),map(int,counts[0])))
    if exit_code:
        # Keep package dependency diagnostics, excluding arbitrary tool output and URLs.
        detail = []
        for line in text.splitlines():
            line = line.strip()
            if re.fullmatch(r"(?:[a-z0-9][a-z0-9+.:-]*\s*:\s*)?(?:PreDepends|Depends|Conflicts|Breaks): [A-Za-z0-9+:~.()=<>| _-]+", line):
                detail.append(line[:300])
        result["reason"] = " / ".join(detail[:4]) or "APT could not resolve the requested package versions."
        return result
    if len(counts) != 1:
        result["status"] = "simulation_unverified"
        return result
    changes={}
    for line in text.splitlines():
        if line.startswith(("Remv ","Purg ")):
            result["status"]="removal_blocked"
            return result
        if not line.startswith("Inst "):
            continue
        m=re.fullmatch(r"Inst ([a-z0-9][a-z0-9+.-]*(?::[a-z0-9-]+)?)(?: \[([^\]]+)\])? \(([^ ]+)(?: [^\r\n]*)?\)(?: \[[-A-Za-z0-9+.:~ _]*\])*",line)
        if not m or not native_apt.VERSION.fullmatch(m[3]):
            result["status"]="simulation_unverified"
            return result
        try:
            name=apt.resolve(m[1],inventory)
        except ValueError:
            name=m[1]
            if m[2] or any(n.split(":")[0]==name.split(":")[0] for n in inventory):
                result["status"]="simulation_unverified"
                return result
        old=inventory.get(name,{}).get("version")
        if name in changes or old!=m[2]:
            result["status"]="simulation_unverified"
            return result
        if old and (not vendor.ge(m[3],old) or vendor.ge(old,m[3])):
            result["status"]="downgrade_or_reinstall_blocked"
            return result
        if name.split(":")[0] in holds:
            result["status"]="held_package_blocked"
            return result
        changes[name]={"before":old,"after":m[3]}
    result["changes"]=changes
    if result["removals"]:
        result["status"]="removal_blocked"
    elif len(changes)!=result["updates"]+result["additions"] or sum(v["before"] is None for v in changes.values())!=result["additions"] or any(changes.get(n,{}).get("after")!=v for n,v in pins.items()):
        result["status"]="simulation_unverified"
    elif result["additions"]:
        result["status"]="dependency_additions_not_authorized"
    else:
        result["status"]="existing_package_upgrades_only"
    return result

def parse(output,inventory,findings,*,comprehensive=False):
    lines=output.splitlines()
    if not lines or lines[-1]!="@@COMPLETE":
        raise ValueError("Incomplete Backports probe")
    candidates=[]
    simulations={}
    holds=set()
    limited=False
    i=0
    while i<len(lines)-1:
        line=lines[i];i+=1
        if line in ("@@LIMIT","@@SIMLIMIT"):
            limited=True
        elif line.startswith("@@HOLD\t"):
            holds.add(line.split("\t",1)[1].split(":")[0])
        elif line.startswith("@@PACKAGE\t"):
            fields=line.split("\t")
            if len(fields)!=6:
                raise ValueError("Malformed candidate marker")
            _,name,old,src,srcver,new=fields
            end=lines.index("@@ENDPACKAGE",i)
            block="\n".join(lines[i:end]);i=end+1
            if (name not in inventory or old!=inventory[name]["version"] or
                not vendor.NAME.fullmatch(src) or not native_apt.VERSION.fullmatch(srcver) or
                not native_apt.VERSION.fullmatch(new) or vendor.ge(old,new) or
                any(c["package"]==name for c in candidates)):
                raise ValueError("Candidate inventory identity mismatch")
            candidate={"package":name,"before":old,"candidate":new,"installed_source":src,"installed_source_version":srcver}
            try:
                candidate.update(metadata(block,name,new))
                if candidate["source_package"]!=src:
                    raise ValueError("Source package identity changed")
                related=[v for v in findings if v.get("scanner")=="trivy" and v.get("source_package")==src
                    and v.get("installed_source_version")==srcver and
                    v.get("package","").split(":")[0]==name.split(":")[0] and v.get("installed_binary_version")==old]
                leads=[]
                for v in related:
                    thresholds={k:x["fixed_version"] for k,x in (v.get("newer_releases") or {}).items()
                        if isinstance(x.get("fixed_version"),str) and native_apt.VERSION.fullmatch(x["fixed_version"])
                        and vendor.ge(candidate["source_version"],x["fixed_version"])}
                    if thresholds:
                        leads.append({"id":v["id"],"newer_release_thresholds":thresholds})
                candidate.update(status="signed_binary_found",threshold_leads=leads,
                                 matching_original_findings=len(related),security_status="unverified")
            except ValueError:
                candidate.update(status="binary_identity_unverified",security_status="unverified",threshold_leads=[])
            candidates.append(candidate)
        elif line.startswith("@@SIM\t"):
            src=line.split("\t",1)[1]
            if src in simulations or not vendor.NAME.fullmatch(src) or lines[i] not in ("@@EXIT 0","@@EXIT 1"):
                raise ValueError("Malformed simulation marker")
            exit_code=int(lines[i][-1]);i+=1
            end=lines.index("@@ENDSIM",i)
            pins={c["package"]:c["candidate"] for c in candidates if c["installed_source"]==src}
            if not pins:
                raise ValueError("Simulation without candidate")
            simulations[src]=simulation("\n".join(lines[i:end]),exit_code,inventory,pins,holds)
            i=end+1
            archives={}
            while i<len(lines)-1 and lines[i].startswith("@@CLOSURE\t"):
                fields=lines[i].split("\t")
                if len(fields)!=3:
                    raise ValueError("Malformed dependency archive marker")
                _,name,version=fields
                end=lines.index("@@ENDCLOSURE",i+1)
                changes=simulations[src].get("changes") or {}
                try:
                    key=apt.resolve(name,changes)
                except ValueError:
                    # An unsuccessful simulation may still emit Inst lines.
                    if simulations[src].get("status") not in ("existing_package_upgrades_only","dependency_additions_not_authorized"):
                        i=end+1
                        continue
                    raise
                if key in archives or changes[key]["after"]!=version:
                    raise ValueError("Dependency archive differs from solver transaction")
                try:
                    archives[key]=metadata("\n".join(lines[i+1:end]),key,version)
                except ValueError:
                    archives[key]={}
                i=end+1
            if len(archives)>dependency_review.MAX_CHANGES:
                raise ValueError("Dependency metadata limit exceeded")
            simulations[src]["closure_review"]=dependency_review.review(
                simulations[src],[c for c in candidates if c["installed_source"]==src],inventory,archives)
        else:
            raise ValueError("Unexpected Backports probe output")
    if len(candidates)>(2000 if comprehensive else 256) or len(simulations)>(2000 if comprehensive else 24):
        raise ValueError("Probe exceeds candidate limits")
    for c in candidates:
        c["dependency_status"]=simulations.get(c["installed_source"],{}).get("status","not_simulated")
        c["decision"]="REVIEW_REQUIRED"
    return {"status":"partial" if limited else "completed","candidates":candidates,
            "simulations":simulations,"candidate_count":len(candidates),
            "threshold_lead_count":sum(len(c["threshold_leads"]) for c in candidates),
            "automatic_selection_count":0,"publication_authorized":False}

def parse_repository_catalog(output,inventory,selected,release):
    """List actual newer versions in the four configured official index suites."""
    if release not in ("bookworm","trixie"):
        raise ValueError("Unsupported repository catalog release")
    suites=(release,release+"-updates",release+"-security",release+"-backports")
    lines=output.splitlines()
    if lines==["@@REPO_LIMIT"]:
        return {"status":"limit_exceeded","suites":list(suites),"packages":[],
                "installation_authorized":False,"publication_authorized":False}
    if len(lines)>12000:
        raise ValueError("Repository catalog limit exceeded")
    entries={n:{s:set() for s in suites} for n in selected}
    for line in lines:
        fields=line.split("\t")
        if len(fields)!=5 or fields[0]!="@@REPO":
            raise ValueError("Malformed repository catalog marker")
        _,name,version,suite,arch=fields
        if (suite not in {s+"/main" for s in suites} or arch not in ("amd64","all")
                or not apt.PKG.fullmatch(name) or not native_apt.VERSION.fullmatch(version)):
            raise ValueError("Invalid official index identity")
        try:
            key=apt.resolve(name,inventory)
        except ValueError:
            continue
        if key not in entries or (":" in key and key.split(":")[1]!=arch):
            continue
        entries[key][suite.split("/")[0]].add(version)
    from functools import cmp_to_key
    def compare(a,b):
        if vendor.ge(a,b) and vendor.ge(b,a):
            return 0
        return -1 if vendor.ge(a,b) else 1
    rows=[]
    for name,available in sorted(entries.items()):
        installed=inventory[name]["version"]
        versions={suite:sorted(values,key=cmp_to_key(compare)) for suite,values in available.items()}
        newer={suite:[v for v in values if not vendor.ge(installed,v)] for suite,values in versions.items()}
        rows.append({"package":name,"installed_version":installed,"available_versions":versions,
                     "newer_versions":newer,"original_advisory_ids":selected[name]["advisory_ids"],
                     "has_newer_version":any(newer.values()),"repository_identity_observed":any(versions.values()),
                     "security_status":"not_assessed"})
    return {"status":"completed","suites":list(suites),"packages":rows,
            "vulnerable_binaries_with_newer_version":sum(r["has_newer_version"] for r in rows),
            "vulnerable_binaries_without_newer_version":sum(not r["has_newer_version"] for r in rows),
            "installation_authorized":False,"publication_authorized":False}


def parse_version_rounds(output,inventory,findings):
    """Parse complete, contiguous version rounds from one signed index snapshot."""
    comprehensive=comprehensive_enabled()
    parts=re.split(r"^@@VERSIONROUND\t([1-9][0-9]*)\n",output,flags=re.M)
    if parts[0] or len(parts)<3 or len(parts)%2!=1 or (not comprehensive and len(parts)!=5):
        raise ValueError("Incomplete version round evidence")
    catalogs=[]
    for rank,(raw_rank,body) in enumerate(zip(parts[1::2],parts[2::2]),1):
        if raw_rank!=str(rank):
            raise ValueError("Non-contiguous version round evidence")
        catalog=parse(body,inventory,findings,comprehensive=comprehensive)
        catalog["version_rank"]=rank
        catalogs.append(catalog)
    primary=catalogs[0]
    # Never construct an alternative from only a subset of a source group's
    # primary binaries, or silently mix different source versions.
    latest={}
    for c in primary["candidates"]:
        latest.setdefault(c["installed_source"],{})[c["package"]]=c
    for fallback in catalogs[1:]:
        older={}
        for c in fallback["candidates"]:
            older.setdefault(c["installed_source"],{})[c["package"]]=c
        blocked={}
        for source,rows in older.items():
            first=latest.get(source,{})
            if set(rows)!=set(first):
                blocked[source]="incomplete_source_group"
            elif any(c.get("status")!="signed_binary_found" or
                     not vendor.ge(first[n]["candidate"],c["candidate"]) or
                     vendor.ge(c["candidate"],first[n]["candidate"]) for n,c in rows.items()):
                blocked[source]="alternative_identity_or_order_unverified"
            elif len({c.get("source_version") for c in rows.values()})!=1:
                blocked[source]="mixed_source_versions"
        fallback["fallback_blocked_groups"]=blocked
    primary["alternative_catalogs"]=catalogs[1:]
    primary["version_round_count"]=len(catalogs)
    return primary


def curl_range_review(result,findings,image,*,focused=False):
    rows=[c for c in result["candidates"] if c.get("status")=="signed_binary_found" and c.get("source_package")=="curl"]
    if not rows:
        return
    try:
        from . import upstream_snapshot
        data,feed,origin=upstream_snapshot.curl_feed()
        old={c["installed_source_version"] for c in rows}
        new={c["source_version"] for c in rows}
        if len(old)!=1 or len(new)!=1:
            raise ValueError("ambiguous")
        a,b=(re.fullmatch(r"(\d+\.\d+\.\d+)-[A-Za-z0-9.+~]+",next(iter(x))) for x in (old,new))
        if not a or not b:
            raise ValueError("unsupported")
        review=upstream_curl.audit({"schema":"appsec.fix-research/v1","image_id":image,"findings":findings},feed,a[1],b[1],focused=focused)
        result["curl_upstream_review"]={"status":"completed","snapshot_sha256":hashlib.sha256(data).hexdigest(),
            "original_upstream":a[1],"candidate_upstream":b[1],
            "finding_breakdown":review["finding_breakdown"],"full_feed_review":review["full_feed_review"],
            "feed_origin":origin,"feed_url":"https://curl.se/docs/vuln.json",
            "advisory_evidence":review["findings"],
            "new_exposure_ids":[v["id"] for v in review["new_upstream_exposure_leads"]]}
        if review["new_upstream_exposure_leads"]:
            for c in rows:
                c["security_status"]="UPSTREAM_REGRESSION_LEAD"
    except (OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError):
        result["curl_upstream_review"]={"status":"unavailable","message":"Fresh compatible curl advisory feed or valid upstream version mapping unavailable"}

def discover(image,report,plan):
    inventory=plan["inventory"]
    if len(inventory)>2000 or any(not apt.PKG.fullmatch(n) or (":" in n and not n.endswith(":amd64")) for n in inventory):
        raise ValueError("Unsupported inventory size or architecture")
    mirror=plan["mirror"]
    apt.package_mirrors.require_debian(mirror)
    release=vendor.RELEASES[str(report["Metadata"]["OS"]["Name"]).split(".")[0]]
    main,security=apt.MIRRORS[mirror]
    selected,unmatched=version_targets.targets(report,plan)
    scoped=version_targets.scoped_inventory(report,inventory,selected)
    if not scoped:
        raise ValueError("No in-scope package roots for version discovery")
    name="appsec-binary-probe-"+uuid4().hex
    job_watch.emit("binary_discovery")
    try:
        output=apt.run(["docker","run","--rm","--name",name,"--pull=never","--network",apt.package_network(),"--user","0:0",
             "--security-opt","no-new-privileges:true","--pids-limit","128","--memory","1g",
             "--entrypoint","/bin/sh",image,"-ec",probe_script(),"probe",main,security,release,*version_targets.ordered_inventory(scoped,selected)],1800 if comprehensive_enabled() else 420)
        evidence=(report.get("_appsec") or {}).get("fix_discovery") or {}
        findings=evidence.get("findings") or vendor.scanner_findings(report)
        catalog_text,marker,rounds=output.partition("@@ENDREPOSITORIES\n")
        if not marker:
            raise ValueError("Missing official repository catalog")
        result=parse_version_rounds(rounds,inventory,findings)
        result["official_repository_catalog"]=parse_repository_catalog(catalog_text,inventory,selected,release)
        for catalog in [result,*result["alternative_catalogs"]]:
            version_targets.annotate(catalog,selected,unmatched)
            catalog.update(mirror=mirror,suite=release+"-backports",repository=main,
                           vendor_snapshot_sha256=evidence.get("snapshot_sha256"),
                           message="Read-only official Backports review; FixedVersion is not a trial prerequisite.")
            from . import severity_scope
            if severity_scope.focused(report):
                curl_range_review(catalog,findings,image,focused=True)
            else:
                curl_range_review(catalog,findings,image)
        job_watch.emit("binary_candidates",result["candidate_count"])
        return result
    finally:
        subprocess.run(["docker","rm","-f",name],check=False,timeout=30,
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)


def discover_all(image,report,plan):
    """Probe each authorized mirror separately; never merge unsigned indexes.

    The legacy primary catalog remains the primary display contract. Additional
    catalogs retain their own signed archive metadata and solver simulations.
    """
    if not comprehensive_enabled():
        return discover(image,report,plan)
    from . import apt_repository_review as repository_review
    from .workflow_control import StopRequested
    from .errors import safe_message
    priority=list(plan["mirror_priority"])
    if not priority or len(priority)!=len(set(priority)):
        raise ValueError("Invalid authorized mirror priority")
    previously_failed={a["mirror"]:a["status"] for a in plan.get("repository_attempts",[])
                       if a["status"] in ("transport_unavailable","index_endpoint_unavailable")}
    checks=[]
    catalogs=[]
    for mirror in priority:
        apt.package_mirrors.require_debian(mirror)
        job_watch.checkpoint()
        if mirror in previously_failed:
            checks.append({"mirror":mirror,"status":previously_failed[mirror],
                           "message":"Approved endpoint unavailable during initial APT probe"})
            continue
        try:
            catalog=discover(image,report,{**plan,"mirror":mirror})
        except StopRequested:
            raise
        except (OSError,ValueError,RuntimeError,subprocess.SubprocessError) as exc:
            status="discovery_unavailable"
            if isinstance(exc,subprocess.CalledProcessError):
                if repository_review.endpoint_unavailable(exc.stderr,apt.MIRRORS[mirror]):
                    status="index_endpoint_unavailable"
                elif repository_review.transport_error(exc.stderr):
                    status="transport_unavailable"
                else:
                    status="validation_or_tool_failure"
            elif isinstance(exc,subprocess.TimeoutExpired):
                status="transport_or_discovery_timeout"
            checks.append({"mirror":mirror,"status":status,"message":safe_message(exc,"patch_build")})
            continue
        checked_status=catalog["status"]
        if checked_status=="completed" and (
                (catalog.get("official_repository_catalog") or {}).get("status","completed")!="completed"
                or any(r.get("status")!="completed" for r in catalog.get("alternative_catalogs") or [])):
            checked_status="partial"
        checks.append({"mirror":mirror,"status":checked_status,
                       "candidate_count":catalog.get("candidate_count"),
                       "version_round_count":catalog.get("version_round_count")})
        catalogs.append(catalog)
    primary=next((c for c in catalogs if c.get("mirror")==plan["mirror"]),None)
    if primary is None:
        primary=next(iter(catalogs),{"status":"unavailable","mirror":plan["mirror"],
                                    "message":"No approved signed package catalog available"})
    return {**primary,"additional_mirror_catalogs":[c for c in catalogs if c is not primary],
            "mirror_checks":checks,"mirror_priority":priority,
            "all_mirrors_completed":all(c["status"]=="completed" for c in checks)}


def mirror_catalogs(catalog):
    return [catalog, *(catalog.get("additional_mirror_catalogs") or [])]


def version_catalogs(catalog):
    return [version for mirror in mirror_catalogs(catalog)
            for version in [mirror, *(mirror.get("alternative_catalogs") or [])]]
