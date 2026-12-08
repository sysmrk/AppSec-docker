"""Opt-in local candidate trials. Never authorize publication."""
import os
import re
import subprocess
import time
from collections import Counter
from . import apt_optimization as apt, binary_discovery as binary, native_apt, fix_discovery as vendor
from . import independent_scan, remediation_audit as audit, candidate_review, job_watch, version_targets, dependency_trial, dependency_review

def enabled():
    return os.getenv("APPSEC_V4_BACKPORT_TRIAL","false").lower()=="true"

MAX_TRIALS = 4
MAX_CONFIGURED_TRIALS = 24


def trial_limit():
    value=os.getenv("APPSEC_V4_BACKPORT_MAX_TRIALS",str(MAX_TRIALS))
    if not re.fullmatch(r"[0-9]{1,2}",value) or not 1<=int(value)<=MAX_CONFIGURED_TRIALS:
        raise ValueError("APPSEC_V4_BACKPORT_MAX_TRIALS must be between 1 and 24")
    return int(value)


LOCAL_RETAINED = ("selected_local_candidate","selected_local_version_only")


def comprehensive_v5():
    return (os.getenv("APPSEC_V5_NATIVE_TEST","false").strip().lower()=="true"
            and os.getenv("APPSEC_V4_FLEET_TEST","false").strip().lower()=="true")


def version_only_enabled():
    # V5 tests compatible upgrades even if Trivy reports no reduction.
    return comprehensive_v5() or os.getenv("APPSEC_V4_BACKPORT_VERSION_ONLY","false").lower()=="true"


def v5_trivy_only():
    # Explicit V5 local experiment only; never downgrade a configured
    # independent scanner after it fails.
    return (os.getenv("APPSEC_V5_NATIVE_TEST","false").strip().lower()=="true"
            and os.getenv("APPSEC_V4_FLEET_TEST","false").strip().lower()=="true"
            and not independent_scan.enabled())


def trivy_occurrences(report):
    return Counter(audit.target_key(t)+(v["PkgName"],v["VulnerabilityID"],
                    str(v.get("Severity") or "UNKNOWN").upper())
                   for t in report["Results"] for v in t.get("Vulnerabilities") or [])


def unchanged_findings_with_severity(a,b,ind_a,ind_b):
    """No count-only equivalence; require exact scanner-specific identities and severities."""
    def grype(summary):
        rows=summary.get("severity_occurrences")
        if not isinstance(rows,list):
            return None
        index=Counter()
        for row in rows:
            key=tuple(row[k] for k in ("id","package","type","namespace","severity"))
            n=row["count"]
            if key in index or not isinstance(n,int) or n<=0:
                return None
            index[key]=n
        if sum(index.values())!=summary["matches"]:
            return None
        severity=Counter()
        for key,n in index.items():
            severity[key[-1]]+=n
        if dict(severity)!=summary.get("severity"):
            return None
        return index
    ga,gb=grype(ind_a),grype(ind_b)
    return trivy_occurrences(a)==trivy_occurrences(b) and ga is not None and gb is not None and ga==gb

def _ranked_catalog(plan,catalog):
    if catalog.get("status")!="completed" or catalog.get("mirror")!=plan["mirror"]:
        return []
    groups={}
    for c in catalog.get("candidates") or []:
        groups.setdefault(c["installed_source"],[]).append(c)
    ranked=[]
    for source,rows in groups.items():
        if source in (catalog.get("fallback_blocked_groups") or {}):
            continue
        sim=(catalog.get("simulations") or {}).get(source) or {}
        if comprehensive_v5() and len({c.get("source_version") for c in rows})!=1:
            continue
        if sim.get("status") not in ("existing_package_upgrades_only","dependency_additions_not_authorized") or any(
            c.get("status")!="signed_binary_found" or c.get("security_status")=="UPSTREAM_REGRESSION_LEAD" or
            c.get("source_package")!=source or not re.fullmatch(r"[a-f0-9]{64}",c.get("sha256") or "") for c in rows):
            continue
        upstream_review_status=(catalog.get("curl_upstream_review") or {}).get("status","unavailable") if source=="curl" else "not_assessed"
        if source=="curl" and upstream_review_status!="completed" and not version_only_enabled():
            continue
        if source=="curl" and (catalog.get("curl_upstream_review") or {}).get("new_exposure_ids"):
            continue
        updates={c["package"]:{"before":c["before"],"after":c["candidate"]} for c in rows}
        if any(n not in plan["inventory"] or plan["inventory"][n]["version"]!=u["before"]
               or not apt.PKG.fullmatch(n) or not native_apt.VERSION.fullmatch(u["after"])
               or not vendor.ge(u["after"],u["before"]) or vendor.ge(u["before"],u["after"])
               for n,u in updates.items()):
            continue
        roots=updates
        pins={c["package"]:c["sha256"] for c in rows}
        closure_required=updates!=sim.get("changes") or sim.get("status")!="existing_package_upgrades_only"
        try:
            if closure_required:
                updates,pins=dependency_trial.transaction(plan,roots,sim)
                if any(pins.get(c["package"])!=c["sha256"] for c in rows):
                    raise ValueError("Root archive digest mismatch")
            incremental_updates(plan,updates)
        except ValueError:
            continue
        ids={v for c in rows for v in c.get("original_advisory_ids") or []}
        missing={v for c in rows for v in c.get("original_no_fixed_version_ids") or []}
        leads={v["id"] for c in rows for v in c.get("threshold_leads") or [] if v.get("id")}
        severity=max((c.get("original_highest_severity_rank",0) for c in rows),default=0)
        if ids:
            ranked.append(((-severity,-len(ids),-len(leads),source),
                           {"source":source,"updates":updates,"mirror":catalog["mirror"],
                            "source_version":rows[0].get("source_version") or rows[0]["candidate"],
                            "archive_hashes":pins,
                            "required_hashes":sorted(pins.values()),
                            "dependency_closure_required":closure_required,
                            "upstream_review_status":upstream_review_status,
                            "original_advisory_ids":sorted(ids),
                            "original_no_fixed_version_ids":sorted(missing),
                            "unique_advisory_leads":len(leads),
                            "version_rank":catalog.get("version_rank",1),
                            "severity_rank":severity,
                            "selection_basis":"newer_signed_binary_for_reported_package"}))
    return [row for _,row in sorted(ranked,key=lambda x:x[0])]

def ranked_candidates(plan,catalog):
    if comprehensive_v5():
        from functools import cmp_to_key
        priority=plan.get("mirror_priority") or [plan.get("mirror")]
        choices=[]
        for cat in binary.version_catalogs(catalog):
            mirror=cat.get("mirror",plan.get("mirror"))
            if mirror not in priority:
                continue
            choices.extend(_ranked_catalog({**plan,"mirror":mirror},cat))
        groups={}
        for choice in choices:
            groups.setdefault(choice["source"],[]).append(choice)
        def compare(a,b):
            av,bv=a.get("source_version"),b.get("source_version")
            if av and bv:
                ab,ba=vendor.ge(av,bv),vendor.ge(bv,av)
                if ab!=ba:
                    return -1 if ab else 1
            ak=(priority.index(a.get("mirror",plan.get("mirror"))),a["version_rank"])
            bk=(priority.index(b.get("mirror",plan.get("mirror"))),b["version_rank"])
            return (ak>bk)-(ak<bk)
        ordered=sorted(groups,key=lambda src:(-max(c["severity_rank"] for c in groups[src]),
                       -len({v for c in groups[src] for v in c["original_advisory_ids"]}),src))
        return [c for src in ordered for c in sorted(groups[src],key=cmp_to_key(compare))]
    if catalog.get("status")!="completed":
        return []
    choices=_ranked_catalog(plan,catalog)
    for alternative in catalog.get("alternative_catalogs") or []:
        if alternative.get("version_rank")==2:
            choices.extend(_ranked_catalog(plan,alternative))
    return sorted(choices,key=lambda c:(-c["severity_rank"],-len(c["original_advisory_ids"]),
                                        c["source"],c["version_rank"],-c["unique_advisory_leads"]))


def candidate_group_review(plan,catalog,ranked):
    """Explain every discovered group, including those filtered before trial."""
    eligible={(c.get("mirror",plan.get("mirror")),c["source"],c.get("version_rank",1)) for c in ranked}
    output=[]
    for cat in binary.version_catalogs(catalog):
        groups={}
        for c in cat.get("candidates") or []:
            groups.setdefault(c["installed_source"],[]).append(c)
        rank=cat.get("version_rank",1)
        mirror=cat.get("mirror",plan.get("mirror"))
        for source,rows in sorted(groups.items()):
            if not any(c.get("original_advisory_ids") for c in rows):
                continue
            sim=(cat.get("simulations") or {}).get(source) or {}
            reasons=[]
            if (mirror,source,rank) not in eligible:
                if cat.get("status")!="completed":
                    reasons.append("incomplete_catalog")
                if source in (cat.get("fallback_blocked_groups") or {}):
                    reasons.append(cat["fallback_blocked_groups"][source])
                if any(c.get("status")!="signed_binary_found" for c in rows):
                    reasons.append("archive_identity_unverified")
                if any(c.get("security_status")=="UPSTREAM_REGRESSION_LEAD" for c in rows):
                    reasons.append("upstream_regression_lead")
                if len({c.get("source_version") for c in rows})!=1:
                    reasons.append("mixed_source_versions")
                if sim.get("status") not in ("existing_package_upgrades_only","dependency_additions_not_authorized"):
                    reasons.append(sim.get("status") or "simulation_missing")
                reasons.extend((sim.get("closure_review") or {}).get("blockers") or [])
                if not reasons:
                    reasons.append("transaction_not_eligible")
            output.append({"source":source,"version_rank":rank,"mirror":mirror,
                           "status":"eligible" if (mirror,source,rank) in eligible else "blocked",
                           "versions":{c["package"]:c["candidate"] for c in rows},
                           "reasons":sorted(set(reasons)),"simulation_reason":sim.get("reason")})
    return output


def select(plan,catalog):
    ranked=ranked_candidates(plan,catalog)
    return ranked[0] if ranked else None

def archive_script(release, *, allow_additions=False):
    if release not in ("bookworm","trixie"):
        raise ValueError("Invalid release")
    prefix=binary.PROBE.split('apt-cache madison "$@"',1)[0]
    script='main=$1; security=$2; shift 2\nset -- "$main" "$security" '+release+' "$@"\n'+prefix+r'''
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
apt-get -s --no-remove --no-install-recommends install "$@" > "$work/sim"
awk '/^Inst /{
    if($3 !~ /^\[/ || $4 !~ /^\(/)exit 1;
    p=$2;sub(/:amd64$/,"",p);v=$4;sub(/^\(/,"",v);print p "=" v
} /^Remv |^Purg /{exit 1}' "$work/sim" > "$work/actual"
sort "$work/actual" -o "$work/actual"
cmp "$work/expected" "$work/actual"
grep -Eq '^[0-9]+ upgraded, 0 newly installed, 0 to remove and [0-9]+ not upgraded\.$' "$work/sim"
mkdir -p /tmp/appsec-download
cd /tmp/appsec-download
apt-get download "$@"
'''
    if allow_additions:
        script=script.replace("    old=$(dpkg-query -W -f='${Version}' \"$name\")\n    dpkg --compare-versions \"$old\" lt \"$ver\"\n    selection=$(dpkg --get-selections \"$name\")\n    if printf '%s\\n' \"$selection\" | grep -Eq '[[:space:]]hold$'; then exit 23; fi","    if old=$(dpkg-query -W -f='${Version}' \"$name\" 2>/dev/null); then\n        dpkg --compare-versions \"$old\" lt \"$ver\"\n        selection=$(dpkg --get-selections \"$name\")\n        if printf '%s\\n' \"$selection\" | grep -Eq '[[:space:]]hold$'; then exit 23; fi\n    fi")
        script=script.replace('if($3 !~ /^\\[/ || $4 !~ /^\\(/)exit 1;','i=3;if($i~/^\\[/)i++;if($i!~/^\\(/)exit 1;')
        script=script.replace('v=$4;','v=$i;')
        script=script.replace('0 newly installed','[0-9]+ newly installed')
        script=script.replace('apt-get -s --no-remove','apt-get -s -t "$suite-backports" --no-remove')
    return script

def gate(reports,ind_a,ind_b,*,additions=(),allow_version_only=False,trivy_only=False):
    comparison=audit.analyze({"scans":reports},benchmark=True)
    a,b=[r["raw_report"] for r in reports]
    ca,cb=candidate_review.counts(a),candidate_review.counts(b)
    def inventory(report):
        return sorted((t["Class"],t.get("Type") or "",audit.scan_evidence.stable_target(t["Target"]),
                       tuple(sorted(p["Name"] for p in t.get("Packages") or []))) for t in report["Results"])
    if trivy_only and not v5_trivy_only():
        raise ValueError("Trivy-only candidate gate is limited to the explicit V5 local pilot")
    diff={"status":"not_configured"} if trivy_only else independent_scan.compare(ind_a,ind_b)
    blockers=[]
    if comparison["comparison"]!="benchmark_observed" or comparison.get("introduced")!=0:
        blockers.append("trivy_new_or_unverified_findings")
    if not dependency_trial.inventory_matches(inventory(a),inventory(b),additions) or any(v.get("coverage_unknown") for v in comparison["cohorts"].values()):
        blockers.append("inventory_coverage_changed")
    if any(g.get("observation")=="no_longer_detected_package_not_in_inventory" for g in comparison["groups"]):
        blockers.append("finding_package_missing")
    if any(cb[s]>ca[s] for s in ca):
        blockers.append("trivy_severity_regression")
    if trivy_only:
        # Exact identities including severity, not just totals; a reduction
        # elsewhere cannot compensate for a new finding or severity change.
        if trivy_occurrences(b)-trivy_occurrences(a):
            blockers.append("trivy_occurrence_or_severity_regression")
    elif diff.get("status")!="observed" or diff.get("introduced_count")!=0:
        blockers.append("independent_new_or_unverified_findings")
    elif not dependency_trial.independent_inventory_matches(ind_a.get("package_types"),ind_b.get("package_types"),additions) or any((ind_b.get("severity") or {}).get(s,0)>(ind_a.get("severity") or {}).get(s,0)
             for s in set(ind_a.get("severity") or {})|set(ind_b.get("severity") or {})):
        blockers.append("independent_coverage_or_severity_regression")
    tr=sum(ca.values())-sum(cb.values())
    gr=(diff.get("before",0)-diff.get("after",0)) if diff.get("status")=="observed" else 0
    version_only=False
    if tr<=0 and gr<=0:
        if (allow_version_only and not blockers and tr==gr==0
                and (trivy_occurrences(a)==trivy_occurrences(b) if trivy_only
                     else unchanged_findings_with_severity(a,b,ind_a,ind_b))):
            version_only=True
        else:
            blockers.append("no_incremental_reduction")
    status=("rejected" if blockers else
            "selected_local_version_only" if version_only else "selected_local_candidate")
    return {"status":status,"blockers":blockers,
            "security_assessment":("rejected" if blockers else
                "no_observed_security_improvement" if version_only else "observed_finding_reduction"),
            "verified_fix_count":None,
            "comparison_scope":"trivy_only_local" if trivy_only else "trivy_and_independent",
            "trivy_before":ca,"trivy_after":cb,"trivy_net_reduction":tr,
            "independent_comparison":diff,"grype_net_reduction":gr,
            "publication_authorized":False,"functional_test_passed":False}

def cleanup(candidate):
    if candidate:
        subprocess.run(["docker","image","rm",candidate["candidate"]],check=False,timeout=30,
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)

def attempt(plan,report,catalog,stable,authorized):
    if comprehensive_v5():
        from . import trial_archive_cache
        from .optimization import comparison_session
        with trial_archive_cache.session() as cache, comparison_session() as scans:
            started=time.monotonic()
            candidate,summary=_attempt(plan,report,catalog,stable,authorized)
            return candidate,{**summary,"archive_reuse":cache.metrics(),"scan_reuse":scans.metrics(),
                              "elapsed_seconds":round(time.monotonic()-started,2)}
    return _attempt(plan,report,catalog,stable,authorized)


def _attempt(plan,report,catalog,stable,authorized):
    if not enabled() and not comprehensive_v5():
        return stable,{"status":"disabled"}
    if not independent_scan.enabled() and not v5_trivy_only():
        return stable,{"status":"blocked","message":"Independent scanning required"}
    ranked=ranked_candidates(plan,catalog)
    # No fixed count budget may silently skip eligible V5 source groups.
    # The catalog has explicit resource bounds; every discovered compatible
    # option is attempted unless its source group is already accepted.
    limit=len(ranked) if comprehensive_v5() else trial_limit()
    if not ranked or plan["mirror"] not in authorized:
        return stable,{"status":"not_attempted","message":"No eligible signed source group or approved mirror",
                       "candidate_group_review":candidate_group_review(plan,catalog,ranked)}
    attempts=[]
    accepted_groups=[]
    version_only_groups=[]
    selected=stable
    selected_result=None
    current_plan={**plan,"updates":dict(plan["updates"])}
    # V5 candidates are contiguous source groups, ordered newest first.
    # Do not commit a version-only option before trying the other signed
    # versions against the *same* accepted baseline.
    prefer_reduction=comprehensive_v5()
    pending=None
    def retain(candidate,result,source):
        nonlocal selected,selected_result,current_plan
        if result["status"]=="selected_local_version_only":
            version_only_groups.append(source)
        previous=selected
        selected=candidate
        selected_result=result
        accepted_groups.append(source)
        job_watch.emit("trial_retained")
        current_plan={**current_plan,"updates":dict(selected["updated_packages"])}
        if previous is not None and previous is not stable:
            cleanup(previous)

    def finish_pending():
        nonlocal pending
        if pending is not None:
            candidate,result,source,index=pending
            pending=None
            attempts[index]["retention_decision"]="retained_version_only_no_reducing_alternative"
            retain(candidate,result,source)

    try:
        attempted_sources=set()
        skipped_alternatives=0
        for chosen in ranked:
            if pending is not None and pending[2]!=chosen["source"]:
                finish_pending()
            if chosen["source"] in accepted_groups:
                skipped_alternatives+=1
                continue
            if len(attempts)>=limit:
                break
            job_watch.checkpoint()
            started=time.monotonic()
            job_watch.emit("trial_option",len(attempts)+1)
            mirror=chosen.get("mirror",plan["mirror"])
            if mirror not in authorized:
                candidate,result=selected,{"status":"rejected","message":"Mirror authorization revoked"}
            else:
                trial_plan={**current_plan,"mirror":mirror}
                if comprehensive_v5():
                    trial_plan["mirror_priority"]=[m for m in plan.get("mirror_priority",[plan["mirror"]]) if m in authorized]
                candidate,result=_attempt_one(trial_plan,report,selected,chosen)
            attempts.append({**result,"elapsed_seconds":round(time.monotonic()-started,2),"mirror":mirror,"version_rank":chosen.get("version_rank",1),
                             "source":chosen["source"],"requested_updates":chosen.get("updates",{}),
                             "upstream_review_status":chosen.get("upstream_review_status","not_assessed")})
            attempted_sources.add(chosen["source"])
            if result["status"] not in LOCAL_RETAINED:
                job_watch.emit("trial_rejected")
            elif type(result.get("trivy_net_reduction")) is int and result["trivy_net_reduction"]>0:
                job_watch.emit("trial_reduction",result["trivy_net_reduction"])
            elif result["status"]=="selected_local_version_only":
                job_watch.emit("trial_version_only")
            if result["status"] not in LOCAL_RETAINED:
                continue
            if prefer_reduction and result["status"]=="selected_local_version_only" and result.get("trivy_net_reduction",0)<=0:
                # Ranked versions are descending. Keep the first eligible
                # version-only image as a fallback, not as the next baseline.
                if pending is None:
                    pending=(candidate,result,chosen["source"],len(attempts)-1)
                    attempts[-1]["retention_decision"]="provisional_version_only"
                else:
                    attempts[-1]["retention_decision"]="discarded_lower_rank_version_only"
                    cleanup(candidate)
                continue
            if pending is not None:
                prior,_,_,index=pending
                cleanup(prior)
                pending=None
                attempts[index]["retention_decision"]="discarded_for_reducing_alternative"
            attempts[-1]["retention_decision"]="retained"
            retain(candidate,result,chosen["source"])
        finish_pending()
        eligible_sources={c["source"] for c in ranked}
        summary={"attempts":attempts,"eligible_groups":len(eligible_sources),"trial_limit":limit,
                 "candidate_group_review":candidate_group_review(plan,catalog,ranked),
                 "strategy":"prefer_observed_reduction_over_version_only" if prefer_reduction else "bounded_legacy_trials",
                 "unattempted_sources":sorted(eligible_sources-attempted_sources),
                 "eligible_version_options":len(ranked),"skipped_alternatives":skipped_alternatives,
                 "accepted_groups":accepted_groups,"accepted_group_count":len(accepted_groups),
                 "version_only_groups":version_only_groups,
                 "contains_version_only_steps":bool(version_only_groups),
                 "unattempted_group_count":len(eligible_sources-attempted_sources)}
        if selected_result:
            status="selected_local_version_only" if version_only_groups else selected_result["status"]
            return selected,{**selected_result,**summary,"status":status,
                             "security_assessment":("contains_unverified_version_only_upgrades" if version_only_groups
                                                    else selected_result.get("security_assessment","observed_finding_reduction")),
                             "message":"Local candidates accumulated; each step compared against the last retained image. Version-only upgrades do not establish security improvement."}
        return stable,{**attempts[-1],**summary,
                       "message":"No attempted Backports group passed the local security gate"}
    except BaseException:
        if pending is not None:
            cleanup(pending[0])
        if selected is not stable:
            cleanup(selected)
        raise

def incremental_updates(plan,updates):
    """A Backports version must advance the actual planned baseline, not just the original."""
    result={}
    for name,row in updates.items():
        previous=plan["updates"].get(name)
        if previous is not None and previous["before"]!=row["before"]:
            raise ValueError("Original version differs from accepted transaction")
        before=previous["after"] if previous is not None else row["before"]
        if before is None:
            if not dependency_trial.enabled() or any(k.split(":")[0]==name.split(":")[0] for k in plan.get("inventory",{})):
                raise ValueError("New dependency not authorized")
        elif not vendor.ge(row["after"],before):
            raise ValueError("Candidate would downgrade accepted version")
        elif vendor.ge(before,row["after"]):
            if comprehensive_v5() and previous is not None and row["after"]==before:
                continue
            raise ValueError("Candidate does not advance accepted version")
        result[name]={"before":before,"after":row["after"]}
    if not result:
        raise ValueError("Candidate has no newer version than accepted baseline")
    return result


def cumulative_archive_pins(plan,stable,chosen):
    """Keep accepted archives pinned except explicitly superseded newer versions."""
    incremental_updates(plan,chosen["updates"])
    pins=dict(chosen["archive_hashes"])
    if set(pins)!=set(chosen["updates"]) or any(not re.fullmatch(r"[a-f0-9]{64}",h) for h in pins.values()):
        raise ValueError("Incomplete new archive pins")
    if stable is None:
        if plan["updates"]:
            raise ValueError("Accepted baseline missing for cumulative transaction")
        return pins
    if stable.get("base_image_id")!=plan["image_id"] or stable.get("updated_packages")!=plan["updates"]:
        raise ValueError("Accepted baseline does not match cumulative plan")
    records=stable.get("package_provenance") or {}
    if set(records)!=set(plan["updates"]):
        raise ValueError("Accepted baseline archive evidence incomplete")
    for name,row in records.items():
        digest=row.get("archive_sha256") or ""
        if (row.get("installed_identity_verified") is not True
                or row.get("binary_version")!=plan["updates"][name]["after"]
                or not re.fullmatch(r"[a-f0-9]{64}",digest)):
            raise ValueError("Accepted baseline archive identity mismatch")
        if name not in chosen["updates"]:
            pins[name]=digest
        elif chosen["updates"][name]["after"]==plan["updates"][name]["after"] and pins[name]!=digest:
            raise ValueError("Same-version archive content differs across mirrors")
    return pins


def download_pinned_groups(image,updates,dest,*,release,origins,pins,authorized):
    """Retrieve exact cumulative archives from their own approved mirrors.

    Each group is authenticated independently. The offline APT build then
    resolves and validates the whole pinned transaction, without downloading
    dependencies or removing any packages. No version/hash substitution.
    """
    import tempfile
    from pathlib import Path
    from . import apt_provenance
    if release not in ("bookworm","trixie") or set(origins)!=set(updates) or set(pins)!=set(updates):
        raise ValueError("Incomplete cumulative archive origins or pins")
    if not set(origins.values())<=set(authorized):
        raise RuntimeError("APT_TRANSACTION_BLOCKED: Previously pinned archive mirror is no longer authorized")
    prefix=binary.PROBE.split('apt-cache madison "$@"',1)[0]
    script='main=$1; security=$2; shift 2\nset -- "$main" "$security" '+release+' "$@"\n'+prefix+'''
mkdir -p /tmp/appsec-download
cd /tmp/appsec-download
apt-get download "$@"
'''
    from . import trial_archive_cache
    cache=trial_archive_cache.CURRENT.get()
    dest=Path(dest)
    hashes={}
    for mirror in authorized:
        group={n:u for n,u in updates.items() if origins[n]==mirror}
        if not group:
            continue
        apt.package_mirrors.require_debian(mirror)
        job_watch.checkpoint()
        with tempfile.TemporaryDirectory(prefix="appsec-mirror-",dir=dest.parent) as tmp:
            directory=Path(tmp)
            if cache is None:
                downloaded=native_apt.download(image,mirror,group,directory,script=script)
            else:
                downloaded={}
                missing={}
                for n,u in group.items():
                    key=cache.key(image,release,mirror,n,u,pins[n])
                    restored=cache.restore(key,directory)
                    if restored:
                        filename,digest=restored
                        downloaded[filename]=digest
                    else:
                        missing[n]=u
                if missing:
                    with tempfile.TemporaryDirectory(prefix="appsec-missing-",dir=dest.parent) as new:
                        fresh=Path(new)
                        fresh_hashes=native_apt.download(image,mirror,missing,fresh,script=script)
                        records=apt_provenance.archive_manifest(fresh,missing,fresh_hashes,apt.run,{n:pins[n] for n in missing})
                        for n,row in records.items():
                            file=fresh/row["archive_filename"]
                            cache.remember(cache.key(image,release,mirror,n,missing[n],pins[n]),file)
                            if (directory/file.name).exists():
                                raise ValueError("Duplicate cached/downloaded archive filename")
                            file.rename(directory/file.name)
                        downloaded.update(fresh_hashes)
            apt_provenance.archive_manifest(directory,group,downloaded,apt.run,{n:pins[n] for n in group})
            for file in directory.iterdir():
                target=dest/file.name
                if target.exists():
                    raise ValueError("Duplicate archive filename in cumulative transaction")
                file.rename(target)
            hashes.update(downloaded)
    if len(hashes)!=len(updates):
        raise ValueError("Incomplete multi-mirror archive set")
    return hashes


def _attempt_one(plan,report,stable,chosen):
    trial=None
    accepted=False
    try:
        job_watch.emit("backport_trial")
        pins=cumulative_archive_pins(plan,stable,chosen)
        incremental=incremental_updates(plan,chosen["updates"])
        combined={**plan,"updates":{**plan["updates"],**chosen["updates"]}}
        combined["plan_sha256"]=apt.plan_digest(combined)
        release=vendor.RELEASES[str(report["Metadata"]["OS"]["Name"]).split(".")[0]]
        cumulative_additions=[n for n,u in combined["updates"].items() if u["before"] is None]
        if len(cumulative_additions)>dependency_review.MAX_ADDITIONS:
            raise ValueError("Cumulative dependency addition budget exceeded")
        if cumulative_additions and not dependency_trial.enabled():
            raise ValueError("Dependency trials disabled")
        if comprehensive_v5():
            records=(stable or {}).get("package_provenance") or {}
            origins={n:(plan["mirror"] if n in incremental else
                        records.get(n,{}).get("repository_mirror") or (stable or {}).get("mirror") or plan["mirror"])
                     for n in combined["updates"]}
            combined["archive_mirrors"]=origins
            combined["plan_sha256"]=apt.plan_digest(combined)
            def downloader(image,updates,dest):
                return download_pinned_groups(image,updates,dest,release=release,origins=origins,pins=pins,
                                              authorized=plan["mirror_priority"])
            trial=native_apt._build_exact(combined,generic=True,downloader=downloader,
                                          required_hashes=sorted(pins.values()),required_archive_sha256=pins,
                                          allow_additions=bool(cumulative_additions))
        else:
            trial=native_apt._build_exact(combined,generic=True,
                                          archive_script=archive_script(release,allow_additions=bool(cumulative_additions)),
                                          required_hashes=sorted(pins.values()),required_archive_sha256=pins,
                                          allow_additions=bool(cumulative_additions))
        # Re-pinning a previously observed archive is not new proof of an
        # independently matched signed index record. Preserve its evidence level.
        if stable:
            for name,old in stable["package_provenance"].items():
                if name in incremental:
                    continue
                row=trial["package_provenance"][name]
                row["approved_index_digest_matched"]=old.get("approved_index_digest_matched",False)
                row["repository_origin_status"]=old.get("repository_origin_status","not_independently_recorded")
                if old.get("repository_mirror"):
                    row["repository_mirror"]=old["repository_mirror"]
                if old.get("repository_release"):
                    row["repository_release"]=old["repository_release"]
        # Exact root and dependency pins are sourced from the authenticated
        # same-release + backports index set. This does not identify a specific
        # suite or prove that a newer-suite advisory applies to the binary.
        for name,digest in chosen["archive_hashes"].items():
            if name not in incremental:
                continue
            row=trial["package_provenance"].get(name)
            if (row and row.get("approved_index_digest_matched") is True
                    and row.get("archive_sha256")==digest):
                row["repository_origin_status"]="debian_stable_backports_signed_index"
                row["repository_release"]=str(report["Metadata"]["OS"]["Name"]).split(".")[0]
                row["repository_mirror"]=plan["mirror"]
        baseline=stable["candidate_image_id"] if stable else plan["image_id"]
        from .optimization import offline_compare
        reports,hashes,scanner=offline_compare([baseline,trial["candidate_image_id"]],report["_appsec"]["scanner_image"])
        trivy_only=v5_trivy_only()
        ind_a,ind_b={},{}
        if not trivy_only:
            ind_a,_,_=independent_scan.scan(baseline,reports[0]["raw_report"])
            ind_b,_,_=independent_scan.scan(trial["candidate_image_id"],reports[1]["raw_report"])
        new_dependencies=sorted(n for n,u in incremental.items() if u["before"] is None)
        result=gate(reports,ind_a,ind_b,additions=new_dependencies,
                    allow_version_only=version_only_enabled(),trivy_only=trivy_only)
        result["added_dependencies"]=new_dependencies
        result["upstream_review_status"]=chosen.get("upstream_review_status","not_assessed")
        # A missing optional upstream feed does not establish a fix. Keep
        # even a reducing trial labelled unverified in the explicit local lab.
        if (chosen["source"]=="curl" and result["upstream_review_status"]!="completed"
                and result["status"]=="selected_local_candidate"):
            result["status"]="selected_local_version_only"
            result["security_assessment"]="observed_reduction_upstream_evidence_unavailable"
        # Compare each incremental step using the same snapshots. If an earlier
        # accepted trial used different inputs, do not claim a cumulative win.
        snapshot={"trivy_db_files_sha256":hashes,"trivy_image_id":scanner,
                  "grype_db_files_sha256":ind_a.get("db_files_sha256"),
                  "grype_image_id":ind_a.get("grype_image_id"),
                  "syft_image_id":ind_a.get("syft_image_id")}
        prior=(stable or {}).get("backport_comparison_snapshot")
        if prior is not None and prior!=snapshot:
            result["status"]="rejected"
            result["blockers"].append("cumulative_scanner_snapshot_changed")
        result.update(source=chosen["source"],updates=incremental,
                      superseded_packages=sorted(set(plan["updates"]) & set(chosen["updates"])),
                      selection_basis=chosen["selection_basis"],original_advisory_ids=chosen["original_advisory_ids"],
                      original_no_fixed_version_ids=chosen["original_no_fixed_version_ids"],
                      target_observations=version_targets.observations(reports,incremental),trivy_db_files_sha256=hashes,
                      trivy_image_id=scanner,independent_db_files_sha256=ind_a.get("db_files_sha256"),
                      baseline_image_id=baseline,trial_image_id=trial["candidate_image_id"],
                      trial_plan_sha256=combined["plan_sha256"])
        job_watch.checkpoint()
        if result["status"] in LOCAL_RETAINED:
            trial["backport_comparison_snapshot"]=snapshot
            trial["contains_version_only_steps"]=bool((stable or {}).get("contains_version_only_steps") or result["status"]=="selected_local_version_only")
            trial["security_assessment"]=("contains_unverified_version_only_upgrades" if trial["contains_version_only_steps"]
                                          else result["security_assessment"])
            trial["verified_fix_count"]=None
            accepted=True
            return trial,result
        return stable,result
    except (ValueError,RuntimeError,OSError,KeyError,TypeError,subprocess.SubprocessError) as exc:
        from .workflow_control import StopRequested
        from .errors import safe_message
        if isinstance(exc,StopRequested):
            raise
        return stable,{"status":"rejected","source":chosen["source"],"message":safe_message(exc,"patch_build")}
    finally:
        if trial and not accepted:
            cleanup(trial)
