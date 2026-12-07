"""Real signed Ubuntu Noble archive staging, offline install and inventory."""
import subprocess
from unittest.mock import patch
from appsecctl import native_ubuntu as ubuntu, apt_optimization as apt, scan_evidence, backport_trial

def main():
    ref="ubuntu:noble-20240429"
    subprocess.run(["docker","pull","--platform","linux/amd64",ref],check=True,timeout=180)
    image=scan_evidence.local_image_id(ref)
    before=apt.inventory(image)
    report={"Metadata":{"OS":{"Family":"ubuntu","Name":"24.04"}},"_appsec":{"image_id":image}}
    candidate=None
    try:
        with patch.object(ubuntu.audit,"verified",return_value=True):
            plan,candidate,history=ubuntu.plan_and_build(image,report)
        assert plan["updates"] and candidate,"Old Noble fixture must have upgrades"
        print("Ubuntu automatic plan attempts:",history)
        after=apt.inventory(candidate["candidate_image_id"])
        assert apt.inventory(image)==before
        assert all(after[n]["version"]==v["after"] for n,v in plan["updates"].items())
        assert not candidate["publication_authorized"]
        print("Real Ubuntu signed offline upgrades:",len(plan["updates"]))
        backport_trial.cleanup(candidate)
        candidate=None
        # The synthetic finding selects one installed package with a known
        # available upgrade; the APT transaction and installed bytes are real.
        from appsecctl import severity_scope
        target=next((n for n in ("libssl3t64","libc6","base-files") if n in plan["updates"]),sorted(plan["updates"])[0])
        scoped={**report,"_appsec":{"image_id":image,"scope":severity_scope.FOCUSED},
                "Results":[{"Class":"os-pkgs","Type":"ubuntu","Vulnerabilities":[
                    {"PkgName":target,"InstalledVersion":before[target]["version"],"Severity":"HIGH","VulnerabilityID":"CVE-2099-1111"}]}]}
        with patch.object(ubuntu.audit,"verified",return_value=True),patch.dict("os.environ",{"APPSEC_V5_NATIVE_TEST":"true","APPSEC_V4_FLEET_TEST":"true"}):
            plan,candidate,history=ubuntu.plan_and_build(image,scoped)
            assert plan["target_packages"]==[target] and target in plan["updates"] and candidate
            assert plan["selection_scope"]=="critical_high_and_required_dependencies"
            print("Ubuntu targeted automatic plan attempts:",history)
        final=apt.inventory(candidate["candidate_image_id"])
        assert apt.inventory(image)==before
        assert set(final)==set(before)
        assert all(final[n]["version"]==plan["updates"].get(n,{}).get("after",v["version"]) for n,v in before.items())
        print("Real targeted Ubuntu signed offline upgrade:",target,len(plan["updates"]),"exact updated packages")

    except subprocess.CalledProcessError as exc:
        print((exc.stderr or "")[-4096:])
        print((exc.stdout or "")[-4096:])
        raise
    finally:
        backport_trial.cleanup(candidate)

if __name__=="__main__":
    main()
