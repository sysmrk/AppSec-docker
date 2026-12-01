"""Run actual native build on nginx with local synthetic .deb upgrades.

Only signed archive retrieval/plan generation are substituted with deterministic
fixtures. No external package downloads, no push. Real dpkg, apt check,
BuildKit, image identity, configuration, inventory, and HTTP smoke checks.
"""
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from uuid import uuid4
import hashlib
import shutil
import subprocess
from appsecctl import native_apt as native, apt_optimization as apt, scan_evidence, v4_validation


def run(*args):
    subprocess.run(args,check=True,timeout=180)


def package(root,name,version,depends=None):
    pkg=root/(name+"-"+version)
    (pkg/"DEBIAN").mkdir(parents=True)
    control=f"Package: {name}\nVersion: {version}\nArchitecture: all\nMaintainer: AppSec CI <ci@example.invalid>\nDescription: offline test fixture\n"
    if depends:
        control+=f"Pre-Depends: {depends}\n"
    (pkg/"DEBIAN/control").write_text(control)
    data=pkg/"usr/share"/name
    data.mkdir(parents=True)
    (data/"version").write_text(version)
    archive=root/(name+"_"+version+"_all.deb")
    run("dpkg-deb","--build","--root-owner-group",str(pkg),str(archive))
    return archive


def main():
    tag="appsec-ci/native-base:"+uuid4().hex
    outputs=[]
    try:
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            initial=root/"initial";initial.mkdir()
            updates=root/"updates";updates.mkdir()
            package(initial,"appsec-fixture-lib","1.0-1")
            package(initial,"appsec-fixture-app","1.0-1","appsec-fixture-lib (= 1.0-1)")
            new=[package(updates,"appsec-fixture-lib","1.0-2"),
                 package(updates,"appsec-fixture-app","1.0-2","appsec-fixture-lib (= 1.0-2)")]
            # Only archive files enter the build context.
            context=root/"context";context.mkdir()
            for deb in initial.glob("*.deb"):
                shutil.copy2(deb,context/deb.name)
            (context/"Dockerfile").write_text(
                "FROM nginx:stable\n"
                "RUN --mount=type=bind,source=.,target=/tmp/fixtures,readonly dpkg --install /tmp/fixtures/appsec-fixture-lib*.deb && dpkg --install /tmp/fixtures/appsec-fixture-app*.deb && apt-get check && nginx -t\n")
            run("docker","buildx","build","--builder","default","--network=none","--pull=false","--load","-t",tag,str(context))
            original=scan_evidence.local_image_id(tag)
            rows=apt.inventory(original)
            plan={"schema":native.SCHEMA,"image_id":original,"mirror":"debian","mirror_priority":["debian"],
                  "inventory":rows,"report_sha256":"fixture-only","updates":{
                    "appsec-fixture-lib":{"before":"1.0-1","after":"1.0-2"},
                    "appsec-fixture-app":{"before":"1.0-1","after":"1.0-2"}}}
            plan["plan_sha256"]=apt.plan_digest(plan)
            def download(image,mirror,requested,dest):
                assert image==original and requested==plan["updates"]
                for deb in new:
                    shutil.copy2(deb,dest/deb.name)
                return {deb.name:hashlib.sha256(deb.read_bytes()).hexdigest() for deb in new}
            with patch.object(native,"plan",return_value=plan),patch.object(native,"download",side_effect=download):
                result=native.build(plan,{},plan["plan_sha256"],["debian"])
            outputs.append(result["candidate"])
            records=result["package_provenance"]
            assert set(records)==set(plan["updates"])
            for name,record in records.items():
                assert record["installed_identity_verified"] is True
                assert record["binary_version"]==plan["updates"][name]["after"]
                assert record["source_package"]==name
                assert record["source_version"]==record["binary_version"]
                assert record["archive_sha256"]==next(hashlib.sha256(deb.read_bytes()).hexdigest() for deb in new if deb.name.startswith(name+"_"))
            after=apt.inventory(result["candidate_image_id"])
            assert after["appsec-fixture-lib"]["version"]=="1.0-2"
            assert after["appsec-fixture-app"]["version"]=="1.0-2"
            assert apt.inventory(original)==rows
            assert v4_validation.matches(v4_validation.smoke(original),v4_validation.smoke(result["candidate_image_id"]))
            # An archive set with a missing approved dependency must fail before
            # installation and never return a candidate.
            def incomplete(image,mirror,requested,dest):
                shutil.copy2(new[0],dest/new[0].name)
                return {}
            with patch.object(native,"plan",return_value=plan),patch.object(native,"download",side_effect=incomplete):
                try:
                    native.build(plan,{},plan["plan_sha256"],["debian"])
                except ValueError as exc:
                    assert str(exc)=="Archive manifest does not match planned transaction"
                else:
                    raise AssertionError("Incomplete approved archive set was accepted")
            # Exercise actual Pre-Depends addition, using exact fixture archives
            # and the same offline APT build path as a repository transaction.
            dep=package(updates,"appsec-fixture-newdep","1.0-1")
            app=package(updates,"appsec-fixture-app","1.0-3","appsec-fixture-newdep (= 1.0-1)")
            baseline=result["candidate_image_id"]
            closure={**plan,"image_id":baseline,"inventory":after,"updates":{
                "appsec-fixture-app":{"before":"1.0-2","after":"1.0-3"},
                "appsec-fixture-newdep":{"before":None,"after":"1.0-1"}}}
            closure["plan_sha256"]=apt.plan_digest(closure)
            pins={p.name.split("_")[0]:hashlib.sha256(p.read_bytes()).hexdigest() for p in (dep,app)}
            def exact_download(image,requested,dest):
                assert image==baseline and requested==closure["updates"]
                for deb in (dep,app):
                    shutil.copy2(deb,dest/deb.name)
                return {p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in (dep,app)}
            try:
                native._build_exact(closure,generic=True,downloader=exact_download,required_archive_sha256=pins)
            except ValueError as exc:
                assert "New dependencies require" in str(exc)
            else:
                raise AssertionError("Unauthorized dependency addition")
            added=native._build_exact(closure,generic=True,downloader=exact_download,
                                      required_archive_sha256=pins,allow_additions=True)
            outputs.append(added["candidate"])
            assert added["added_dependencies"]==["appsec-fixture-newdep"]
            assert apt.inventory(added["candidate_image_id"])["appsec-fixture-newdep"]["version"]=="1.0-1"
            assert added["package_provenance"]["appsec-fixture-newdep"]["installed_identity_verified"]
            assert apt.inventory(baseline)==after
            assert v4_validation.matches(v4_validation.smoke(baseline),v4_validation.smoke(added["candidate_image_id"]))
            print("Native upgrade regression: verified upgrades, exact authorized new dependency and HTTP parity; incomplete set rejected")
    finally:
        subprocess.run(["docker","image","rm",tag,*outputs],check=False,timeout=30)


if __name__=="__main__":
    main()
