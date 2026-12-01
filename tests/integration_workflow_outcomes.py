"""Run against the migrated, disposable PostgreSQL used by the database CI job."""
from unittest.mock import patch
from uuid import uuid4

from fastapi import HTTPException
from appsecctl import api, cli, db, manual_workflows as mw, ui_queries, workflow_control
from appsecctl.finding_comparison import stored_finding, findings
from appsecctl.scan_evidence import NoFixableOS
from test_remediation_audit import payload


def main():
    with db.connect() as conn:
        admin = conn.execute("SELECT id,role FROM users WHERE username='admin'").fetchone()
        viewer = {"id": str(uuid4()), "role": "viewer"}
        source = "example.invalid/workflow-outcome:ci"
        flow = mw.create(conn, source, None, str(admin["id"]))
        pipeline = db.create_pipeline(conn, db.get_or_create_image(conn, source), source)
        db.finish_job(conn, flow["scan_job_id"], pipeline)
        db.finish_pipeline(conn, pipeline, "success")
        before, after = payload()["scans"]
        for scan in (before, after):
            scan["id"] = str(uuid4())
        def save(scan):
            db.insert_scan_started(conn, scan["id"], pipeline, db.get_or_create_image(conn, scan["image_ref"]),
                                   scan["image_ref"], scan["phase"])
            db.update_scan_success(conn, scan["id"], "/reports/fixture.json", scan["raw_report"], {})
            db.insert_vulnerabilities(conn, scan["id"], [stored_finding(r) for r in findings(scan)])
        save(before)
        result = mw.decide(conn, flow["id"], admin, "approve_patch")
        conn.execute("UPDATE pipeline_jobs SET status='running' WHERE id=%s", (result["patch_job_id"],))
        assert ui_queries.scan_vulnerabilities(conn, before["id"], None)["findings"]
        assert not any(str(r["id"]) == pipeline for r in ui_queries.overview_data(conn, viewer)["pipelines"])
        assert not any(str(r["id"]) == flow["scan_job_id"] for r in db.list_jobs(conn, user=viewer))
        for kind, identifier in (("pipeline", pipeline), ("pipeline_job", result["patch_job_id"]), ("scan", before["id"])):
            try:
                api.require_resource(conn, viewer, kind, identifier)
            except HTTPException as exc:
                assert exc.status_code == 403
            else:
                raise AssertionError(f"private {kind} visible to unrelated user")

    with patch.object(cli, "patch_from_scan", side_effect=NoFixableOS("No updates")), \
         patch.object(cli, "write_pipeline_report_if_ready"), patch.object(cli, "print_summary"):
        cli.continue_pipeline_patch(pipeline)
    with db.connect() as conn:
        db.finish_job(conn, result["patch_job_id"], pipeline)
        workflow_control.advance(conn, result["patch_job_id"])
        row = mw.get_workflow(conn, flow["id"], admin)
        assert row["no_candidate"] and row["state"] == "completed" and row["decision"] == "approve_patch"
        assert not row["publish_job_id"]
        # Exercise historical set-based diff records through the current UI read model.
        patch_id = str(uuid4())
        db.insert_patch_started(conn, patch_id, pipeline, before["id"], source, "destination:ci")
        db.update_patch_success(conn, patch_id, None)
        conn.execute("UPDATE patch_runs SET local_image_ref=%s,local_image_id=%s WHERE id=%s",
                     (after["image_ref"], after["raw_report"]["_appsec"]["image_id"], patch_id))
        save(after)
        db.insert_scan_diff(conn, pipeline, before["id"], after["id"], [], [], [])
        diff = ui_queries.pipeline_details(conn, pipeline)["diffs"][0]
        assert (diff["report_fixed_count"], diff["report_remaining_count"], diff["coverage_unknown_count"]) == (1, 2, 1)
        assert diff["report_introduced_count"] == 1
        details=ui_queries.pipeline_details(conn,pipeline)
        assert [x["finding_metrics"]["total"] for x in details["scans"]]==[4,3]
    print("Private workflow visibility, no-update completion and historical comparison verified")


if __name__ == "__main__":
    main()
