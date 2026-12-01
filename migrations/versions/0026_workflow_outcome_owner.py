"""Preserve private pipeline ownership and distinguish a completed no-update job."""
from alembic import op

revision = "0026_workflow_outcome_owner"
down_revision = "0025_external_package_sources"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("ALTER TABLE manual_workflows ADD COLUMN no_candidate boolean NOT NULL DEFAULT false")
    op.execute("ALTER TABLE pipeline_runs ADD COLUMN workflow_owner_id uuid REFERENCES users(id)")
    op.execute("""
        CREATE VIEW image_jobs_with_owner AS
        SELECT j.*, w.created_by AS workflow_owner_id
        FROM pipeline_jobs j LEFT JOIN manual_workflows w
          ON j.id IN (w.scan_job_id, w.patch_job_id, w.publish_job_id)
    """)
    op.execute("""
        UPDATE pipeline_runs p SET workflow_owner_id=j.workflow_owner_id
        FROM image_jobs_with_owner j WHERE p.id=j.pipeline_id AND j.workflow_owner_id IS NOT NULL
    """)
    # Keep ownership on each attempt even if a retry moves the job to a new pipeline.
    op.execute("""
        CREATE FUNCTION record_pipeline_workflow_owner() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            UPDATE pipeline_runs p SET workflow_owner_id=w.created_by FROM manual_workflows w
            WHERE p.id=NEW.pipeline_id AND w.scan_job_id=NEW.id AND p.workflow_owner_id IS NULL;
            RETURN NEW;
        END $$;
        CREATE TRIGGER pipeline_job_owner AFTER UPDATE OF pipeline_id ON pipeline_jobs
        FOR EACH ROW WHEN (NEW.pipeline_id IS NOT NULL AND NEW.pipeline_id IS DISTINCT FROM OLD.pipeline_id)
        EXECUTE FUNCTION record_pipeline_workflow_owner()
    """)


def downgrade():
    op.execute("DROP TRIGGER pipeline_job_owner ON pipeline_jobs")
    op.execute("DROP FUNCTION record_pipeline_workflow_owner()")
    op.execute("DROP VIEW image_jobs_with_owner")
    op.execute("ALTER TABLE pipeline_runs DROP COLUMN workflow_owner_id")
    op.execute("ALTER TABLE manual_workflows DROP COLUMN no_candidate")
