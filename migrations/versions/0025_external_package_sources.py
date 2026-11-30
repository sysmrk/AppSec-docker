"""Activation of host-approved external binary sources."""
from alembic import op
revision="0025_external_package_sources"
down_revision="0024_automatic_output"
branch_labels=None
depends_on=None

def upgrade():
    op.execute("""CREATE TABLE external_package_source_settings (
        id INTEGER PRIMARY KEY CHECK(id=1),
        generation BIGINT NOT NULL DEFAULT 0 CHECK(generation>=0),
        policy_sha256 TEXT CHECK(policy_sha256 ~ '^[0-9a-f]{64}$'),
        selected JSONB NOT NULL DEFAULT '[]'::jsonb CHECK(jsonb_typeof(selected)='array'),
        updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
    )""")
    op.execute("INSERT INTO external_package_source_settings(id) VALUES(1)")

def downgrade():
    op.execute("DROP TABLE external_package_source_settings")
