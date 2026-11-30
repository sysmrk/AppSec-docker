import unittest
from unittest.mock import patch

from appsecctl import cli


def metadata(updated="2026-11-27T13:04:37Z", next_update="2026-11-28T13:04:37Z"):
    return {"Version": 2, "UpdatedAt": updated, "NextUpdate": next_update}


class TrivyDatabaseFreshnessTests(unittest.TestCase):
    def configure(self, allow_overdue=False):
        env_values = {
            "TRIVY_CACHE_VOLUME": "test-trivy-cache",
            "APPSEC_TRIVY_DB_ALLOW_OVERDUE_CACHE": "true" if allow_overdue else "false",
        }
        patches = [
            patch.object(cli, "env", side_effect=lambda key, default=None: env_values.get(key, default)),
            patch.object(cli, "trivy_max_age", return_value=72),
            patch.object(cli, "docker_base", return_value=["docker", "run"]),
            patch.object(cli, "timeout_seconds", return_value=180),
            patch.object(cli.job_watch, "checkpoint"),
            patch.object(cli.job_watch, "emit"),
            patch.object(cli, "run_trivy_command"),
            patch.object(cli, "trivy_stage_cleanup"),
            patch.object(cli, "trivy_mark_refresh"),
        ]
        started = [p.start() for p in patches]
        self.addCleanup(lambda: [p.stop() for p in reversed(patches)])
        return dict(zip(["env", "max_age", "docker_base", "timeout", "checkpoint", "emit",
                         "run", "cleanup", "mark"], started))

    def test_overdue_candidate_is_never_activated_by_default(self):
        mocks = self.configure()
        active = metadata()
        candidate = metadata()
        with patch.object(cli, "trivy_cache_metadata", side_effect=[active, candidate, active]), \
             patch.object(cli, "trivy_db_age_hours", side_effect=[70.8, 70.8, 70.8]), \
             patch.object(cli, "trivy_metadata_fresh", side_effect=[False, False, False]), \
             patch.object(cli, "trivy_refresh_recent", return_value=False), \
             patch.object(cli, "trivy_activate_stage") as activate:
            with self.assertRaisesRegex(RuntimeError, "No fresh approved database"):
                cli.prepare_trivy_database("trivy:test", "mirror.example/aquasec/trivy-db:2")
        activate.assert_not_called()
        mocks["mark"].assert_called_once()

    def test_explicit_overdue_fallback_is_opt_in(self):
        self.configure(allow_overdue=True)
        active = metadata()
        candidate = metadata()
        with patch.object(cli, "trivy_cache_metadata", side_effect=[active, candidate, active]), \
             patch.object(cli, "trivy_db_age_hours", side_effect=[70.8, 70.8, 70.8]), \
             patch.object(cli, "trivy_metadata_fresh", side_effect=[False, False, False]), \
             patch.object(cli, "trivy_refresh_recent", return_value=False), \
             patch.object(cli, "trivy_activate_stage") as activate:
            self.assertIsNone(cli.prepare_trivy_database("trivy:test", "mirror.example/aquasec/trivy-db:2"))
        activate.assert_not_called()

    def test_overdue_cache_cooldown_fails_fast_by_default(self):
        self.configure()
        with patch.object(cli, "trivy_cache_metadata", return_value=metadata()), \
             patch.object(cli, "trivy_db_age_hours", return_value=70.8), \
             patch.object(cli, "trivy_metadata_fresh", return_value=False), \
             patch.object(cli, "trivy_refresh_recent", return_value=True), \
             patch.object(cli, "run_trivy_command") as run:
            with self.assertRaisesRegex(RuntimeError, "refresh is in cooldown"):
                cli.prepare_trivy_database("trivy:test", "mirror.example/aquasec/trivy-db:2")
        run.assert_not_called()

    def test_fresh_cache_needs_no_registry_request(self):
        self.configure()
        with patch.object(cli, "trivy_cache_metadata", return_value=metadata("2026-11-30T10:00:00Z","2026-12-01T10:00:00Z")), \
             patch.object(cli, "trivy_db_age_hours", return_value=1.0), \
             patch.object(cli, "trivy_metadata_fresh", return_value=True), \
             patch.object(cli, "run_trivy_command") as run:
            self.assertIsNone(cli.prepare_trivy_database("trivy:test", "mirror.example/aquasec/trivy-db:2"))
        run.assert_not_called()

    def test_fresh_candidate_replaces_overdue_cache(self):
        self.configure()
        active = metadata()
        candidate = metadata("2026-11-30T10:00:00Z", "2026-12-01T10:00:00Z")
        with patch.object(cli, "trivy_cache_metadata", side_effect=[active, candidate]), \
             patch.object(cli, "trivy_db_age_hours", side_effect=[70.8, 1.0]), \
             patch.object(cli, "trivy_metadata_fresh", side_effect=[False, True, True]), \
             patch.object(cli, "trivy_refresh_recent", return_value=False), \
             patch.object(cli, "trivy_activate_stage") as activate:
            self.assertIsNone(cli.prepare_trivy_database("trivy:test", "mirror.example/aquasec/trivy-db:2"))
        activate.assert_called_once()
