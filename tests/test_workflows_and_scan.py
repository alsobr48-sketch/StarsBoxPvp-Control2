import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

REPO = Path(__file__).resolve().parents[1]


def read(rel):
    return (REPO / rel).read_text(encoding="utf-8")


class WorkflowContractTests(unittest.TestCase):
    def test_phase1_workflow_preserved_and_manual_only(self):
        text = read(".github/workflows/phase1-connectivity-test.yml")
        self.assertIn("workflow_dispatch", text)
        self.assertIn("runs-on: ubuntu-latest", text)
        self.assertIn("contents: read", text)
        self.assertNotIn("secrets.", text)
        self.assertNotIn("schedule:", text)
        for var in ("MC_SFTP_HOST", "MC_SFTP_PORT", "MC_RCON_HOST", "MC_RCON_PORT"):
            self.assertIn(f"vars.{var}", text)

    def test_ci_workflow(self):
        text = read(".github/workflows/ci.yml")
        for needle in ("push:", "pull_request", "contents: read", "timeout-minutes",
                       "unittest discover", "security_scan.py", "validate_yaml.py"):
            self.assertIn(needle, text)
        self.assertNotIn("secrets.", text)

    def test_ci_downloads_pull_request_head_from_its_source_repository(self):
        text = read(".github/workflows/ci.yml")
        self.assertIn(
            "SOURCE_REPOSITORY: ${{ github.event.pull_request.head.repo.full_name || github.repository }}",
            text,
        )
        self.assertIn('repo = os.environ["SOURCE_REPOSITORY"]', text)
        self.assertIn("pull_request may originate from a fork", text)

    def test_scheduled_monitor_is_gated_off_by_default(self):
        text = read(".github/workflows/monitor-scheduled.yml")
        self.assertIn('cron: "*/5 * * * *"', text)
        self.assertIn("ENABLE_SCHEDULED_CHECKS", text)
        self.assertIn("actions/cache@55cc8345863c7cc4c66a329aec7e433d2d1c52a9", text)
        self.assertIn("path: logs/", text)
        self.assertIn("starsboxpvp-monitor-state-${{ github.ref_name }}-", text)
        self.assertIn("steps.gate.outputs.enabled == 'true'", text)
        self.assertIn("--scheduled", text)
        self.assertNotIn("secrets.", text)
        env_example = read(".env.example")
        self.assertIn("ENABLE_SCHEDULED_CHECKS=false", env_example)

    def test_manual_monitor_workflow(self):
        text = read(".github/workflows/monitor-manual.yml")
        self.assertIn("workflow_dispatch", text)
        self.assertIn("starsboxpvp.monitor", text)
        self.assertNotIn("schedule:", text)

    def test_all_workflow_actions_are_pinned_to_full_commit_shas(self):
        import re

        workflows = REPO / ".github" / "workflows"
        for path in workflows.glob("*.yml"):
            for line in path.read_text(encoding="utf-8").splitlines():
                if "uses:" not in line:
                    continue
                action_ref = line.split("uses:", 1)[1].strip().split()[0]
                self.assertRegex(
                    action_ref,
                    r"^[^@]+@[0-9a-f]{40}$",
                    f"{path.name} uses a mutable or unpinned action reference: {action_ref}",
                )

    def test_no_self_hosted_runner_anywhere(self):
        workflows = REPO / ".github" / "workflows"
        for path in workflows.glob("*.yml"):
            for line in path.read_text(encoding="utf-8").splitlines():
                stripped = line.strip().lower()
                if stripped.startswith("runs-on:"):
                    self.assertNotIn("self-hosted", stripped, path.name)
                    self.assertIn("ubuntu-latest", stripped, path.name)

    def test_all_workflows_least_privilege_and_timeouts(self):
        workflows = REPO / ".github" / "workflows"
        for path in sorted(workflows.glob("*.yml")):
            text = path.read_text(encoding="utf-8")
            self.assertIn("contents: read", text, path.name)
            self.assertIn("timeout-minutes:", text, path.name)
            self.assertIn("concurrency:", text, path.name)


    def test_manual_readonly_workflow_scopes_credentials_and_has_no_write_tools(self):
        text = read(".github/workflows/readonly-server-manual.yml")
        self.assertIn("workflow_dispatch:", text)
        self.assertIn("contents: read", text)
        self.assertIn("timeout-minutes: 8", text)
        self.assertIn("server.latest_log_diagnostics", text)
        self.assertIn("server.bedrock_java_diagnostics", text)
        self.assertIn("server.java_warning_diagnostics", text)
        self.assertIn("server.read_file", text)
        self.assertIn("server.diagnostics", text)
        self.assertIn("server.full_diagnostics", text)
        self.assertIn("server.plugin_inventory", text)
        self.assertNotIn("shell.exec", text)
        self.assertNotIn("server.stop", text)
        job_env = text.split("    steps:", 1)[0]
        self.assertNotIn("secrets.", job_env)
        rcon_step = text.split("- name: Run one RCON read-only operation", 1)[1].split(
            "- name: Run one SFTP read-only operation", 1
        )[0]
        sftp_step = text.split("- name: Run one SFTP read-only operation", 1)[1].split(
            "- name: Run Gemini read-only assistant", 1
        )[0]
        gemini_step = text.split("- name: Run Gemini read-only assistant", 1)[1]
        self.assertIn("secrets.MC_RCON_PASSWORD", rcon_step)
        self.assertNotIn("secrets.MC_SFTP_PASSWORD", rcon_step)
        self.assertIn("secrets.MC_SFTP_PASSWORD", sftp_step)
        self.assertIn("server.plugin_inventory", sftp_step)
        self.assertNotIn("secrets.MC_RCON_PASSWORD", sftp_step)
        self.assertIn("inputs.tool == 'ai.ask'", gemini_step)
        self.assertIn("secrets.GEMINI_API_KEY", gemini_step)
        self.assertIn("RUNNER_TEMP/gemini_api_key.txt", gemini_step)
        self.assertIn("chmod 600", gemini_step)
        self.assertIn("GEMINI_API_KEY_FILE", gemini_step)
        self.assertIn("unset GEMINI_API_KEY", gemini_step)
        self.assertIn("trap", gemini_step)
        self.assertIn("secrets.MC_RCON_PASSWORD", gemini_step)
        self.assertIn("secrets.MC_SFTP_PASSWORD", gemini_step)

    def test_chatgpt_push_request_can_run_plugin_inventory_without_gemini(self):
        text = read(".github/workflows/readonly-server-manual.yml")
        self.assertIn("SFTP_PLUGIN_INVENTORY_DIRECT", text)
        direct = text.split(
            "- name: Run ChatGPT-triggered direct plugin storage inventory", 1
        )[1].split("- name: Run ChatGPT-triggered combined full server diagnostic", 1)[0]
        self.assertIn("secrets.MC_SFTP_PASSWORD", direct)
        self.assertIn("steps.sftp_host_key_pin.outputs.sha256", direct)
        self.assertIn("--tool server.plugin_inventory", direct)
        self.assertNotIn("secrets.MC_RCON_PASSWORD", direct)
        self.assertNotIn("GEMINI_API_KEY", direct)
        self.assertEqual(
            text.count("steps.chatgpt_request.outputs.mode != 'SFTP_PLUGIN_INVENTORY_DIRECT'"), 2
        )

    def test_chatgpt_push_request_can_inventory_geyser_resource_dirs_without_gemini(self):
        text = read('.github/workflows/readonly-server-manual.yml')
        self.assertIn('SFTP_GEYSER_RESOURCES_DIRECT', text)
        direct = text.split('- name: Run ChatGPT-triggered direct Geyser resource directory inventory', 1)[1].split('- name: Run ChatGPT-triggered combined full server diagnostic', 1)[0]
        self.assertIn('plugins/Geyser-Spigot/packs', direct)
        self.assertIn('plugins/Geyser-Spigot/custom_mappings', direct)
        self.assertIn('ParamikoSftpTransport', direct)
        self.assertIn('SftpReader', direct)
        self.assertIn('secrets.MC_SFTP_PASSWORD', direct)
        self.assertNotIn('latest.log', direct)
        self.assertNotIn('GEMINI_API_KEY', direct)
        self.assertNotIn('secrets.MC_RCON_PASSWORD', direct)
        self.assertEqual(text.count("steps.chatgpt_request.outputs.mode != 'SFTP_GEYSER_RESOURCES_DIRECT'"), 2)
    def test_chatgpt_push_request_can_read_boxpvp_configs_without_gemini(self):
        text = read(".github/workflows/readonly-server-manual.yml")
        self.assertIn("SFTP_BOX_CONFIGS_DIRECT", text)
        direct = text.split(
            "- name: Run ChatGPT-triggered direct BoxPvP and crossplay config reads", 1
        )[1].split("- name: Run ChatGPT-triggered combined full server diagnostic", 1)[0]
        for required_path in (
            "plugins/StarsBoxPvp/config.yml",
            "plugins/Geyser-Spigot/config.yml",
            "plugins/FloodPass/config.yml",
            "plugins/AuthMe/config.yml",
            "server.properties",
        ):
            self.assertIn(required_path, direct)
        self.assertIn("secrets.MC_SFTP_PASSWORD", direct)
        self.assertIn("steps.sftp_host_key_pin.outputs.sha256", direct)
        self.assertIn("server.read_file", direct)
        self.assertNotIn("latest.log", direct)
        self.assertIn("if ! python -m starsboxpvp.readonly_server", direct)
        self.assertNotIn("GEMINI_API_KEY", direct)
        self.assertNotIn("secrets.MC_RCON_PASSWORD", direct)
        self.assertEqual(
            text.count("steps.chatgpt_request.outputs.mode != 'SFTP_BOX_CONFIGS_DIRECT'"), 2
        )

    def test_chatgpt_push_request_can_list_plugin_jars_without_gemini(self):
        text = read(".github/workflows/readonly-server-manual.yml")
        self.assertIn("SFTP_PLUGIN_FILES_DIRECT", text)
        direct = text.split(
            "- name: Run ChatGPT-triggered direct plugin JAR file listing", 1
        )[1].split("- name: Run ChatGPT-triggered combined full server diagnostic", 1)[0]
        self.assertIn("secrets.MC_SFTP_PASSWORD", direct)
        self.assertIn("steps.sftp_host_key_pin.outputs.sha256", direct)
        self.assertIn("--tool server.plugin_files", direct)
        self.assertNotIn("secrets.MC_RCON_PASSWORD", direct)
        self.assertNotIn("GEMINI_API_KEY", direct)
        self.assertEqual(
            text.count("steps.chatgpt_request.outputs.mode != 'SFTP_PLUGIN_FILES_DIRECT'"), 2
        )

    def test_chatgpt_push_request_can_run_combined_full_diagnostics_without_gemini(self):
        text = read(".github/workflows/readonly-server-manual.yml")
        self.assertIn("FULL_SERVER_DIAGNOSTICS_DIRECT", text)
        direct = text.split(
            "- name: Run ChatGPT-triggered combined full server diagnostic", 1
        )[1].split("- name: Run one combined full server diagnostic", 1)[0]
        self.assertIn("secrets.MC_RCON_PASSWORD", direct)
        self.assertIn("secrets.MC_SFTP_PASSWORD", direct)
        self.assertIn("steps.sftp_host_key_pin.outputs.sha256", direct)
        self.assertIn("--tool server.full_diagnostics", direct)
        self.assertNotIn("GEMINI_API_KEY", direct)
        self.assertEqual(
            text.count("steps.chatgpt_request.outputs.mode != 'FULL_SERVER_DIAGNOSTICS_DIRECT'"), 2
        )

    def test_chatgpt_push_request_can_run_direct_sftp_without_gemini(self):
        text = read(".github/workflows/readonly-server-manual.yml")
        self.assertIn("SFTP_LOG_DIAGNOSTICS_DIRECT", text)
        direct = text.split(
            "- name: Run ChatGPT-triggered direct SFTP log diagnostics", 1
        )[1].split("- name: Run ChatGPT-triggered combined full server diagnostic", 1)[0]
        self.assertIn("secrets.MC_SFTP_PASSWORD", direct)
        self.assertIn("steps.sftp_host_key_pin.outputs.sha256", direct)
        self.assertIn("config/sftp_host_key_sha256.txt", text)
        self.assertIn("id: sftp_host_key_pin", text)
        self.assertNotIn("vars.MC_SFTP_HOST_KEY_SHA256", direct)
        self.assertIn("--tool server.latest_log_diagnostics", direct)
        self.assertNotIn("secrets.MC_RCON_PASSWORD", direct)
        self.assertNotIn("GEMINI_API_KEY", direct)
        self.assertEqual(
            text.count("steps.chatgpt_request.outputs.mode != 'SFTP_LOG_DIAGNOSTICS_DIRECT'"),
            2,
        )

    def test_chatgpt_push_request_can_run_bedrock_java_diagnostics_without_gemini(self):
        text = read(".github/workflows/readonly-server-manual.yml")
        self.assertIn("SFTP_BEDROCK_JAVA_DIAGNOSTICS_DIRECT", text)
        direct = text.split(
            "- name: Run ChatGPT-triggered Geyser Floodgate and Java diagnostics", 1
        )[1].split("- name: Run ChatGPT-triggered Java warning attribution", 1)[0]
        self.assertIn("secrets.MC_SFTP_PASSWORD", direct)
        self.assertIn("steps.sftp_host_key_pin.outputs.sha256", direct)
        self.assertIn("--tool server.bedrock_java_diagnostics", direct)
        self.assertNotIn("secrets.MC_RCON_PASSWORD", direct)
        self.assertNotIn("GEMINI_API_KEY", direct)
        self.assertEqual(
            text.count("steps.chatgpt_request.outputs.mode != 'SFTP_BEDROCK_JAVA_DIAGNOSTICS_DIRECT'"),
            2,
        )

    def test_chatgpt_push_request_can_run_java_warning_diagnostics_without_gemini(self):
        text = read(".github/workflows/readonly-server-manual.yml")
        self.assertIn("SFTP_JAVA_WARNING_DIAGNOSTICS_DIRECT", text)
        direct = text.split(
            "- name: Run ChatGPT-triggered Java warning attribution", 1
        )[1].split("- name: Run ChatGPT-triggered combined full server diagnostic", 1)[0]
        self.assertIn("secrets.MC_SFTP_PASSWORD", direct)
        self.assertIn("steps.sftp_host_key_pin.outputs.sha256", direct)
        self.assertIn("--tool server.java_warning_diagnostics", direct)
        self.assertNotIn("secrets.MC_RCON_PASSWORD", direct)
        self.assertNotIn("GEMINI_API_KEY", direct)
        self.assertEqual(
            text.count("steps.chatgpt_request.outputs.mode != 'SFTP_JAVA_WARNING_DIAGNOSTICS_DIRECT'"),
            2,
        )

    def test_chatgpt_push_request_can_run_direct_rcon_without_gemini(self):
        text = read(".github/workflows/readonly-server-manual.yml")
        self.assertIn("id: chatgpt_request", text)
        self.assertIn("RCON_DIAGNOSTICS_DIRECT", text)
        direct = text.split("- name: Run ChatGPT-triggered direct RCON diagnostic", 1)[1].split(
            "- name: Run one RCON read-only operation", 1
        )[0]
        self.assertIn("secrets.MC_RCON_PASSWORD", direct)
        self.assertIn("--tool server.diagnostics", direct)
        self.assertNotIn("GEMINI_API_KEY", direct)
        self.assertIn(
            "steps.chatgpt_request.outputs.mode != 'RCON_DIAGNOSTICS_DIRECT'",
            text,
        )

    def test_encrypted_plugin_backup_workflow_requires_confirm_and_key(self):
        text = read(".github/workflows/encrypted-plugin-backup.yml")
        self.assertIn("workflow_dispatch:", text)
        self.assertIn("confirm_plugin_backup", text)
        self.assertIn("default: false", text)
        self.assertIn("STARSBOX_BACKUP_ENCRYPTION_KEY", text)
        self.assertIn("MC_SFTP_PASSWORD", text)
        self.assertIn("actions/upload-artifact@bbbca2ddaa5d8feaa63e36b76fdaad77386f024f", text)
        self.assertIn("retention-days: 30", text)
        self.assertIn("StarsBoxPvp-plugins.sbx", text)
        self.assertNotIn("RCON", text)
        self.assertIn("contents: read", text)

    def test_approved_rcon_workflow_requires_manual_digest_and_confirmation(self):
        text = read(".github/workflows/approved-rcon-action.yml")
        self.assertIn("workflow_dispatch:", text)
        self.assertIn("confirm_apply:", text)
        self.assertIn("default: false", text)
        self.assertIn("proposal_json:", text)
        self.assertIn("approval_digest:", text)
        self.assertIn("reviewed_command:", text)
        self.assertIn("approval_id:", text)
        self.assertIn("contents: read", text)
        self.assertIn("timeout-minutes: 5", text)
        self.assertIn("runs-on: ubuntu-latest", text)
        self.assertIn("inputs.confirm_apply == true", text)
        self.assertIn("github.ref == 'refs/heads/main'", text)
        self.assertIn("secrets.MC_RCON_PASSWORD", text)
        self.assertIn("vars.MC_RCON_HOST", text)
        self.assertIn("python -m starsboxpvp.approved_rcon_action", text)
        self.assertNotIn("secrets.MC_SFTP_PASSWORD", text)
        self.assertNotIn("GEMINI_API_KEY", text)
        self.assertNotIn("contents: write", text)
        rcon_step = text.split("- name: Execute exactly one manually approved RCON proposal", 1)[1]
        self.assertIn("secrets.MC_RCON_PASSWORD", rcon_step)
        self.assertNotIn("MC_SFTP_PASSWORD", rcon_step)
        self.assertNotIn("GEMINI_API_KEY", rcon_step)

    def test_approved_rcon_workflow_does_not_expose_proposal_values_in_step_env(self):
        text = read(".github/workflows/approved-rcon-action.yml")
        self.assertNotIn("STARSBOX_PROPOSAL_JSON:", text)
        self.assertNotIn("STARSBOX_TYPED_APPROVAL_DIGEST:", text)
        self.assertNotIn("STARSBOX_MANUAL_APPROVAL_ID:", text)
        self.assertNotIn("STARSBOX_CONFIRM_APPLY:", text)
        self.assertIn("GITHUB_EVENT_PATH", read("src/starsboxpvp/approved_rcon_action.py"))
        execution = text.split("- name: Execute exactly one manually approved RCON proposal", 1)[1]
        self.assertIn("secrets.MC_RCON_PASSWORD", execution)
        self.assertNotIn("inputs.proposal_json", execution)
        self.assertNotIn("inputs.approval_digest", execution)
        self.assertNotIn("inputs.approval_id", execution)

    def test_approved_rcon_executor_is_not_added_to_readonly_workflow(self):
        text = read(".github/workflows/readonly-server-manual.yml")
        self.assertNotIn("approved_rcon_action", text)
        self.assertNotIn("execute_rcon_command", text)

    def test_manual_sftp_config_apply_uploads_encrypted_rollback_before_write(self):
        text = read(".github/workflows/approved-sftp-config-action.yml")
        self.assertIn("workflow_dispatch:", text)
        self.assertIn("mode:", text)
        self.assertIn("- apply", text)
        self.assertIn("- rollback", text)
        self.assertIn("confirm_apply:", text)
        self.assertIn("confirm_rollback:", text)
        self.assertIn("default: false", text)
        self.assertIn("approval_digest:", text)
        self.assertIn("rollback_approval_id:", text)
        self.assertIn("backup_run_id:", text)
        self.assertIn("contents: read", text)
        self.assertIn("actions: read", text)
        self.assertNotIn("contents: write", text)
        self.assertIn("retention-days: 7", text)
        self.assertIn("STARSBOX_BACKUP_ENCRYPTION_KEY", text)
        self.assertIn("secrets.MC_SFTP_PASSWORD", text)
        self.assertIn("actions/upload-artifact@bbbca2ddaa5d8feaa63e36b76fdaad77386f024f", text)
        self.assertIn("actions/download-artifact@37930b1c2abaa49bbe596cd826c3c89aef350131", text)
        self.assertIn("run-id: ${{ inputs.backup_run_id }}", text)
        self.assertIn("python -m starsboxpvp.config_edit_action prepare", text)
        self.assertIn("python -m starsboxpvp.config_edit_action apply", text)
        self.assertIn("python -m starsboxpvp.config_edit_action rollback", text)
        self.assertLess(
            text.index("- name: Upload encrypted single-file rollback artifact before any write"),
            text.index("- name: Apply the exact reviewed proposal and verify its remote hash"),
        )
        self.assertIn("refs/heads/main", text)
        self.assertIn("timeout-minutes: 10", text)
        self.assertNotIn("approved_rcon_action", text)
        sftp_client = read("src/starsboxpvp/sftp_client.py")
        self.assertIn("SERVER_WRITES_ENABLED = False", sftp_client)
        self.assertIn("server writes are disabled in this build", sftp_client)

    def test_sftp_config_action_does_not_connect_without_manual_confirmation(self):
        from starsboxpvp.config_edit_action import run_action

        def fail_connect(**kwargs):
            raise AssertionError("transport must not be constructed")

        result = run_action(
            "prepare",
            env={"STARSBOX_MODE": "apply", "STARSBOX_CONFIRM_APPLY": "false"},
            transport_factory=fail_connect,
        )
        self.assertEqual(result["executed"], False)
        self.assertEqual(result["reason"], "manual_apply_confirmation_missing")

    def test_sftp_config_action_rejects_malformed_proposal_before_connecting(self):
        from starsboxpvp.config_edit_action import (
            ConfigActionInputError,
            run_action,
        )

        def fail_connect(**kwargs):
            raise AssertionError("transport must not be constructed")

        with self.assertRaises(ConfigActionInputError):
            run_action(
                "prepare",
                env={
                    "STARSBOX_MODE": "apply",
                    "STARSBOX_CONFIRM_APPLY": "true",
                    "STARSBOX_PROPOSAL_JSON": "{broken",
                    "STARSBOX_TYPED_APPROVAL_DIGEST": "0" * 64,
                    "STARSBOX_MANUAL_APPROVAL_ID": "APR-000000000000",
                },
                transport_factory=fail_connect,
            )

    def test_yaml_workflows_parse_when_pyyaml_available(self):
        try:
            import yaml
        except ImportError:
            self.skipTest("PyYAML not installed")
        for path in sorted((REPO / ".github" / "workflows").glob("*.yml")):
            parsed = yaml.safe_load(path.read_text(encoding="utf-8"))
            self.assertIsInstance(parsed, dict, path.name)
            self.assertIn("jobs", parsed, path.name)


class SecretScanTests(unittest.TestCase):
    def test_repository_has_no_high_confidence_secrets(self):
        sys.path.insert(0, str(REPO / "scripts"))
        import security_scan  # noqa: WPS433 - local script import

        findings = security_scan.scan(REPO)
        self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
