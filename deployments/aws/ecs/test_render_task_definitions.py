import argparse
import importlib.util
from pathlib import Path
import unittest


spec = importlib.util.spec_from_file_location("render_ecs", Path(__file__).with_name("render-task-definitions.py"))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class TaskDefinitionsTest(unittest.TestCase):
    def args(self):
        return argparse.Namespace(
            cluster_image="example.invalid/caphe-cluster@sha256:" + "a" * 64,
            ui_image="example.invalid/caphe-ui@sha256:" + "b" * 64,
            region="us-west-2",
            execution_role="arn:aws:iam::123456789012:role/ecsExecution",
            task_role="arn:aws:iam::123456789012:role/capheTask",
            auth_secret_arn="arn:aws:secretsmanager:us-west-2:123456789012:secret:caphe-auth",
            efs_id="fs-12345678",
            access_point="fsap-12345678",
            control_log_group="/ecs/caphe-control",
            worker_log_group="/ecs/caphe-worker",
            architecture="X86_64",
        )

    def test_control_worker_and_db_updater_share_encrypted_efs(self):
        definitions = module.render(self.args())
        self.assertEqual(set(definitions), {"control.json", "worker.json", "grype-db-update.json"})
        control, worker, update = (definitions[name] for name in ("control.json", "worker.json", "grype-db-update.json"))
        self.assertEqual(control["volumes"], worker["volumes"])
        self.assertEqual(control["volumes"], update["volumes"])
        efs = control["volumes"][0]["efsVolumeConfiguration"]
        self.assertEqual(efs["transitEncryption"], "ENABLED")
        self.assertEqual(efs["authorizationConfig"]["iam"], "ENABLED")
        api, ui = control["containerDefinitions"]
        self.assertEqual(api["secrets"][0]["name"], "CAPHE_AUTH_JSON")
        self.assertIn("--auth-env=CAPHE_AUTH_JSON", api["command"])
        self.assertIn("--api=http://127.0.0.1:8787", ui["command"])
        self.assertNotIn("secrets", worker["containerDefinitions"][0])
        self.assertNotIn("secrets", update["containerDefinitions"][0])
        self.assertEqual(update["containerDefinitions"][0]["command"], ["db", "update"])
        worker_env = {item["name"]: item["value"] for item in worker["containerDefinitions"][0]["environment"]}
        update_env = {item["name"]: item["value"] for item in update["containerDefinitions"][0]["environment"]}
        self.assertEqual(worker_env["GRYPE_DB_CACHE_DIR"], update_env["GRYPE_DB_CACHE_DIR"])

    def test_rejects_floating_images(self):
        args = self.args()
        args.cluster_image = "example.invalid/caphe-cluster:latest"
        with self.assertRaises(ValueError):
            module.render(args)


if __name__ == "__main__":
    unittest.main()
