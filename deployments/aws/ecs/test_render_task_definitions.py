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

    def test_sqs_mode_uses_separate_roles_and_queue_worker(self):
        args = self.args()
        args.sqs_queue_url = "https://sqs.us-west-2.amazonaws.com/123456789012/caphe-jobs"
        args.control_task_role = "arn:aws:iam::123456789012:role/capheControl"
        args.worker_task_role = "arn:aws:iam::123456789012:role/capheWorker"
        definitions = module.render(args)
        control = definitions["control.json"]
        worker = definitions["worker.json"]
        self.assertEqual(control["taskRoleArn"], args.control_task_role)
        self.assertEqual(worker["taskRoleArn"], args.worker_task_role)
        self.assertIn("--sqs-queue-url=" + args.sqs_queue_url, control["containerDefinitions"][0]["command"])
        self.assertEqual(worker["containerDefinitions"][0]["command"][:3], ["cluster", "sqs", "worker"])
        self.assertIn("--queue-url=" + args.sqs_queue_url, worker["containerDefinitions"][0]["command"])

    def test_sqs_mode_rejects_plaintext_queue(self):
        args = self.args()
        args.sqs_queue_url = "http://localhost:4566/queue/caphe-jobs"
        with self.assertRaisesRegex(ValueError, "HTTPS"):
            module.render(args)

    def test_sqs_mode_rejects_non_aws_endpoint(self):
        args = self.args()
        args.sqs_queue_url = "https://example.invalid/123456789012/caphe-jobs"
        with self.assertRaisesRegex(ValueError, "AWS HTTPS"):
            module.render(args)

    def test_fifo_worker_uses_one_queue_slot(self):
        args = self.args()
        args.sqs_queue_url = "https://sqs.us-west-2.amazonaws.com/123456789012/caphe-jobs.fifo"
        worker = module.render(args)["worker.json"]["containerDefinitions"][0]
        self.assertIn("--concurrency=1", worker["command"])

    def test_lambda_mode_caps_admitted_job_timeout(self):
        args = self.args()
        args.sqs_queue_url = "https://sqs.us-west-2.amazonaws.com/123456789012/caphe-jobs"
        args.lambda_worker = True
        definitions = module.render(args)
        self.assertIn("--max-timeout=14m", definitions["control.json"]["containerDefinitions"][0]["command"])


if __name__ == "__main__":
    unittest.main()
