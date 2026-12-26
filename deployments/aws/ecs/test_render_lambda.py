import importlib.util
import unittest
from argparse import Namespace
from pathlib import Path


SCRIPT = Path(__file__).with_name("render-lambda.py")
SPEC = importlib.util.spec_from_file_location("render_lambda", SCRIPT)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class RenderLambdaTest(unittest.TestCase):
    def args(self):
        return Namespace(
            image="123456789012.dkr.ecr.us-west-2.amazonaws.com/caphe-lambda@sha256:" + "a" * 64,
            role="arn:aws:iam::123456789012:role/caphe-lambda",
            access_point_arn="arn:aws:elasticfilesystem:us-west-2:123456789012:access-point/fsap-abcdef01",
            queue_arn="arn:aws:sqs:us-west-2:123456789012:caphe-jobs",
            subnet=["subnet-a", "subnet-b"],
            security_group=["sg-a"],
            function_name="caphe-sqs-worker",
            architecture="x86_64",
            memory=4096,
            timeout=900,
            ephemeral_storage=4096,
        )

    def test_renders_event_driven_efs_worker(self):
        definitions = MODULE.render(self.args())
        function = definitions["lambda-function.json"]
        mapping = definitions["sqs-event-source.json"]
        self.assertEqual(function["FileSystemConfigs"][0]["LocalMountPath"], "/mnt/caphe")
        self.assertEqual(function["Environment"]["Variables"]["CAPHE_CLUSTER_ROOT"], "/mnt/caphe")
        self.assertEqual(function["Environment"]["Variables"]["GRYPE_DB_CACHE_DIR"], "/mnt/caphe/grype-db")
        self.assertEqual(function["Environment"]["Variables"]["GRYPE_DB_AUTO_UPDATE"], "false")
        self.assertEqual(mapping["FunctionResponseTypes"], ["ReportBatchItemFailures"])
        self.assertEqual(mapping["BatchSize"], 1)

    def test_rejects_unpinned_image(self):
        args = self.args()
        args.image = "123456789012.dkr.ecr.us-west-2.amazonaws.com/caphe-lambda:latest"
        with self.assertRaisesRegex(ValueError, "sha256"):
            MODULE.render(args)

    def test_rejects_non_access_point_filesystem_arn(self):
        args = self.args()
        args.access_point_arn = "arn:aws:elasticfilesystem:us-west-2:123456789012:file-system/fs-1234"
        with self.assertRaisesRegex(ValueError, "access-point"):
            MODULE.render(args)

    def test_rejects_out_of_range_resources_and_invalid_network_ids(self):
        for field, value in (("memory", 10241), ("ephemeral_storage", 10241), ("timeout", 901), ("timeout", 839), ("subnet", ["not-a-subnet"])):
            with self.subTest(field=field):
                args = self.args()
                setattr(args, field, value)
                with self.assertRaises(ValueError):
                    MODULE.render(args)


if __name__ == "__main__":
    unittest.main()
