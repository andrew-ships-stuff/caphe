#!/usr/bin/env python3
"""Render a Lambda function and SQS event source mapping for Caphe jobs."""

import argparse
import json
import re
from pathlib import Path


IMAGE = re.compile(r"^[^\s]+@sha256:[0-9a-f]{64}$")
ACCESS_POINT = re.compile(r"^arn:aws:elasticfilesystem:[a-z0-9-]+:[0-9]{12}:access-point/fsap-[0-9a-f]+$")
QUEUE = re.compile(r"^arn:aws:sqs:[a-z0-9-]+:[0-9]{12}:[A-Za-z0-9_-]+(?:\.fifo)?$")
ROLE = re.compile(r"^arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9_+=,.@/-]+$")
SUBNET = re.compile(r"^subnet-[0-9a-f]+$")
SECURITY_GROUP = re.compile(r"^sg-[0-9a-f]+$")
FUNCTION = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def render(args):
    if not IMAGE.fullmatch(args.image):
        raise ValueError("Lambda image must be pinned by sha256 digest")
    if not ACCESS_POINT.fullmatch(args.access_point_arn):
        raise ValueError("a valid EFS access-point ARN is required")
    if not QUEUE.fullmatch(args.queue_arn):
        raise ValueError("a valid SQS queue ARN is required")
    if not ROLE.fullmatch(args.role) or not FUNCTION.fullmatch(args.function_name):
        raise ValueError("valid Lambda role and function name are required")
    if not args.subnet or not args.security_group or not all(SUBNET.fullmatch(value) for value in args.subnet) or not all(SECURITY_GROUP.fullmatch(value) for value in args.security_group):
        raise ValueError("valid subnet and security group IDs are required")
    if args.timeout < 1 or args.timeout > 900 or args.memory < 128 or args.memory > 10240 or args.ephemeral_storage < 512 or args.ephemeral_storage > 10240:
        raise ValueError("Lambda timeout, memory, and ephemeral storage are out of range")
    function = {
        "FunctionName": args.function_name,
        "PackageType": "Image",
        "Code": {"ImageUri": args.image},
        "Role": args.role,
        "Architectures": [args.architecture],
        "MemorySize": args.memory,
        "Timeout": args.timeout,
        "EphemeralStorage": {"Size": args.ephemeral_storage},
        "VpcConfig": {"SubnetIds": args.subnet, "SecurityGroupIds": args.security_group},
        "FileSystemConfigs": [{"Arn": args.access_point_arn, "LocalMountPath": "/mnt/caphe"}],
        "Environment": {"Variables": {
            "CAPHE_CLUSTER_ROOT": "/mnt/caphe",
            "CAPHE_NETWORK_ENFORCED": "true",
            "SYFT_CHECK_FOR_APP_UPDATE": "false",
            "GRYPE_CHECK_FOR_APP_UPDATE": "false",
            "GRYPE_DB_AUTO_UPDATE": "false",
            "GRYPE_DB_CACHE_DIR": "/mnt/caphe/grype-db",
        }},
    }
    mapping = {
        "FunctionName": args.function_name,
        "EventSourceArn": args.queue_arn,
        "BatchSize": 1,
        "FunctionResponseTypes": ["ReportBatchItemFailures"],
        "Enabled": True,
    }
    return {"lambda-function.json": function, "sqs-event-source.json": mapping}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True, help="ECR Lambda image URI pinned by sha256 digest")
    parser.add_argument("--role", required=True, help="Lambda execution role ARN")
    parser.add_argument("--access-point-arn", required=True)
    parser.add_argument("--queue-arn", required=True)
    parser.add_argument("--subnet", action="append", required=True)
    parser.add_argument("--security-group", action="append", required=True)
    parser.add_argument("--function-name", default="caphe-sqs-worker")
    parser.add_argument("--architecture", choices=["x86_64", "arm64"], default="x86_64")
    parser.add_argument("--memory", type=int, default=4096)
    parser.add_argument("--timeout", type=int, default=900)
    parser.add_argument("--ephemeral-storage", type=int, default=4096)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    try:
        definitions = render(args)
    except ValueError as exc:
        parser.error(str(exc))
    args.output_dir.mkdir(parents=True, exist_ok=True)
    for name, definition in definitions.items():
        (args.output_dir / name).write_text(json.dumps(definition, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
