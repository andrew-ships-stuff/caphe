#!/usr/bin/env python3
"""Render ECS Fargate task definitions without handling tenant tokens."""

import argparse
import json
import re
from pathlib import Path


IMAGE = re.compile(r"^[^\s]+@sha256:[0-9a-f]{64}$")
SQS_QUEUE = re.compile(r"^https://sqs(?:-fips)?\.[a-z0-9-]+\.amazonaws\.com(?:\.cn)?/[0-9]{12}/[A-Za-z0-9_-]{1,80}(?:\.fifo)?$")


def task(family, cpu, memory, region, execution_role, task_role, architecture, volume, containers):
    return {
        "family": family,
        "networkMode": "awsvpc",
        "requiresCompatibilities": ["FARGATE"],
        "cpu": str(cpu),
        "memory": str(memory),
        "executionRoleArn": execution_role,
        "taskRoleArn": task_role,
        "runtimePlatform": {"operatingSystemFamily": "LINUX", "cpuArchitecture": architecture},
        "volumes": [volume],
        "containerDefinitions": containers,
    }


def logs(region, group, stream):
    return {
        "logDriver": "awslogs",
        "options": {
            "awslogs-group": group,
            "awslogs-region": region,
            "awslogs-stream-prefix": stream,
        },
    }


def render(args):
    for value in (args.cluster_image, args.ui_image):
        if not IMAGE.fullmatch(value):
            raise ValueError("container images must be pinned by sha256 digest")
    queue_url = getattr(args, "sqs_queue_url", "")
    lambda_worker = getattr(args, "lambda_worker", False)
    if lambda_worker and not queue_url:
        raise ValueError("Lambda worker mode requires an SQS queue URL")
    if queue_url:
        if not SQS_QUEUE.fullmatch(queue_url):
            raise ValueError("SQS queue URL must be a regional AWS HTTPS queue URL")
    volume = {
        "name": "cluster-data",
        "efsVolumeConfiguration": {
            "fileSystemId": args.efs_id,
            "rootDirectory": "/",
            "transitEncryption": "ENABLED",
            "authorizationConfig": {"accessPointId": args.access_point, "iam": "ENABLED"},
        },
    }
    api = {
        "name": "api",
        "image": args.cluster_image,
        "essential": True,
        "user": "65532:65532",
        "command": [
            "cluster", "serve", "--listen=0.0.0.0:8787",
            "--root=/var/lib/caphe/cluster", "--auth-env=CAPHE_AUTH_JSON",
            "--workflow=caphe:default", "--git-host=github.com", "--network-enforced",
        ],
        "secrets": [{"name": "CAPHE_AUTH_JSON", "valueFrom": args.auth_secret_arn}],
        "portMappings": [{"containerPort": 8787, "protocol": "tcp"}],
        "mountPoints": [{"sourceVolume": "cluster-data", "containerPath": "/var/lib/caphe/cluster"}],
        "logConfiguration": logs(args.region, args.control_log_group, "api"),
    }
    if queue_url:
        api["command"].append("--sqs-queue-url=" + queue_url)
    if lambda_worker:
        api["command"].append("--max-timeout=14m")
    ui = {
        "name": "ui",
        "image": args.ui_image,
        "essential": True,
        "user": "65532:65532",
        "command": ["ui", "--listen=0.0.0.0:3000", "--api=http://127.0.0.1:8787"],
        "portMappings": [{"containerPort": 3000, "protocol": "tcp"}],
        "logConfiguration": logs(args.region, args.control_log_group, "ui"),
    }
    worker = {
        "name": "worker",
        "image": args.cluster_image,
        "essential": True,
        "user": "65532:65532",
        "command": [
            "cluster", "worker", "--root=/var/lib/caphe/cluster",
            "--concurrency=1", "--task-concurrency=2",
            "--ai-model-cache=/opt/caphe/models", "--network-enforced",
        ],
        "environment": [
            {"name": "SYFT_CHECK_FOR_APP_UPDATE", "value": "false"},
            {"name": "GRYPE_CHECK_FOR_APP_UPDATE", "value": "false"},
            {"name": "GRYPE_DB_AUTO_UPDATE", "value": "false"},
            {"name": "GRYPE_DB_CACHE_DIR", "value": "/var/lib/caphe/cluster/grype-db"},
        ],
        "mountPoints": [{"sourceVolume": "cluster-data", "containerPath": "/var/lib/caphe/cluster"}],
        "logConfiguration": logs(args.region, args.worker_log_group, "worker"),
    }
    if queue_url:
        worker["command"] = [
            "cluster", "sqs", "worker", "--queue-url=" + queue_url,
            "--root=/var/lib/caphe/cluster", "--network-enforced",
        ]
        if queue_url.endswith(".fifo"):
            worker["command"].append("--concurrency=1")
    db_update = {
        "name": "grype-db-update",
        "image": args.cluster_image,
        "essential": True,
        "user": "65532:65532",
        "entryPoint": ["/opt/caphe/bin/grype"],
        "command": ["db", "update"],
        "environment": [
            {"name": "GRYPE_DB_CACHE_DIR", "value": "/var/lib/caphe/cluster/grype-db"},
            {"name": "GRYPE_CHECK_FOR_APP_UPDATE", "value": "false"},
        ],
        "mountPoints": [{"sourceVolume": "cluster-data", "containerPath": "/var/lib/caphe/cluster"}],
        "logConfiguration": logs(args.region, args.worker_log_group, "grype-db-update"),
    }
    control_role = getattr(args, "control_task_role", None) or args.task_role
    worker_role = getattr(args, "worker_task_role", None) or args.task_role
    return {
        "control.json": task("caphe-control", 1024, 2048, args.region, args.execution_role, control_role, args.architecture, volume, [api, ui]),
        "worker.json": task("caphe-worker", 2048, 4096, args.region, args.execution_role, worker_role, args.architecture, volume, [worker]),
        "grype-db-update.json": task("caphe-grype-db-update", 1024, 2048, args.region, args.execution_role, args.task_role, args.architecture, volume, [db_update]),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cluster-image", required=True, help="ECR image URI pinned by digest")
    parser.add_argument("--ui-image", required=True, help="ECR image URI pinned by digest")
    parser.add_argument("--region", required=True)
    parser.add_argument("--execution-role", required=True)
    parser.add_argument("--task-role", required=True)
    parser.add_argument("--control-task-role", help="optional control task role with SQS SendMessage access")
    parser.add_argument("--worker-task-role", help="optional worker task role with SQS receive/delete access")
    parser.add_argument("--sqs-queue-url", default="", help="enable SQS-backed submission and worker mode")
    parser.add_argument("--lambda-worker", action="store_true", help="cap submitted job timeout at 14m for Lambda workers")
    parser.add_argument("--auth-secret-arn", required=True)
    parser.add_argument("--efs-id", required=True)
    parser.add_argument("--access-point", required=True)
    parser.add_argument("--control-log-group", required=True)
    parser.add_argument("--worker-log-group", required=True)
    parser.add_argument("--architecture", choices=["X86_64", "ARM64"], default="X86_64")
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
