# SQS-triggered Lambda or ECS workers

This deployment path is tracked by [issue #52](https://github.com/andrew-ships-stuff/caphe/issues/52) in milestone `v0.1.0`. It is an opt-in alternative to the shared-filesystem polling worker in [the ECS guide](aws.md). The API persists each admitted job and source snapshot to EFS, then publishes a bounded SQS reference containing the job ID, tenant, and an immutable digest. A worker reloads the job from EFS and verifies that reference before scanning. SQS delivery is at least once; lease fencing and terminal-job checks handle duplicate messages. No bearer token, repository path, scanner command, or source bytes go into SQS.

## Choose a worker

- **ECS SQS worker:** Run `caphe cluster sqs worker --queue-url URL --root /var/lib/caphe/cluster --network-enforced` as a long-lived service. It uses the existing cluster image and EFS mount.
- **Lambda SQS worker:** The SQS event source mapping invokes `caphe-lambda` with job references. The function does not poll SQS. Its Go handler returns individual message IDs in `batchItemFailures` when processing fails; the event source mapping must enable `ReportBatchItemFailures` for this response to take effect. Standard-queue records run with at most four concurrent handlers per invocation. FIFO batches stay ordered and stop after the first failure. The generated mapping uses batch size one. See [AWS's partial batch response contract](https://docs.aws.amazon.com/lambda/latest/dg/services-sqs-errorhandling.html).

Do not run both worker types against the same queue unless the capacity and duplicate-delivery behavior have been tested. Keep the existing `caphe cluster worker` service for deployments using the filesystem queue.

## Shared AWS resources

Create an SQS queue and a dead-letter queue with an explicit redrive policy. For the generated Lambda function's 900-second timeout, set the source queue visibility timeout to at least **5,400 seconds**; AWS recommends at least six times the function timeout for an SQS event source mapping. Configure a retention period and alarms for the oldest message age, DLQ depth, Lambda errors/throttles, and failed ECS tasks. [AWS SQS event source setup](https://docs.aws.amazon.com/lambda/latest/dg/services-sqs-configure.html) explains the visibility and retry behavior.

Use the same EFS access point for the ECS control task and whichever worker consumes the queue. The access point root must be writable by UID/GID 65532. Grant the control ECS task role `sqs:SendMessage` only on the source queue, and the ECS SQS worker role `sqs:ReceiveMessage`, `sqs:DeleteMessage`, `sqs:ChangeMessageVisibility`, and `sqs:GetQueueAttributes` only on that queue. The Lambda execution role needs the SQS receive/delete/attributes actions for its event source mapping, EFS `ClientMount`/`ClientWrite` for the access point, VPC network-interface permissions, and CloudWatch Logs write. Add `kms:Decrypt` only when the queue's customer-managed key requires it. Restrict the Lambda security group to outbound NFS port 2049 to EFS and allow inbound NFS from that group on the EFS mount target. Verify this egress boundary before setting `CAPHE_NETWORK_ENFORCED=true`. Lambda EFS mounts require a VPC configuration and an access point with a local path under `/mnt/`; see [AWS EFS access guidance](https://docs.aws.amazon.com/lambda/latest/dg/configuration-filesystem-efs.html).

## ECS control and SQS worker

Render the existing ECS tasks with SQS enabled. Supply image URIs pinned to reviewed SHA-256 digests. Use separate task roles so the control task does not receive consumer permissions and the worker does not receive producer permissions:

```bash
python3 deployments/aws/ecs/render-task-definitions.py \
  --cluster-image ACCOUNT.dkr.ecr.REGION.amazonaws.com/caphe-cluster@sha256:CLUSTER_DIGEST \
  --ui-image ACCOUNT.dkr.ecr.REGION.amazonaws.com/caphe-ui@sha256:UI_DIGEST \
  --region REGION --execution-role EXECUTION_ROLE_ARN --task-role EFS_TASK_ROLE_ARN \
  --control-task-role CONTROL_SEND_ROLE_ARN --worker-task-role WORKER_RECEIVE_ROLE_ARN \
  --auth-secret-arn AUTH_SECRET_ARN --efs-id EFS_ID --access-point ACCESS_POINT_ID \
  --control-log-group /ecs/caphe-control --worker-log-group /ecs/caphe-worker \
  --sqs-queue-url https://sqs.REGION.amazonaws.com/ACCOUNT/caphe-jobs \
  --output-dir /tmp/caphe-ecs
```

Register `control.json`, `worker.json`, and `grype-db-update.json` with `aws ecs register-task-definition --cli-input-json file://...`, then create the control and worker services as in [aws.md](aws.md). The API requires `Idempotency-Key` in SQS mode. After a lost submission response or transient `503` publish error, retry the identical request with the same key; the durable job keeps its identity and is republished. A new intentional run needs a new key. Direct `caphe cluster sqs enqueue --job-id JOB` is an operator recovery tool for a durable queued job, not a way to bypass API validation.

## Lambda image and event source

Build the Lambda image from a reviewed Go builder image and the same digest-pinned cluster image used by ECS. Both `GO_BUILDER_IMAGE` and `CLUSTER_IMAGE` Docker build arguments must include `@sha256:`; never substitute a floating tag. The final image inherits the installed scanner binaries and runs a Go Lambda runtime-interface client. Publish it to private ECR in the function's Region and record its digest:

```bash
docker buildx build --platform linux/amd64 \
  --build-arg GO_BUILDER_IMAGE=REVIEWED_GO_IMAGE@sha256:GO_IMAGE_DIGEST \
  --build-arg CLUSTER_IMAGE=REVIEWED_CLUSTER_IMAGE@sha256:CLUSTER_IMAGE_DIGEST \
  -f deployments/aws/ecs/Dockerfile.lambda \
  -t ACCOUNT.dkr.ecr.REGION.amazonaws.com/caphe-lambda:BUILD_ID --push .
```

Render the function and event source mapping with the pushed Lambda image digest:

```bash
python3 deployments/aws/ecs/render-lambda.py \
  --image ACCOUNT.dkr.ecr.REGION.amazonaws.com/caphe-lambda@sha256:LAMBDA_IMAGE_DIGEST \
  --role LAMBDA_EXECUTION_ROLE_ARN --access-point-arn EFS_ACCESS_POINT_ARN \
  --queue-arn SQS_QUEUE_ARN --subnet SUBNET_A --subnet SUBNET_B \
  --security-group LAMBDA_WORKER_SG --output-dir /tmp/caphe-lambda
aws lambda create-function --cli-input-json file:///tmp/caphe-lambda/lambda-function.json
aws lambda create-event-source-mapping --cli-input-json file:///tmp/caphe-lambda/sqs-event-source.json
```

For Lambda-only workers, render the ECS control task with `--sqs-queue-url URL --lambda-worker` and create **only** the control ECS service plus the Grype database update schedule. `--lambda-worker` caps API-admitted job timeouts at 14 minutes, leaving a minute below the generated 15-minute function timeout for startup and reporting. Keep worker inference disabled in this mode. Increase function memory and temporary storage only after measuring the pinned scanner set; the image must fit [Lambda's container image size quota](https://docs.aws.amazon.com/lambda/latest/dg/gettingstarted-limits.html). Update the function with a new image digest and wait for the update to finish before routing new messages to it.

The renderer requires a 15-minute function timeout because the paired ECS API template admits jobs lasting up to 14 minutes. Changing that limit requires changing both templates together and preserving time for startup and reporting.

The renderer points Grype at `/mnt/caphe/grype-db` on EFS and disables automatic database and tool update checks in the function. Run the scheduled Grype updater before processing jobs and verify its database is current. Scanner coverage in each bundle still records a missing or stale database.

## Validate before production

Use a private test account and a synthetic ZIP with no credentials. Submit one keyed job, confirm one SQS reference and a verified bundle, resend the same reference, kill a worker mid-job, and confirm the stale lease is reclaimed without duplicate published results. Repeat with invalid tenant/reference fields and a bad ZIP; no cross-tenant bundle or scanner execution should occur. Test the EFS atomic directory/rename behavior with two API replicas and two workers, and verify NFS-only egress at the worker security group. Measure scanner completion under the function timeout and confirm the Grype updater keeps the EFS database current. No such live AWS test is implied by the local renderer and handler tests.
