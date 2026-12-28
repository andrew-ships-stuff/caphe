# SQS-backed cluster queue

`caphe cluster serve --sqs-queue-url URL` persists each admitted job to the shared cluster store and publishes a small job reference to SQS. Run `caphe cluster sqs worker --queue-url URL` against the same store to consume it. ECS Fargate and SQS-triggered Lambda examples are in [aws-lambda.md](aws-lambda.md).

The message contains only schema version, job ID, tenant, and an immutable reference derived from the workflow digest and stored ZIP bytes. The worker reloads the job and verifies those fields before claiming it. It uses the existing lease fence, scanner adapters, and digest-verified bundle. AI is disabled in SQS worker mode. A standard queue can process independent jobs concurrently; a FIFO queue requires `--concurrency=1` and uses the tenant as its message group.

The API requires `Idempotency-Key` for SQS submissions. It saves the job before publishing. If publication fails, the API returns `503`; retry the identical request with the same key to republish the existing job. `caphe cluster sqs enqueue --job-id JOB --queue-url URL` republishes one durable job for operator recovery. Duplicate references are safe after a terminal job is stored. A malformed or mismatched reference remains unacknowledged so the queue's redrive policy can move it to a dead-letter queue.

`POST /v1/text-jobs` also requires an idempotency key in SQS mode. Its source ZIP is verified against the persisted digest while queued or running, then removed after terminal completion. Duplicate terminal SQS messages continue to verify against that digest.

The worker polls with at most 32 concurrent jobs, extends message visibility during processing, and deletes a message only after durable success or failure. Set queue visibility above the longest admitted job plus the lease timeout, configure a dead-letter queue, and monitor message age and redrive counts. Set `--max-job-timeout` to match the API server's `--max-timeout`. Both processes need the same EFS-backed store; this integration does not copy source archives through SQS.

The ECS worker command is:

```bash
caphe cluster sqs worker --queue-url https://sqs.REGION.amazonaws.com/ACCOUNT/caphe-jobs \
  --root /var/lib/caphe/cluster --network-enforced \
  --concurrency 4 --task-concurrency 2 \
  --visibility-timeout 2h --max-job-timeout 1h
```

`--network-enforced` is an operator assertion. Enforce the worker's scanner network boundary in the task or function environment before enabling it. The control task needs SQS send permission; the worker needs receive, delete, and visibility-change permissions. See [aws-lambda.md](aws-lambda.md) for scoped IAM and network setup. Local tests use a fake SQS client and do not prove AWS queue, EFS, or IAM behavior.
