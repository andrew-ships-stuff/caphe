# Deploy Caphe on AWS

Caphe's API and workers share a filesystem queue. These are three supported
deployment shapes for that queue: one EC2 host with Docker Compose, EKS with
EFS, and ECS Fargate with EFS. Start with a private network and expose the
workbench through TLS. The workbench proxies `/api/` to the Caphe API, so users
can submit jobs through one endpoint. Each job bundle reports scanner coverage;
a completed job can still contain skipped or failed scanners.

An opt-in SQS queue with ECS or Lambda workers is described in [sqs.md](sqs.md) and [aws-lambda.md](aws-lambda.md).

The supplied ALB and ingress deployments terminate TLS at the edge and use HTTP on the private backend. Caphe also supports optional TLS 1.3 listeners via `--tls-cert` and `--tls-key` for a separately configured private hop; these flags are not enabled by the supplied AWS manifests. Measure edge and backend negotiation independently before making a post-quantum claim.

The cluster image currently contains Poutine, Syft, Grype, Gitleaks, and zizmor. It
uses Caphe's embedded `caphe:rules-core` pack but does not contain a Grype vulnerability database. The steps
below refresh a shared Grype database for offline workers. Verify the refresh
job and scan coverage before requiring dependency vulnerability coverage;
SAST still needs an available Opengrep executable. Do not treat a healthy
service or a successful job as proof of complete coverage.

## Shared preparation

Configure the AWS CLI for the intended account and region. Build
`deployments/docker/Dockerfile.cluster` and `Dockerfile.ui` for the target
CPU architecture. For EKS and ECS, push both images to private ECR repositories,
record the **image digests**, and deploy those digests rather than floating tags.
Allow the build host to download the pinned tools and model. A cluster worker
needs roughly 4 GiB of memory and local scratch space; size EFS for the retained
job archives and bundles. Give the API outbound HTTPS access only to approved
Git hosts when Git URL submissions are enabled. Set a retention period and
monitor EFS capacity and job failures.

Create tenant credentials with a random token of at least 32 characters:

```json
{"tokens":[{"tenant":"your-team","token":"REPLACE_WITH_A_RANDOM_TOKEN_OF_AT_LEAST_32_CHARACTERS"}]}
```

Keep the real file out of Git. Rotate it by replacing the secret and restarting
the API. The API authenticates tenant requests; TLS termination and access to
the workbench are the operator's responsibility. Restrict the UI to trusted
users and networks, since the browser holds a tenant bearer token.

## Single EC2 host with Compose

Use a Linux EC2 instance with enough CPU, memory, and EBS space for the API,
workbench, worker, and queue. Install Docker Engine with the Compose plugin and
clone a reviewed Caphe revision. Set the instance security group to allow SSH
only if needed; the supplied Compose file publishes the API and workbench on
host loopback. Connect with SSM Session Manager port forwarding or put a
separately managed TLS reverse proxy in front of the workbench.

```bash
cp deployments/docker/auth.example.json deployments/docker/auth.json
# Replace the example token with a random token; restrict auth.json to its owner.
chmod 600 deployments/docker/auth.json
make deploy-compose
curl --fail http://127.0.0.1:3000/healthz
```

`make deploy-compose` builds the images, runs the one-shot Grype database
updater, then starts the services. The updater has network access and writes
the database into the shared volume; the worker keeps `network_mode: none`.
Schedule the updater at least daily on the host, using
`docker compose -f deployments/docker/compose.yaml run --rm --no-deps grype-db-update`.
Check the updater exit status and logs; Grype rejects an old database. The API
and worker share a named Docker volume. Back up that volume and the tenant credentials together if job
history must survive replacement of the instance. For local browser access,
SSM's `AWS-StartPortForwardingSession` can forward host port 3000 to your
workstation without publishing the port to the VPC. The CLI can reach the same
workbench at `http://127.0.0.1:3000/api` through that tunnel. This path is a
single-host deployment; the named volume is not shared across EC2 instances.

## EKS with EFS

Provision an EKS cluster, EFS filesystem with mount targets in the worker
subnets, the EFS CSI driver with permission to create access points, and an
ingress controller that supports the included ALB Ingress. Allow NFS port 2049
from the EKS nodes to EFS; keep the workbench ingress internal. Use a network
policy enforcing CNI and confirm that the worker's deny-all policy is enforced.
EFS mounts are performed by the node and do not require pod egress.

Replace the filesystem ID in
[`efs-storageclass.yaml`](https://github.com/andrew-ships-stuff/caphe/blob/main/deployments/aws/eks/efs-storageclass.yaml), and
replace the host and ACM certificate ARN in
[`ingress.yaml`](https://github.com/andrew-ships-stuff/caphe/blob/main/deployments/aws/eks/ingress.yaml). Create a Kubernetes Secret
from the credentials file, then install the chart with the supplied AWS values:

```bash
kubectl apply -f deployments/aws/eks/efs-storageclass.yaml
kubectl create namespace caphe
kubectl -n caphe create secret generic caphe-auth --from-file=auth.json=/secure/path/auth.json
helm upgrade --install caphe deployments/helm/caphe --namespace caphe \
  -f deployments/aws/eks/values.yaml \
  --set auth.existingSecret=caphe-auth \
  --set image.repository=ACCOUNT.dkr.ecr.REGION.amazonaws.com/caphe-cluster \
  --set image.digest=sha256:CLUSTER_IMAGE_DIGEST \
  --set ui.image.repository=ACCOUNT.dkr.ecr.REGION.amazonaws.com/caphe-ui \
  --set ui.image.digest=sha256:UI_IMAGE_DIGEST
kubectl -n caphe apply -f deployments/aws/eks/ingress.yaml
kubectl -n caphe rollout status deployment/caphe-api
kubectl -n caphe rollout status deployment/caphe-worker
kubectl -n caphe create job caphe-grype-db-bootstrap --from=cronjob/caphe-grype-db-update
kubectl -n caphe wait --for=condition=complete job/caphe-grype-db-bootstrap --timeout=10m
```

Replace the digest placeholders with 64 lowercase hex characters. The chart
validates their format when provided. Its PVC uses EFS `ReadWriteMany`; the
StorageClass retains access points after deletion, so remove obsolete ones
deliberately. The example Ingress routes only the workbench; its `/api/` proxy
reaches the cluster API inside Kubernetes. Grant ECR pull access to the nodes or
pod identity as appropriate. Verify the ALB health check and TLS certificate
before sending a tenant token. The chart's Grype database CronJob refreshes
daily; allow it outbound HTTPS to the Grype database source while the worker
NetworkPolicy continues to deny network traffic. Check the bootstrap and
subsequent CronJob logs, and alert on failures.

## ECS Fargate with EFS

Provision an EFS filesystem and access point whose root is owned by UID/GID
65532 with permissions that allow the Caphe container to write. Create mount
targets in every task subnet. Grant the **task role** EFS `ClientMount` and
`ClientWrite` for that access point, and the **execution role** ECR pull,
CloudWatch Logs write, and `secretsmanager:GetSecretValue` for the auth secret.
Store the exact credentials JSON as a Secrets Manager secret. Create separate
CloudWatch log groups and two ECS services in one cluster: one replica of the
control task and one or more worker tasks. The control task runs the API and
workbench together, so the workbench talks to API loopback. Connect an internal
ALB to the control service on port 3000 with `/healthz` as its health check.

Generate registerable task definitions with reviewed image digests:

```bash
python3 deployments/aws/ecs/render-task-definitions.py \
  --cluster-image ACCOUNT.dkr.ecr.REGION.amazonaws.com/caphe-cluster@sha256:CLUSTER_IMAGE_DIGEST \
  --ui-image ACCOUNT.dkr.ecr.REGION.amazonaws.com/caphe-ui@sha256:UI_IMAGE_DIGEST \
  --region REGION --execution-role EXECUTION_ROLE_ARN --task-role TASK_ROLE_ARN \
  --auth-secret-arn AUTH_SECRET_ARN --efs-id EFS_ID --access-point ACCESS_POINT_ID \
  --control-log-group /ecs/caphe-control --worker-log-group /ecs/caphe-worker \
  --output-dir /tmp/caphe-ecs
aws ecs register-task-definition --cli-input-json file:///tmp/caphe-ecs/control.json
aws ecs register-task-definition --cli-input-json file:///tmp/caphe-ecs/worker.json
aws ecs register-task-definition --cli-input-json file:///tmp/caphe-ecs/grype-db-update.json
```

Pass `--architecture ARM64` if both images target arm64. Create the ECS services
using these two registered task families. For example, after creating a private
ECS cluster and an internal ALB target group with target type `ip`, register
the control task behind that target group and launch workers separately:

```bash
aws ecs create-service --cluster CAPHE_CLUSTER --service-name caphe-control \
  --task-definition caphe-control --desired-count 1 --launch-type FARGATE \
  --network-configuration 'awsvpcConfiguration={subnets=[SUBNET_A,SUBNET_B],securityGroups=[CONTROL_SG],assignPublicIp=DISABLED}' \
  --load-balancers 'targetGroupArn=CONTROL_TARGET_GROUP_ARN,containerName=ui,containerPort=3000'
aws ecs create-service --cluster CAPHE_CLUSTER --service-name caphe-worker \
  --task-definition caphe-worker --desired-count 1 --launch-type FARGATE \
  --network-configuration 'awsvpcConfiguration={subnets=[SUBNET_A,SUBNET_B],securityGroups=[WORKER_SG],assignPublicIp=DISABLED}'
aws ecs wait services-stable --cluster CAPHE_CLUSTER \
  --services caphe-control caphe-worker
```

Replace the placeholders with your cluster, private subnet, security group,
and target group identifiers. Attach a TLS listener to the ALB and route it
to the control target group. Give the control task a security group
that permits ALB traffic to port 3000, outbound NFS to EFS, and outbound HTTPS
through controlled egress to approved Git hosts and required AWS endpoints.
Give worker tasks a **separate**
security group with no inbound rules and outbound NFS to EFS only. Remove its
default allow-all egress rule. Fargate tasks always have a network interface;
the security group enforces the worker network boundary declared by
`--network-enforced`. Verify it in the deployed VPC before accepting untrusted
repositories. The EFS mount uses TLS and IAM authorization in both tasks.

Secrets Manager injects the JSON into the API process environment. Limit ECS
Exec and task inspection permissions accordingly; rotate the secret by deploying
a fresh control task. Worker tasks receive no tenant secret. Keep their root
filesystem and ephemeral storage sized for scanner scratch files.

Run the `caphe-grype-db-update` task once before submitting jobs and schedule
it daily through EventBridge Scheduler. The
[`grype-db-schedule.example.json`](https://github.com/andrew-ships-stuff/caphe/blob/main/deployments/aws/ecs/grype-db-schedule.example.json)
file is a Scheduler input template: replace its cluster, registered task
definition, Scheduler role, subnet, and security group placeholders, then run
`aws scheduler create-schedule --cli-input-json file://path/to/edited-schedule.json`.
Update the schedule's task-definition ARN whenever the cluster image is replaced.
The Scheduler role needs `ecs:RunTask` for this task definition and
`iam:PassRole` for its task and execution roles; see the
[AWS ECS scheduled-task role guidance](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/CWE_IAM_role.html).
Give this maintenance task a separate
security group with outbound NFS to EFS and HTTPS to the Grype database source;
it must use the same EFS access point as workers. For the first update:

```bash
aws ecs run-task --cluster CAPHE_CLUSTER --task-definition caphe-grype-db-update \
  --launch-type FARGATE \
  --network-configuration 'awsvpcConfiguration={subnets=[SUBNET_A,SUBNET_B],securityGroups=[DB_UPDATE_SG],assignPublicIp=DISABLED}'
```

Wait for the task to stop with container exit code zero before relying on Grype
coverage. The updater receives no tenant secret. Keep its outbound access
separate from the worker's NFS-only security group.

## Submit and inspect a job

With a tunnel or private TLS workbench URL, set `CAPHE_CLUSTER_TOKEN` in your
shell and use the cluster CLI. The workbench endpoint ends in `/api`:

```bash
export CAPHE_CLUSTER_TOKEN=YOUR_TENANT_TOKEN
caphe cluster workflows --endpoint https://caphe.example.internal/api
caphe cluster audit ./repository --endpoint https://caphe.example.internal/api \
  --output caphe-audit.json
caphe report caphe-audit.json --format table
```

`cluster audit` accepts a directory, ZIP, or HTTPS Git URL. For a Git source,
use an immutable full commit when the exact revision matters:

```bash
caphe cluster audit https://github.com/your-org/your-repo.git \
  --ref 0123456789abcdef0123456789abcdef01234567 \
  --endpoint https://caphe.example.internal/api \
  --output caphe-git-audit.json
```

The Git host must be on the API allowlist. The command waits for completion,
downloads the bundle, and verifies its digest. Inspect task statuses and
scanner coverage before interpreting findings. For separate submit/poll/download
operations, see [cluster.md](cluster.md). A lost submission response can be
recovered with the same `--idempotency-key`; use a fresh key for a new audit.

## Deployment smoke record

Run the same authenticated directory or ZIP scan and immutable Git scan on
each deployment shape. Keep a record of the cluster and UI image digests,
workflow digest, endpoint TLS certificate, updater job exit status, job IDs,
bundle digests, scanner task states, and redacted logs. Then check tenant
isolation, token rotation, worker restart with a queued job, and a failed
Grype updater. Confirm that the worker cannot reach the internet: on EC2,
inspect the running worker's `network_mode: none`; on EKS, test the chosen
CNI's enforcement of the worker NetworkPolicy; on ECS, verify the worker task
security group has only the intended EFS path. Remove test resources after
recording results. The deployment manifests alone do not prove those network
boundaries or a successful scan in an AWS account.
