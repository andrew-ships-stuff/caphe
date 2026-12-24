#!/usr/bin/env bash
set -euo pipefail
case "${1:-}" in
  compose)
    project=${CAPHE_COMPOSE_PROJECT:-caphe-local-compose}
    api=$(docker ps -q --filter "label=com.docker.compose.project=$project" --filter label=com.docker.compose.service=api)
    workers=$(docker ps -q --filter "label=com.docker.compose.project=$project" --filter label=com.docker.compose.service=worker)
    port=8787
    ui_port=3000
    ;;
  swarm)
    stack=${CAPHE_SWARM_STACK:-caphe-local}
    api=$(docker ps -q --filter "label=com.docker.swarm.service.name=${stack}_api")
    workers=$(docker ps -q --filter "label=com.docker.swarm.service.name=${stack}_worker")
    port=8788
    ui_port=3003
    ;;
  *) echo 'usage: integration-docker.sh compose|swarm' >&2; exit 1 ;;
esac
[[ -n "$api" && -n "$workers" ]] || { echo 'API and worker must be running locally' >&2; exit 1; }
api_ip=$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$api")
docker exec "$api" timeout 5 bash -c "echo > /dev/tcp/$api_ip/8787"
for worker in $workers; do
  [[ "$(docker inspect --format '{{.HostConfig.ReadonlyRootfs}}' "$worker")" == true ]] || {
    echo "Worker root filesystem is writable" >&2
    exit 1
  }
  [[ "$(docker inspect --format '{{json .HostConfig.CapDrop}}' "$worker")" == *ALL* ]] || {
    echo "Worker retains container capabilities" >&2
    exit 1
  }
  [[ "$(docker inspect --format '{{.HostConfig.Memory}}' "$worker")" -gt 0 && "$(docker inspect --format '{{.HostConfig.NanoCpus}}' "$worker")" -gt 0 ]] || {
    echo "Worker lacks memory or CPU limits" >&2
    exit 1
  }
  [[ "$(docker exec "$worker" id -u)" == 65532 ]] || {
    echo "Worker is not running as the dedicated non-root user" >&2
    exit 1
  }
  docker exec "$worker" sh -c 'test ! -e /run/secrets/caphe-auth && test ! -e /root/.aws/credentials && test ! -e /home/caphe/.aws/credentials' || {
    echo "Worker can access a control-plane secret or host credential path" >&2
    exit 1
  }
  if docker exec "$worker" sh -c 'touch /etc/caphe-isolation-probe' >/dev/null 2>&1; then
    echo "Worker can write outside its scratch and data mounts" >&2
    exit 1
  fi
  docker exec "$worker" sh -c 'touch /tmp/caphe-isolation-probe && rm /tmp/caphe-isolation-probe' || {
    echo "Worker scratch directory is not writable" >&2
    exit 1
  }
  set +e
  docker exec "$worker" timeout 5 bash -c "echo > /dev/tcp/$api_ip/8787"
  status=$?
  set -e
  if [[ "$status" != 124 && "$status" != 1 ]]; then
    echo "Worker network isolation failed (exit $status)" >&2
    exit 1
  fi
done
CAPHE_TEST_UI_ENDPOINT="http://127.0.0.1:$ui_port" CAPHE_TEST_ENDPOINT="http://127.0.0.1:$port" go test ./tests/deployments -count=1 -v -timeout=10m
