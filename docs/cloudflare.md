# Cloudflare edge for Caphe

The supported Cloudflare deployment is a **Worker HTTP edge** in front of an existing, durable Caphe cluster API. The Worker forwards the documented job API and streams ZIP submissions and bundle downloads. It does not run scanners or store jobs. Keep the API, workers, and shared store on a platform described in [cluster.md](cluster.md) or [deployments.md](deployments.md).

Cloudflare Workers cannot execute Caphe's native scanner binaries: the Workers `node:child_process` compatibility API is a nonfunctional stub. Cloudflare Containers can run native processes, but their local disk is ephemeral across sleep and restart. Caphe's current queue and leases require durable shared POSIX directory creation and rename; a Container's local disk or an unproven R2 FUSE mount cannot satisfy that contract. A Container deployment should wait for a durable queue and object-store backend that replaces those filesystem assumptions. No durable multi-tenant Container deployment is provided here.

## Prerequisites

- A Cloudflare account with a zone and Workers enabled, Node.js 20 or newer, and a deployed Caphe cluster API with working durable workers and an authentication file. This guide does not provision that backend.
- A distinct HTTPS origin hostname, such as `caphe-origin.example.com`, protected by a **separate Cloudflare Access application** that accepts a service token. A [Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/) can publish the private API through outbound connections. The origin must reject requests without the Access service token, including requests that bypass the Worker.
- A public edge hostname, such as `caphe.example.com`, in the Cloudflare zone. Configure a Worker route for it. Keep the edge and origin hostnames distinct. The route's zone must be set by the operator in `wrangler.jsonc` before deployment.
- Apply a Cloudflare WAF rate limit to the edge hostname, especially `POST /v1/jobs`, sized for your tenant traffic and origin capacity. Keep the origin unreachable except through its Access policy; a direct origin request without the service token must fail.
- Caphe tenant bearer tokens remain required for `/v1/*`. The Worker only checks the bearer header's presence; the Caphe API verifies the token and tenant. `/healthz` has no tenant token requirement. Use TLS end to end, including the Tunnel to the API if the local network boundary requires it.

This template uses exact `wrangler` version `4.177.0` in `package.json` and a locked dependency tree with npm integrity hashes in `package-lock.json`. The npm tarball SHA-256 for `wrangler@4.177.0` is `bca6e7097004930c85db9fff6fbbab12dd7422564423c060a58d69a65a8ca98e`. Review any update as a deliberate version and digest change.

## Deploy

From `deployments/cloudflare`, install and verify the pinned Worker toolchain:

```bash
npm ci
npm test
npm exec -- wrangler deploy --dry-run --outdir dist
```

Add a route to `wrangler.jsonc` using your zone and hostname, for example:

```jsonc
"routes": [{ "pattern": "caphe.example.com/*", "zone_name": "example.com" }]
```

Create the origin Access service token in Cloudflare Zero Trust. Prepare a JSON secrets file **outside this repository**, with mode `0600`, containing `UPSTREAM_ORIGIN`, `ACCESS_CLIENT_ID`, and `ACCESS_CLIENT_SECRET`. The origin must be an HTTPS **origin only**, such as `https://caphe-origin.example.com`, without a path, query, port, or user information. Use the origin Access app's service-token client ID and secret. Avoid `.env` format for this step because Wrangler expands process environment variables in dotenv values. Authenticate Wrangler for your account, then deploy:

```bash
npm exec -- wrangler login
npm exec -- wrangler deploy --secrets-file /secure/path/caphe-edge-secrets.json
```

The Worker configuration disables the default `workers.dev` hostname. `global_fetch_strictly_public` keeps same-zone origin subrequests on the public routing path, where the origin's Access policy applies. Verify the origin's Access policy with an unauthenticated direct request: it must not return Caphe API data. Rotate the Access service token in Cloudflare and redeploy the Worker when the credential changes.

Point the CLI at the edge hostname and use a Caphe **tenant** token, not the Access service token:

```bash
export CAPHE_CLUSTER_ENDPOINT=https://caphe.example.com
export CAPHE_CLUSTER_TOKEN='your-tenant-token'
caphe cluster workflows
caphe cluster audit ./repository --output caphe-audit.json
```

If an Access application also protects the **edge** hostname, direct `caphe cluster` CLI requests need a compatible edge authentication flow; the CLI currently sends only its Caphe tenant bearer token. The origin Access application remains mandatory even if the edge is additionally protected.

## Request boundary and limits

The Worker permits only `GET /healthz`, `GET /v1/workflows`, `GET`/`POST /v1/jobs`, and `GET /v1/jobs/{id}` or `/bundle`. It forwards the Caphe `Authorization` token and idempotency key only to the fixed configured origin. It removes caller-supplied Access service headers, cookies, forwarded identity headers, and hop-by-hop headers; it inserts its own Access service token. Upstream redirects are refused, so a redirect cannot receive a tenant or Access token. Responses and fetches use `no-store`; the Worker removes `Set-Cookie` and hop-by-hop response headers. Do not add arbitrary proxy paths or redirect following without reviewing the credential boundary.

Cloudflare Workers impose upload limits by account plan (100 MB on Free/Pro, 200 MB on Business at the time of writing). This Worker rejects an advertised `Content-Length` over 100,000,000 bytes; Cloudflare's ingress limit and the origin's archive limits remain authoritative for streaming requests. Configure the Caphe API below the plan ceiling, for example `caphe cluster serve --max-upload-bytes 90000000` on a 100 MB plan, leaving room for multipart overhead. Caphe's default compressed archive limit is 256 MiB and is too high for that plan. Large Git jobs submitted by immutable commit avoid ZIP upload through the edge, subject to the API's Git host allowlist.

Local verification covers route and method filtering, bearer presence, fixed-origin forwarding, header stripping, streaming, oversize advertised uploads, origin errors, redirects, and cache policy. A real Cloudflare account deployment, Tunnel, Access policy, and end-to-end scan still need operator validation. See [Cloudflare Workers Node.js compatibility](https://developers.cloudflare.com/workers/runtime-apis/nodejs/), [Containers FAQ](https://developers.cloudflare.com/containers/faq/), [Workers limits](https://developers.cloudflare.com/workers/platform/limits/), and [Workers Fetch API](https://developers.cloudflare.com/workers/runtime-apis/fetch/) for current platform behavior.
