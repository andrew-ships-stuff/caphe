---
title: Cloudflare
description: Deploy Caphe's authenticated API edge proxy on Cloudflare Workers.
---

Caphe includes a Cloudflare Worker edge proxy for the cluster API. The Worker forwards a small allowlist of API routes to a separately hosted Caphe API. The Caphe API and scanner workers still run on infrastructure with native processes and durable shared storage. A Worker cannot execute scanner binaries.

The deployment requires a fixed HTTPS upstream, a tenant bearer token for Caphe, and a separate Cloudflare Access service token for the origin. The proxy rejects unsupported routes, redirects, and oversized declared uploads, and sets no-store headers. It does not cache scanner reports.

See the [versioned deployment guide](https://github.com/andrew-ships-stuff/caphe/blob/main/docs/cloudflare.md) for setup, secret binding, local tests, and the current Cloudflare Container boundary. Caphe does not yet provide a durable queue and artifact backend for a Container worker deployment.
