import assert from "node:assert/strict";
import { test } from "node:test";
import { proxyCaphe } from "./edge.mjs";

const env = {
  UPSTREAM_ORIGIN: "https://caphe-origin.example.net",
  ACCESS_CLIENT_ID: "service-id",
  ACCESS_CLIENT_SECRET: "service-secret",
};

test("streams a keyed ZIP submission to the fixed origin without spoofed headers", async () => {
  let forwarded;
  const request = new Request("https://caphe-edge.example.com/v1/jobs?limit=2", {
    method: "POST",
    headers: {
      Authorization: "Bearer tenant-token",
      "Idempotency-Key": "retry-key-123",
      "Content-Type": "multipart/form-data; boundary=test",
      "CF-Access-Client-Secret": "spoofed",
      "X-Forwarded-For": "127.0.0.1",
      Cookie: "session=leak",
      Connection: "keep-alive, X-Leak",
      "X-Leak": "drop-me",
    },
    body: "zip-bytes",
  });
  const response = await proxyCaphe(request, env, async (outgoing, options) => {
    forwarded = { outgoing, options, body: await outgoing.text() };
    return new Response('{"id":"job-1"}', { status: 202, headers: { "Set-Cookie": "bad=1", "Cache-Control": "public", Connection: "X-Response-Leak", "X-Response-Leak": "drop-me" } });
  });
  assert.equal(response.status, 202);
  assert.equal(response.headers.get("cache-control"), "no-store");
  assert.equal(response.headers.get("set-cookie"), null);
  assert.equal(response.headers.get("connection"), null);
  assert.equal(response.headers.get("x-response-leak"), null);
  assert.equal(forwarded.outgoing.url, "https://caphe-origin.example.net/v1/jobs?limit=2");
  assert.equal(forwarded.outgoing.headers.get("authorization"), "Bearer tenant-token");
  assert.equal(forwarded.outgoing.headers.get("idempotency-key"), "retry-key-123");
  assert.equal(forwarded.outgoing.headers.get("cf-access-client-id"), "service-id");
  assert.equal(forwarded.outgoing.headers.get("cf-access-client-secret"), "service-secret");
  assert.equal(forwarded.outgoing.headers.get("x-forwarded-for"), null);
  assert.equal(forwarded.outgoing.headers.get("cookie"), null);
  assert.equal(forwarded.outgoing.headers.get("connection"), null);
  assert.equal(forwarded.outgoing.headers.get("x-leak"), null);
  assert.equal(forwarded.outgoing.redirect, "manual");
  assert.deepEqual(forwarded.options, { redirect: "manual", cache: "no-store" });
  assert.equal(forwarded.body, "zip-bytes");
});

test("only current Caphe API routes and methods reach the origin", async () => {
  let calls = 0;
  const transport = async () => { calls++; return new Response("ok"); };
  for (const [method, path, status] of [
    ["GET", "/healthz", 200], ["GET", "/v1/workflows", 200], ["GET", "/v1/jobs", 200],
    ["POST", "/v1/jobs", 200], ["GET", "/v1/jobs/job-123", 200], ["GET", "/v1/jobs/job-123/bundle", 200],
    ["POST", "/v1/workflows", 404], ["GET", "/admin", 404], ["GET", "/v1/jobs/job-123/other", 404],
  ]) {
    const request = new Request(`https://caphe-edge.example.com${path}`, { method, headers: { Authorization: "Bearer tenant-token" } });
    assert.equal((await proxyCaphe(request, env, transport)).status, status, `${method} ${path}`);
  }
  assert.equal(calls, 6);
});

test("fails closed for bad origin, redirects, errors, and oversized advertised uploads", async () => {
  const request = new Request("https://caphe-edge.example.com/v1/jobs", { headers: { Authorization: "Bearer tenant-token" } });
  let calls = 0;
  const noAuth = new Request("https://caphe-edge.example.com/v1/jobs");
  assert.equal((await proxyCaphe(noAuth, env, async () => { calls++; return new Response("unexpected"); })).status, 401);
  assert.equal(calls, 0);
  const badOrigins = ["http://caphe-origin.example.net", "https://caphe-edge.example.com", "https://user@caphe-origin.example.net", "https://caphe-origin.example.net/path"];
  for (const bad of badOrigins) {
    assert.equal((await proxyCaphe(request, { ...env, UPSTREAM_ORIGIN: bad }, async () => { throw Error("unexpected fetch"); })).status, 503);
  }
  assert.equal((await proxyCaphe(request, { ...env, ACCESS_CLIENT_SECRET: "" })).status, 503);
  assert.equal((await proxyCaphe(request, env, async () => Response.redirect("https://evil.example", 302))).status, 502);
  assert.equal((await proxyCaphe(request, env, async () => { throw Error("origin down"); })).status, 502);
  const oversized = new Request("https://caphe-edge.example.com/v1/jobs", { method: "POST", headers: { Authorization: "Bearer tenant-token", "Content-Length": "100000001" }, body: "x" });
  assert.equal((await proxyCaphe(oversized, env, async () => { calls++; return new Response("unexpected"); })).status, 413);
  assert.equal(calls, 0);
});
