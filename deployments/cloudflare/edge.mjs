const maxUploadBytes = 100_000_000;
const jobPath = /^\/v1\/jobs\/[A-Za-z0-9_-]{1,128}(?:\/bundle)?$/;
const hopHeaders = ["connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade"];

function errorResponse(message, status) {
  return new Response(message, { status, headers: { "Cache-Control": "no-store" } });
}

function stripHopHeaders(headers) {
  for (const name of (headers.get("connection") || "").split(",")) if (name.trim()) headers.delete(name.trim());
  for (const name of hopHeaders) headers.delete(name);
}

function allowed(method, path) {
  if (method === "GET" && (path === "/healthz" || path === "/v1/workflows" || path === "/v1/jobs")) return true;
  if (method === "POST" && path === "/v1/jobs") return true;
  return method === "GET" && jobPath.test(path);
}

function upstreamOrigin(value, clientURL) {
  if (typeof value !== "string") return null;
  try {
    const origin = new URL(value);
    if (origin.protocol !== "https:" || !origin.hostname || origin.port || origin.username || origin.password || origin.pathname !== "/" || origin.search || origin.hash || origin.hostname === clientURL.hostname) return null;
    return origin;
  } catch {
    return null;
  }
}

export async function proxyCaphe(request, env, transport = fetch) {
  const clientURL = new URL(request.url);
  if (!allowed(request.method, clientURL.pathname)) return errorResponse("Not Found", 404);
  if (clientURL.pathname !== "/healthz" && !/^Bearer \S+$/i.test(request.headers.get("authorization") || "")) return errorResponse("Authentication required", 401);
  const origin = upstreamOrigin(env.UPSTREAM_ORIGIN, clientURL);
  if (!origin || !env.ACCESS_CLIENT_ID || !env.ACCESS_CLIENT_SECRET) return errorResponse("Upstream not configured", 503);
  const contentLength = request.headers.get("content-length");
  if (contentLength && (!/^\d+$/.test(contentLength) || Number(contentLength) > maxUploadBytes)) return errorResponse("Upload too large", 413);

  const headers = new Headers(request.headers);
  stripHopHeaders(headers);
  for (const name of ["host", "connection", "content-length", "cookie", "forwarded", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "cf-connecting-ip", "true-client-ip", "cf-access-jwt-assertion", "cf-access-client-id", "cf-access-client-secret"]) headers.delete(name);
  headers.set("CF-Access-Client-Id", env.ACCESS_CLIENT_ID);
  headers.set("CF-Access-Client-Secret", env.ACCESS_CLIENT_SECRET);
  headers.set("Cache-Control", "no-store");

  origin.pathname = clientURL.pathname;
  origin.search = clientURL.search;
  const outgoing = new Request(origin, {
    method: request.method,
    headers,
    body: request.method === "POST" ? request.body : undefined,
    redirect: "manual",
    duplex: "half",
  });
  try {
    const response = await transport(outgoing, { redirect: "manual", cache: "no-store" });
    if (response.status >= 300 && response.status < 400) return errorResponse("Upstream redirect refused", 502);
    const responseHeaders = new Headers(response.headers);
    stripHopHeaders(responseHeaders);
    responseHeaders.set("Cache-Control", "no-store");
    responseHeaders.delete("set-cookie");
    return new Response(response.body, { status: response.status, statusText: response.statusText, headers: responseHeaders });
  } catch {
    return errorResponse("Upstream unavailable", 502);
  }
}

export default { fetch: proxyCaphe };
