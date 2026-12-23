import { bodyKind, mediaType } from "../../proxy/contentType";
import type { ProxyUpstreamRequest } from "../../proxy/provider";
import type { RestRoute } from "./lambdaRoutes";
import { s3Operation } from "./s3Operations";
import { type AwsService, allowedAwsHosts, resolveAwsHost } from "./services";

// Works out which AWS operation a request runs, and refuses requests AWS might
// read differently from the approval page. Runs when a request is created, when
// it is shown and again right before it is signed.

export class AwsRequestError extends Error {}

export type AwsOperation = {
  service: AwsService;
  region: string;
  // Null when the method and path don't match an operation we know.
  name: string | null;
  // The operation acts on this host + path rather than on something in the body.
  resourceInPath: boolean;
  resources: string[];
  // Decoded form fields, for the approval page.
  fields: Array<[string, string]>;
  s3?: { bucket: string; key: string };
};

// Headers the broker sets itself, plus one SDKs add that has no effect.
const REPLACED_HEADERS = new Set([
  "x-amz-date",
  "x-amz-security-token",
  "x-amz-content-sha256",
  "x-amz-user-agent",
]);

// Escapes characters that could make text on the approval page look different
// from what it is (controls, bidirectional overrides, invisible characters).
export function printable(s: string): string {
  return s.replace(
    /[\p{C}\p{Zl}\p{Zp}]/gu,
    (c) => `\\u{${(c.codePointAt(0) ?? 0).toString(16)}}`
  );
}

function fail(message: string): never {
  throw new AwsRequestError(message);
}

// JSON.parse keeps the last of two equal keys; AWS may keep the first.
// `text` must already be valid JSON.
function hasDuplicateKeys(text: string): boolean {
  const open: Array<Set<string> | null> = [];
  let last = "";
  for (const [token] of text.matchAll(/"[^"\\]*(?:\\.[^"\\]*)*"|[{}[\]:]/g)) {
    if (token === "{") open.push(new Set());
    else if (token === "[") open.push(null);
    else if (token === "}" || token === "]") open.pop();
    else if (token === ":") {
      const keys = open.at(-1);
      const key = JSON.parse(last) as string;
      if (keys?.has(key)) return true;
      keys?.add(key);
    } else last = token;
  }
  return false;
}

function parseJsonBody(text: string): unknown {
  let json: unknown;
  try {
    json = JSON.parse(text);
  } catch {
    fail("the body must be valid JSON");
  }
  if (hasDuplicateKeys(text)) {
    fail("the JSON body repeats a key, so its meaning is ambiguous");
  }
  return json;
}

function parseFormBody(text: string): Array<[string, string]> {
  if (!/^[A-Za-z0-9\-._~%+*=&:/,@!$'()]*$/.test(text)) {
    fail("percent-encode the form body (RFC 3986)");
  }
  const seen = new Set<string>();
  return text
    .split("&")
    .filter(Boolean)
    .map((pair) => {
      const eq = pair.indexOf("=");
      if (eq < 1) fail("form body fields must be name=value");
      let name: string;
      let value: string;
      try {
        name = decodeURIComponent(pair.slice(0, eq));
        value = decodeURIComponent(pair.slice(eq + 1).replace(/\+/g, " "));
      } catch {
        fail("the form body must be percent-encoded UTF-8");
      }
      if (!/^[A-Za-z][A-Za-z0-9._]*$/.test(name)) {
        fail(`invalid form field name: ${printable(name).slice(0, 100)}`);
      }
      if (seen.has(name.toLowerCase())) {
        fail(`form field ${name} is given more than once`);
      }
      seen.add(name.toLowerCase());
      if (/^(awsaccesskeyid|signature)/i.test(name)) {
        fail("signing parameters are not allowed; the broker signs requests");
      }
      return [name, value] as [string, string];
    });
}

function pickResources(service: AwsService, body: unknown): string[] {
  if (!body || typeof body !== "object" || Array.isArray(body)) return [];
  const record = body as Record<string, unknown>;
  return service.resourceFields
    .filter((f) => Object.hasOwn(record, f) && record[f] != null)
    .map((f) => {
      const v = record[f];
      return `${f}: ${printable(typeof v === "string" ? v : JSON.stringify(v))}`;
    });
}

function matchRoute(
  routes: RestRoute[],
  method: string,
  url: URL
): { name: string; params: string[] } | null {
  const actual = url.pathname
    .replace(/\/$/, "")
    .split("/")
    .map(decodeURIComponent);
  let found: { name: string; params: string[] } | null = null;
  for (const [routeMethod, template, name] of routes) {
    if (routeMethod !== method) continue;
    const [path, query] = template.split("?");
    const expected = path.split("/");
    if (expected.length !== actual.length) continue;
    if (query) {
      const [k, v] = query.split("=");
      if (url.searchParams.get(k) !== v) continue;
    }
    const params: string[] = [];
    const matches = expected.every((part, i) => {
      if (!part.startsWith("{")) return part === actual[i];
      params.push(`${part.slice(1, -1)}: ${printable(actual[i])}`);
      return actual[i] !== "";
    });
    if (!matches) continue;
    // A route that also matched on the query is the more specific one.
    if (query) return { name, params };
    found ??= { name, params };
  }
  return found;
}

function checkOperationAllowed(service: AwsService, name: string): void {
  const is = (o: string) => o.toLowerCase() === name.toLowerCase();
  if (service.onlyOperations && !service.onlyOperations.some(is)) {
    fail(
      `${service.label} ${name} is blocked: only ${service.onlyOperations.join(", ")} is allowed, because other calls return AWS credentials`
    );
  }
  if (service.blockedOperations?.some(is)) {
    fail(
      `${service.label} ${name} is blocked: it creates or hands out credentials that would work without the vault`
    );
  }
}

function checkHeaders(req: ProxyUpstreamRequest, service: AwsService): void {
  const dropped = req.droppedHeaders?.find(
    (h) => h.startsWith("x-amz-") && !REPLACED_HEADERS.has(h)
  );
  // Dropping one silently would change what the request does (for example
  // x-amz-copy-source turns an upload into a copy).
  if (dropped) fail(`header not supported for AWS: ${dropped}`);
  for (const [k, v] of Object.entries(req.headers)) {
    if (!/^[\x20-\x7e]*$/.test(v)) fail(`header ${k} must be printable ASCII`);
  }
  if (service.style !== "json" && req.headers["x-amz-target"] != null) {
    fail(`x-amz-target is not used by ${service.label}`);
  }
  const charset = req.headers["content-type"]?.match(
    /charset\s*=\s*"?([^";]*)/i
  );
  if (charset && charset[1].trim().toLowerCase() !== "utf-8") {
    fail("the content-type charset must be utf-8");
  }
}

export function readAwsRequest(req: ProxyUpstreamRequest): AwsOperation {
  const { url } = req;
  const method = req.method.toUpperCase();
  const host = resolveAwsHost(url);
  if (!host) {
    fail(`AWS host not allowed. Allowed: ${allowedAwsHosts().join(", ")}`);
  }
  const { service, region } = host;
  checkHeaders(req, service);

  const query = [...url.searchParams.keys()];
  if (query.some((k) => /^(x-amz-|awsaccesskeyid$|signature$)/i.test(k))) {
    fail("signing parameters are not allowed; the broker signs requests");
  }

  const contentType = req.headers["content-type"];
  const text = req.bodyBytes?.byteLength
    ? new TextDecoder().decode(req.bodyBytes)
    : null;
  const base = { service, region, fields: [], resources: [] };

  if (service.style === "s3") {
    if (/%2f/i.test(url.pathname)) {
      fail("write slashes in the S3 key as /, not %2F");
    }
    const [bucket, ...rest] = url.pathname
      .slice(1)
      .split("/")
      .map(decodeURIComponent);
    const key = rest.join("/");
    if (bucket ? !/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(bucket) : key) {
      fail(
        "use path-style S3 URLs: https://s3.<region>.amazonaws.com/bucket/key"
      );
    }
    if (query.some((q) => q.toLowerCase() === "session")) {
      fail("S3 CreateSession is blocked: it returns AWS credentials");
    }
    const name = s3Operation({ method, bucket, key, query });
    // Uploads may be binary; anything else must be readable when approving.
    if (text && name !== "PutObject" && bodyKind(contentType) === "binary") {
      fail("set a JSON, XML or text content-type for this S3 request");
    }
    const resource = printable(key ? `${bucket}/${key}` : bucket);
    return {
      ...base,
      name,
      resourceInPath: true,
      resources: resource ? [resource] : [],
      s3: { bucket, key },
    };
  }

  if (service.style === "rest-json") {
    if (url.pathname.includes("//")) fail("the path must not contain //");
    if (text && bodyKind(contentType) !== "json") {
      fail(`${service.label} requests need content-type: application/json`);
    }
    const json = text ? parseJsonBody(text) : null;
    const route = matchRoute(service.routes ?? [], method, url);
    if (route) checkOperationAllowed(service, route.name);
    return {
      ...base,
      name: route?.name ?? null,
      resourceInPath: true,
      resources: [...(route?.params ?? []), ...pickResources(service, json)],
    };
  }

  // Both remaining styles send every operation to POST / and name it elsewhere.
  if (method !== "POST" || url.pathname !== "/" || query.length > 0) {
    fail(
      `${service.label} requests must be POST https://${url.host}/ without a query`
    );
  }

  if (service.style === "json") {
    const ct = mediaType(contentType);
    if (
      ct !== "application/x-amz-json-1.1" &&
      ct !== "application/x-amz-json-1.0"
    ) {
      fail(
        `${service.label} requests need content-type: application/x-amz-json-1.1`
      );
    }
    const [prefix, name, ...more] = (req.headers["x-amz-target"] ?? "").split(
      "."
    );
    if (
      prefix !== service.targetPrefix ||
      more.length > 0 ||
      !/^[A-Za-z][A-Za-z0-9]*$/.test(name ?? "")
    ) {
      fail(
        `${service.label} requests need x-amz-target: ${service.targetPrefix}.<Operation>`
      );
    }
    const json = parseJsonBody(text ?? "");
    if (!json || typeof json !== "object" || Array.isArray(json)) {
      fail("the body must be a JSON object ({} for no parameters)");
    }
    checkOperationAllowed(service, name);
    return {
      ...base,
      name,
      resourceInPath: false,
      resources: pickResources(service, json),
    };
  }

  if (mediaType(contentType) !== "application/x-www-form-urlencoded") {
    fail(
      `${service.label} requests need content-type: application/x-www-form-urlencoded`
    );
  }
  const fields = parseFormBody(text ?? "");
  const name = fields.find(([k]) => k === "Action")?.[1];
  if (!name || !/^[A-Za-z][A-Za-z0-9]*$/.test(name)) {
    fail("the form body needs exactly one Action=<Operation>");
  }
  checkOperationAllowed(service, name);
  return {
    ...base,
    name,
    resourceInPath: false,
    resources: pickResources(service, Object.fromEntries(fields)),
    fields,
  };
}
