import { bodyKind } from "./contentType";
import { interpretProxyRequest } from "./interpret";
import type { ProxyUpstreamRequest } from "./provider";

export function truncate(s: string, max: number): string {
  if (s.length <= max) return s;
  return `${s.slice(0, max - 1)}…`;
}

export function decodeBodyForInterpret(params: {
  contentType: string | undefined;
  bodyBase64: string | undefined;
}): {
  bodyText?: string;
  bodyJson?: unknown;
  bodySummary?: string;
} {
  if (!params.bodyBase64) return {};

  const bytes = Buffer.from(params.bodyBase64, "base64");
  const kind = bodyKind(params.contentType);

  if (kind !== "binary") {
    const text = new TextDecoder().decode(bytes);
    if (kind === "json") {
      try {
        return {
          bodyText: text,
          bodyJson: JSON.parse(text),
          bodySummary: text,
        };
      } catch {
        return { bodyText: text, bodySummary: text };
      }
    }

    return { bodyText: text, bodySummary: text };
  }

  const prefix = bytes.subarray(0, 24);
  const b64Prefix = Buffer.from(prefix).toString("base64");
  return {
    bodySummary: `<binary ${bytes.byteLength} bytes; base64_prefix=${b64Prefix}…>`,
  };
}

function parseStoredHeaders(json: string | null): Record<string, string> {
  if (!json) return {};
  try {
    return JSON.parse(json) as Record<string, string>;
  } catch {
    return {};
  }
}

// The provider-facing view of a stored proxy request.
export function storedUpstreamRequest(row: {
  upstream_url: string;
  method: string;
  request_headers_json: string | null;
  request_body_base64: string | null;
}): ProxyUpstreamRequest {
  return {
    url: new URL(row.upstream_url),
    method: row.method,
    headers: parseStoredHeaders(row.request_headers_json),
    bodyBytes: row.request_body_base64
      ? new Uint8Array(Buffer.from(row.request_body_base64, "base64"))
      : null,
  };
}

// Plain-text summary of a stored proxy request for the approval page.
export function summarizeStoredProxyRequest(row: {
  upstream_url: string;
  method: string;
  request_headers_json: string | null;
  request_body_base64: string | null;
  account_metadata?: unknown;
}): { action: string; details: string[]; request: string; body?: string } {
  const { url, headers, bodyBytes } = storedUpstreamRequest(row);
  const decoded = decodeBodyForInterpret({
    contentType: headers["content-type"],
    bodyBase64: row.request_body_base64 ?? undefined,
  });
  const interpreted = interpretProxyRequest({
    url,
    method: row.method,
    headers,
    bodyJson: decoded.bodyJson,
    bodyText: decoded.bodyText,
    bodyBytes: bodyBytes ?? undefined,
    accountMetadata: row.account_metadata,
  });

  return {
    action: interpreted.summary,
    details: interpreted.details,
    request: `${row.method} ${url.hostname}${url.pathname}${url.search}`,
    body:
      decoded.bodySummary != null
        ? truncate(decoded.bodySummary, 2000)
        : undefined,
  };
}
