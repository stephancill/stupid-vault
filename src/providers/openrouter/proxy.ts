import type {
  InterpretedRequest,
  ProxyInterpretInput,
} from "../../proxy/interpret";
import type { ProxyProvider } from "../../proxy/provider";

const HOST = "openrouter.ai";
const API_PREFIX = "/api/v1/";

function truncate(s: string, max: number): string {
  if (s.length <= max) return s;
  return `${s.slice(0, max - 1)}…`;
}

function asRecord(v: unknown): Record<string, unknown> | null {
  if (v == null || typeof v !== "object" || Array.isArray(v)) return null;
  return v as Record<string, unknown>;
}

// Endpoint-agnostic: the path, plus the model and tools when the body has
// them. The approval page shows the body itself.
function interpretOpenRouter(input: ProxyInterpretInput): InterpretedRequest {
  const path = input.url.pathname.slice(API_PREFIX.length);
  const body = asRecord(input.bodyJson);
  const model = typeof body?.model === "string" ? body.model : null;
  const tools = (Array.isArray(body?.tools) ? body.tools : [])
    .map((t) => asRecord(t)?.type)
    .filter((t) => typeof t === "string");

  return {
    summary: `OpenRouter ${input.method} ${truncate(path, 80)}${
      model ? ` (${truncate(model, 80)})` : ""
    }`,
    details: [
      input.url.search ? `query: ${truncate(input.url.search, 250)}` : "",
      tools.length ? `tools: ${truncate(tools.join(", "), 250)}` : "",
    ].filter(Boolean),
  };
}

export const openrouterProxyProvider: ProxyProvider = {
  id: "openrouter",

  matchesUrl(url: URL): boolean {
    return url.hostname === HOST;
  },

  async isAllowedUpstreamUrl(params: {
    userId: string;
    url: URL;
    storedCredential?: string;
  }): Promise<{ allowed: boolean; message?: string }> {
    if (params.url.hostname !== HOST) return { allowed: false };
    if (!params.url.pathname.startsWith(API_PREFIX)) {
      return {
        allowed: false,
        message: "OpenRouter proxy only allows /api/v1 API paths",
      };
    }
    return { allowed: true };
  },

  allowedMethods: new Set(["GET", "POST", "PUT", "PATCH", "DELETE"]),

  extraAllowedRequestHeaders: new Set([
    "anthropic-beta",
    "anthropic-version",
    "idempotency-key",
  ]),

  // Media can come back inline as base64, and models can run for minutes.
  // Responses are buffered, so stay well under the Worker's 128 MB.
  maxResponseBytes: 24 * 1024 * 1024,
  upstreamTimeoutMs: 5 * 60_000,

  // The stored credential is the API key from the PKCE flow; it doesn't rotate.
  async getAuthorizationHeaderValue(params: {
    storedCredential: string;
  }): Promise<{ authorization: string; updatedCredential?: string }> {
    return { authorization: `Bearer ${params.storedCredential}` };
  },

  applyUpstreamRequestHeaderDefaults(params: {
    headers: Record<string, string>;
  }): void {
    // Some endpoints return binary, so don't insist on JSON.
    if (!params.headers.accept) params.headers.accept = "*/*";
  },

  interpretRequest(input: ProxyInterpretInput): InterpretedRequest | null {
    return interpretOpenRouter(input);
  },
};
