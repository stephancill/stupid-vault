import type {
  InterpretedRequest,
  ProxyInterpretInput,
} from "../../proxy/interpret";
import type { ProxyProvider } from "../../proxy/provider";

const HOST = "openrouter.ai";
const API_PREFIX = "/api/v1/";

// Inference, model discovery and usage. Key, credit purchase, workspace,
// stored file and stored prompt endpoints are deliberately left out.
const ALLOWED_PATHS = [
  /^chat\/completions$/,
  /^responses$/,
  /^messages$/,
  /^embeddings(\/models)?$/,
  /^rerank(\/models)?$/,
  /^images$/,
  /^images\/jobs(\/[^/]+)?$/,
  /^images\/models(\/[^/]+\/[^/]+\/endpoints)?$/,
  /^videos$/,
  /^videos\/[^/]+(\/content)?$/,
  /^audio\/(speech|transcriptions)$/,
  /^audio\/speech\/jobs(\/[^/]+)?$/,
  /^audio\/(speech|transcriptions)\/models(\/[^/]+\/[^/]+)?$/,
  /^models(\/(user|count))?$/,
  /^models\/[^/]+\/[^/]+\/endpoints$/,
  /^model\/[^/]+\/[^/]+$/,
  /^providers$/,
  /^generation$/,
  /^key$/,
  /^credits$/,
];

function apiPath(url: URL): string | null {
  return url.pathname.startsWith(API_PREFIX)
    ? url.pathname.slice(API_PREFIX.length)
    : null;
}

function isAllowedPath(url: URL): boolean {
  const path = apiPath(url);
  // An encoded separator could reach a different route upstream.
  if (path == null || /%(2f|5c)/i.test(path)) return false;
  return ALLOWED_PATHS.some((re) => re.test(path));
}

function truncate(s: string, max: number): string {
  if (s.length <= max) return s;
  return `${s.slice(0, max - 1)}…`;
}

function asRecord(v: unknown): Record<string, unknown> | null {
  if (v == null || typeof v !== "object" || Array.isArray(v)) return null;
  return v as Record<string, unknown>;
}

// Text of a message's content: a string or an array of typed parts.
function contentText(content: unknown): string | null {
  if (typeof content === "string") return content;
  if (!Array.isArray(content)) return null;
  const text = content
    .map((part) => asRecord(part)?.text)
    .filter((t) => typeof t === "string")
    .join(" ");
  return text || null;
}

function promptText(body: Record<string, unknown>): string | null {
  if (typeof body.prompt === "string") return body.prompt;
  if (typeof body.input === "string") return body.input;
  if (typeof body.query === "string") return body.query;
  const messages = body.messages ?? body.input;
  if (!Array.isArray(messages)) return null;
  for (const m of [...messages].reverse()) {
    const message = asRecord(m);
    if (message?.role === "user") return contentText(message.content);
  }
  return null;
}

// Search is billed on top of tokens, so say when a request turns it on.
function searchKinds(body: Record<string, unknown>): string[] {
  const kinds = new Set<string>();
  const tools = Array.isArray(body.tools) ? body.tools : [];
  const plugins = Array.isArray(body.plugins) ? body.plugins : [];
  for (const t of tools) {
    const tool = asRecord(t);
    if (typeof tool?.type !== "string" || !tool.type.includes("web_search")) {
      continue;
    }
    kinds.add("web search");
    if (
      asRecord(tool.parameters)?.x_search ||
      tool.x_search ||
      tool.x_search_filter
    ) {
      kinds.add("X search");
    }
  }
  if (plugins.some((p) => asRecord(p)?.id === "web")) kinds.add("web search");
  if (body.web_search_options) kinds.add("web search");
  if (body.x_search_filter) kinds.add("X search");
  if (typeof body.model === "string" && body.model.endsWith(":online")) {
    kinds.add("web search");
  }
  return [...kinds];
}

const POST_ACTIONS: Record<string, string> = {
  "chat/completions": "Chat",
  responses: "Chat",
  messages: "Chat",
  embeddings: "Create embeddings",
  rerank: "Rerank documents",
  images: "Generate image",
  "images/jobs": "Generate image",
  videos: "Generate video",
  "audio/speech": "Generate speech",
  "audio/speech/jobs": "Generate speech",
  "audio/transcriptions": "Transcribe audio",
};

function interpretOpenRouter(
  input: ProxyInterpretInput
): InterpretedRequest | null {
  const path = apiPath(input.url);
  if (path == null) return null;

  if (input.method === "GET") {
    if (path === "key" || path === "credits") {
      return { summary: "Read OpenRouter usage and limits", details: [] };
    }
    if (/(^|\/)(models?|providers)(\/|$)/.test(path)) {
      return {
        summary: "List OpenRouter models",
        details: [`path: ${input.url.pathname}`],
      };
    }
    return null;
  }

  const action = POST_ACTIONS[path];
  if (!action) return null;
  const body = asRecord(input.bodyJson) ?? {};
  const model =
    typeof body.model === "string" ? truncate(body.model, 80) : null;
  const search = searchKinds(body);
  const prompt = promptText(body);

  return {
    summary: `${action} with ${model ?? "OpenRouter"}${
      search.length ? ` (${search.join(" + ")})` : ""
    }`,
    details: [
      Array.isArray(body.models)
        ? `fallback models: ${truncate(body.models.join(", "), 200)}`
        : "",
      typeof body.n === "number" ? `count: ${body.n}` : "",
      prompt
        ? `prompt: ${truncate(prompt.replace(/\s+/g, " ").trim(), 300)}`
        : "",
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
    if (!isAllowedPath(params.url)) {
      return {
        allowed: false,
        message:
          "OpenRouter proxy only allows inference, model listing and usage paths under /api/v1",
      };
    }
    return { allowed: true };
  },

  allowedMethods: new Set(["GET", "POST"]),

  extraAllowedRequestHeaders: new Set([
    "anthropic-beta",
    "anthropic-version",
    "idempotency-key",
  ]),

  // Images come back as base64 JSON, and slow models can run for minutes.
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
    // Audio and video endpoints return binary, so don't insist on JSON.
    if (!params.headers.accept) params.headers.accept = "*/*";
  },

  interpretRequest(input: ProxyInterpretInput): InterpretedRequest | null {
    return interpretOpenRouter(input);
  },
};
