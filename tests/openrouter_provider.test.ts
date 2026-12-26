import { describe, expect, test } from "bun:test";
import { openrouterProxyProvider } from "../src/providers/openrouter/proxy";
import { interpretProxyRequest } from "../src/proxy/interpret";

const BASE = "https://openrouter.ai/api/v1";

async function allowed(url: string): Promise<boolean> {
  const res = await openrouterProxyProvider.isAllowedUpstreamUrl({
    userId: "u",
    url: new URL(url),
  });
  return res.allowed;
}

describe("openrouter allowlist", () => {
  test.each([
    "/chat/completions",
    "/responses",
    "/images",
    "/images/models",
    "/images/jobs/gen-img-1",
    "/models?output_modalities=image",
    "/models/x-ai/grok-4:free/endpoints",
    "/key",
    "/credits",
  ])("allows %s", async (path) => {
    expect(await allowed(BASE + path)).toBe(true);
  });

  test.each([
    `${BASE}/keys`,
    `${BASE}/keys/abc`,
    `${BASE}/auth/keys`,
    `${BASE}/credits/purchases`,
    `${BASE}/vault/secrets`,
    `${BASE}/workspaces`,
    `${BASE}/files`,
    `${BASE}/generation/content`,
    `${BASE}/images/../keys`,
    `${BASE}/images/jobs/..%2f..%2fkeys`,
    "https://openrouter.ai/auth",
    "https://evil.openrouter.ai/api/v1/models",
  ])("blocks %s", async (url) => {
    expect(await allowed(url)).toBe(false);
  });
});

describe("openrouter interpretation", () => {
  const chat = (body: unknown) =>
    interpretProxyRequest({
      url: new URL(`${BASE}/chat/completions`),
      method: "POST",
      bodyJson: body,
    });

  test("shows the model, Grok search and the last user prompt", () => {
    const out = chat({
      model: "x-ai/grok-4",
      messages: [
        { role: "system", content: "Be brief" },
        { role: "user", content: [{ type: "text", text: "What's  new?" }] },
      ],
      tools: [{ type: "openrouter:web_search", parameters: { x_search: {} } }],
    });
    expect(out.summary).toBe("Chat with x-ai/grok-4 (web search + X search)");
    expect(out.details).toContain("prompt: What's new?");
  });

  test("tolerates malformed bodies", () => {
    expect(chat({ messages: [null, 1], tools: [null] }).summary).toBe(
      "Chat with OpenRouter"
    );
    expect(chat("nope").summary).toBe("Chat with OpenRouter");
  });
});
