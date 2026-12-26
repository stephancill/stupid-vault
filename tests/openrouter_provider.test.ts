import { describe, expect, test } from "bun:test";

import { openrouterProxyProvider } from "../src/providers/openrouter/proxy";
import { interpretProxyRequest } from "../src/proxy/interpret";

describe("openrouter provider", () => {
  test.each([
    ["https://openrouter.ai/api/v1/chat/completions", true],
    ["https://openrouter.ai/api/v1/any/future/endpoint", true],
    ["https://openrouter.ai/auth", false],
    ["https://openrouter.ai/api/v1/../../auth", false],
    ["https://evil.openrouter.ai/api/v1/models", false],
  ])("%s allowed: %p", async (url, allowed) => {
    const res = await openrouterProxyProvider.isAllowedUpstreamUrl({
      userId: "u",
      url: new URL(url),
    });
    expect(res.allowed).toBe(allowed);
  });

  test("describes any endpoint by path, model and tools", () => {
    const describeBody = (bodyJson: unknown) =>
      interpretProxyRequest({
        url: new URL("https://openrouter.ai/api/v1/responses"),
        method: "POST",
        bodyJson,
      });
    expect(
      describeBody({
        model: "author/model",
        tools: [{ type: "some_tool" }, null],
      })
    ).toEqual({
      summary: "OpenRouter POST responses (author/model)",
      details: ["tools: some_tool"],
    });
    expect(describeBody("not an object").summary).toBe(
      "OpenRouter POST responses"
    );
  });
});
