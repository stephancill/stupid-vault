import type { CustomOAuthProviderConfig } from "../../oauth/provider";

// OpenRouter's PKCE flow has no client registration (so no env vars) and
// returns a long-lived, user-controlled API key instead of an access/refresh
// token pair. https://openrouter.ai/docs/guides/overview/auth/oauth
export function openrouterProvider(): CustomOAuthProviderConfig {
  return {
    id: "openrouter",
    scopes: ["inference"],
    customFlow: {
      buildAuthorizationUrl({ redirectUri, state, codeChallenge }) {
        // Carry the state inside callback_url: OpenRouter appends `code` to
        // that URL's own query, but doesn't reliably echo a top-level state.
        const callback = new URL(redirectUri);
        callback.searchParams.set("state", state);

        const url = new URL("https://openrouter.ai/auth");
        url.searchParams.set("callback_url", callback.toString());
        url.searchParams.set("code_challenge", codeChallenge);
        url.searchParams.set("code_challenge_method", "S256");
        // Prefill only; the user picks label, credit limit and expiry there.
        url.searchParams.set("key_label", "stupid vault");
        return url.toString();
      },

      async exchangeAuthorizationCode({ code, codeVerifier }) {
        const res = await fetch("https://openrouter.ai/api/v1/auth/keys", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            accept: "application/json",
          },
          body: JSON.stringify({
            code,
            code_verifier: codeVerifier,
            code_challenge_method: "S256",
          }),
          signal: AbortSignal.timeout(30_000),
        });
        if (!res.ok) {
          throw new Error(`OpenRouter returned HTTP ${res.status}`);
        }
        const body = (await res.json()) as { key?: unknown } | null;
        if (typeof body?.key !== "string" || !body.key) {
          throw new Error("OpenRouter did not return an API key");
        }
        return { access_token: body.key, token_type: "bearer" };
      },
    },
  };
}
