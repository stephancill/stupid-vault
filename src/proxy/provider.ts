import type { InterpretedRequest, ProxyInterpretInput } from "./interpret";

export type ProxyProviderId =
  | "google"
  | "github"
  | "spotify"
  | "cloudflare"
  | "aws";

// A request as it will be sent, before the broker adds credentials.
export type ProxyUpstreamRequest = {
  method: string;
  url: URL;
  headers: Record<string, string>;
  bodyBytes: Uint8Array | null;
  // Lowercase names of caller headers that are not forwarded. Only known when
  // the request is created.
  droppedHeaders?: string[];
};

// What an endpoint approval window covers when method + host + path is too
// broad. `key` is stored as the window's upstream_path.
export type ApprovalScope = { key: string; label: string };

export type SignedUpstreamRequest = {
  url: string;
  headers: Record<string, string>;
  // Returns a message when the response must not reach the caller because it
  // repeats signing data.
  withholdResponse(params: { status: number; body: Uint8Array }): string | null;
};

export type ProxyProvider = {
  id: ProxyProviderId;

  // Fast provider selection based on the upstream URL.
  // This should be a superset match (selection), not the final allow decision.
  matchesUrl(url: URL): boolean;

  // Validate that the upstream URL is allowed for this user.
  isAllowedUpstreamUrl(params: {
    userId: string;
    url: URL;
    storedCredential?: string;
  }): Promise<{ allowed: boolean; message?: string }>;

  allowedMethods: Set<string>;

  // Provider-specific header keys allowed to be forwarded to upstream.
  // (Common headers are handled in the proxy layer.)
  extraAllowedRequestHeaders: Set<string>;

  // Transform the stored credential from `linked_accounts` into an upstream
  // Authorization header value.
  // Examples:
  // - Google: "Bearer <access_token>"
  // - GitHub: "Bearer <token>"
  // `updatedCredential` is set when the provider issued a replacement
  // credential (e.g. a rotated refresh token) that must be stored.
  // Providers implement either this or `signRequest`.
  getAuthorizationHeaderValue?(params: {
    storedCredential: string;
  }): Promise<{ authorization: string; updatedCredential?: string }>;

  // Allow a provider to set defaults or required headers.
  applyUpstreamRequestHeaderDefaults(params: {
    headers: Record<string, string>;
  }): void;

  interpretRequest(input: ProxyInterpretInput): InterpretedRequest | null;

  // --- Optional: providers that sign the whole request (AWS) ---

  // Replaces the shared canonicalizeUrl. The result is stored, hashed, shown
  // and sent. Throws when the URL has no safe spelling.
  canonicalizeUrl?(url: URL): string;

  // Refuses requests that must not run or whose meaning is ambiguous. Returns
  // the reason, or null. Called at creation and again at execution.
  checkRequest?(request: ProxyUpstreamRequest): string | null;

  // Null means the operation is unknown: the request can only be approved once
  // and no window covers it.
  approvalScope?(request: ProxyUpstreamRequest): ApprovalScope | null;

  // Called at execution with the final request; returns exactly what to send.
  // Redirects are not followed, since a signature is for one host.
  signRequest?(
    params: ProxyUpstreamRequest & {
      storedCredential: string;
      requestId: string;
    }
  ): Promise<SignedUpstreamRequest>;

  // Upstream response headers returned besides content-type (lowercase).
  responseHeaders?: string[];
};
