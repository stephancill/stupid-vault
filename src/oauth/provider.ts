import type { TokenEndpointResponse } from "oauth4webapi";

export type StandardOAuthProviderConfig = {
  id: string;
  issuer: string;
  authorizationEndpoint: string;
  tokenEndpoint: string;
  clientId: string;
  clientSecret: string;
  scopes: string[];
  pkceRequired: boolean;
  extraAuthorizeParams?: Record<string, string>;
};

// Providers whose browser sign-in is not a standard authorization code grant
// (no client registration, different parameter names).
export type CustomOAuthProviderConfig = {
  id: string;
  scopes: string[];
  customFlow: {
    buildAuthorizationUrl(params: {
      redirectUri: string;
      state: string;
      codeChallenge: string;
    }): string;
    exchangeAuthorizationCode(params: {
      code: string;
      codeVerifier: string;
    }): Promise<TokenEndpointResponse>;
  };
};

export type OAuthProviderConfig =
  | StandardOAuthProviderConfig
  | CustomOAuthProviderConfig;
