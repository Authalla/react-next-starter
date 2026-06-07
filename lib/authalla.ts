/**
 * Authalla OAuth2 / OIDC integration helpers.
 *
 * This module is intentionally hand-rolled (no OAuth client library) so you can
 * read exactly what an Authorization Code + PKCE flow does:
 *
 *   1. OIDC discovery — resolve the provider's endpoints (`fetchDiscovery`).
 *   2. Start login — generate PKCE + state + nonce, build the authorize URL
 *      (`createPkcePair`, `randomUrlSafeString`, `buildAuthorizeUrl`).
 *   3. Handle the callback — verify `state`, swap the code for tokens, verify
 *      the `nonce` (`verifyState`, `exchangeCodeForTokens`, `verifyNonce`).
 *   4. Storage — stash the one-time handshake and the resulting tokens in
 *      `sessionStorage` (`saveHandshake`/`takeHandshake`, `saveTokens`/...).
 */

import { decodeJwt } from "jose";

/**
 * The subset of the OIDC discovery document
 * (`<issuer>/.well-known/openid-configuration`) this starter relies on.
 */
export interface OidcDiscovery {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  jwks_uri: string;
  userinfo_endpoint: string;
  end_session_endpoint: string;
  code_challenge_methods_supported?: string[];
  scopes_supported?: string[];
  id_token_signing_alg_values_supported?: string[];
}

// The discovery document rarely changes, so we fetch it once and reuse the
// promise. Keyed by issuer so switching issuers (e.g. in tests) re-fetches.
const discoveryCache = new Map<string, Promise<OidcDiscovery>>();

/**
 * Fetches and caches the OIDC discovery document for the given issuer. All the
 * endpoint URLs the flow needs (authorize, token, jwks, userinfo, logout) come
 * from here, so the integration adapts to whatever tenant you point it at.
 */
export function fetchDiscovery(issuer: string): Promise<OidcDiscovery> {
  const cached = discoveryCache.get(issuer);
  if (cached) return cached;

  const url = `${issuer}/.well-known/openid-configuration`;
  const pending = fetch(url)
    .then(async (res) => {
      if (!res.ok) {
        throw new Error(
          `OIDC discovery failed (${res.status}) for ${url}. ` +
            `Check NEXT_PUBLIC_AUTHALLA_ISSUER.`,
        );
      }
      return (await res.json()) as OidcDiscovery;
    })
    .catch((err) => {
      // Don't cache a failed lookup, so a transient error can be retried.
      discoveryCache.delete(issuer);
      throw err;
    });

  discoveryCache.set(issuer, pending);
  return pending;
}

/** Clears the in-memory discovery cache. Primarily useful in tests. */
export function resetDiscoveryCache(): void {
  discoveryCache.clear();
}

// ---------------------------------------------------------------------------
// PKCE + random values (RFC 7636)
// ---------------------------------------------------------------------------

/**
 * base64url is base64 with a URL-safe alphabet and no `=` padding. Every value
 * we send through query strings or hash inputs uses it.
 */
function base64UrlEncode(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

/**
 * A cryptographically random, URL-safe string. Used for the PKCE
 * `code_verifier`, the `state`, and the `nonce` — each needs to be
 * unguessable so an attacker can't forge or replay the handshake.
 */
export function randomUrlSafeString(byteLength = 32): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return base64UrlEncode(bytes);
}

export interface PkcePair {
  /** Secret kept in the browser until the token exchange. Never sent to authorize. */
  verifier: string;
  /** S256 hash of the verifier. Sent to the authorize endpoint. */
  challenge: string;
}

/**
 * Derives a PKCE pair. The `code_challenge` is the base64url-encoded SHA-256
 * of the `code_verifier`. Authalla remembers the challenge across the redirect
 * and, at the token endpoint, checks that the verifier we present hashes to it.
 * This binds the authorization code to *this* browser, so a stolen code is
 * useless without the verifier (which never left the page).
 *
 * The `verifier` argument exists only so tests can pin a known value; in real
 * use it defaults to a fresh random string.
 */
export async function createPkcePair(
  verifier: string = randomUrlSafeString(32),
): Promise<PkcePair> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(verifier),
  );
  return { verifier, challenge: base64UrlEncode(new Uint8Array(digest)) };
}

// ---------------------------------------------------------------------------
// Authorize request
// ---------------------------------------------------------------------------

export interface AuthorizeParams {
  clientId: string;
  redirectUri: string;
  scope: string;
  state: string;
  nonce: string;
  codeChallenge: string;
}

/**
 * Builds the full authorize URL the browser is redirected to. This is the start
 * of the Authorization Code + PKCE flow; the user authenticates with Authalla
 * and is sent back to `redirect_uri` with a `code` and our `state`.
 */
export function buildAuthorizeUrl(
  discovery: OidcDiscovery,
  params: AuthorizeParams,
): string {
  const url = new URL(discovery.authorization_endpoint);
  url.search = new URLSearchParams({
    response_type: "code",
    client_id: params.clientId,
    redirect_uri: params.redirectUri,
    scope: params.scope,
    state: params.state,
    nonce: params.nonce,
    code_challenge: params.codeChallenge,
    code_challenge_method: "S256",
  }).toString();
  return url.toString();
}

// ---------------------------------------------------------------------------
// Callback validation + token exchange
// ---------------------------------------------------------------------------

/**
 * Confirms the `state` returned on the callback matches the one we generated
 * before redirecting. A mismatch (or missing value) means the response wasn't
 * triggered by us — a CSRF attempt — and the login must be aborted.
 */
export function verifyState(
  returnedState: string | null,
  expectedState: string,
): void {
  if (!returnedState || returnedState !== expectedState) {
    throw new Error(
      "OAuth state mismatch — the response may be forged (CSRF). Login aborted.",
    );
  }
}

/**
 * Confirms the `nonce` claim inside the returned `id_token` matches the one we
 * sent on the authorize request. This binds the ID token to this login attempt
 * and defends against token replay.
 *
 * NOTE: this only reads the claim; it does not verify the token's signature.
 * Signature verification against the tenant's JWKS belongs to the protected-route
 * slice — here we only need to trust the value enough to compare the nonce.
 */
export function verifyNonce(idToken: string, expectedNonce: string): void {
  const { nonce } = decodeJwt(idToken);
  if (nonce !== expectedNonce) {
    throw new Error(
      "id_token nonce mismatch — the token may be replayed. Login aborted.",
    );
  }
}

export interface TokenResponse {
  access_token: string;
  id_token: string;
  token_type: string;
  expires_in?: number;
  refresh_token?: string;
  scope?: string;
}

export interface ExchangeParams {
  code: string;
  redirectUri: string;
  clientId: string;
  codeVerifier: string;
}

/**
 * Swaps the authorization code for tokens at the token endpoint. Because this
 * is a public client (no secret), the request is authenticated purely by the
 * PKCE `code_verifier`: only the browser that started the flow holds it.
 */
export async function exchangeCodeForTokens(
  discovery: OidcDiscovery,
  params: ExchangeParams,
): Promise<TokenResponse> {
  const res = await fetch(discovery.token_endpoint, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code: params.code,
      redirect_uri: params.redirectUri,
      client_id: params.clientId,
      code_verifier: params.codeVerifier,
    }),
  });

  if (!res.ok) {
    const detail = await res.text().catch(() => "");
    throw new Error(
      `Token exchange failed (${res.status})${detail ? `: ${detail}` : ""}`,
    );
  }

  return (await res.json()) as TokenResponse;
}

/**
 * Decodes a JWT's claims for display. Does NOT verify the signature — it is for
 * rendering the token contents only. Returns null for opaque (non-JWT) tokens,
 * e.g. an access token that isn't a JWT.
 */
export function decodeClaims(token: string): Record<string, unknown> | null {
  try {
    return decodeJwt(token);
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Browser storage (sessionStorage)
// ---------------------------------------------------------------------------
//
// We use sessionStorage (not localStorage) so tokens are scoped to the tab and
// cleared when it closes. The handshake is one-time data needed only across the
// redirect; the tokens are the result of a successful login.

const HANDSHAKE_KEY = "authalla.handshake";
const TOKENS_KEY = "authalla.tokens";

/** The one-time secrets that must survive the redirect to Authalla and back. */
export interface Handshake {
  state: string;
  nonce: string;
  codeVerifier: string;
}

export function saveHandshake(handshake: Handshake): void {
  sessionStorage.setItem(HANDSHAKE_KEY, JSON.stringify(handshake));
}

/**
 * Reads and *removes* the handshake in one step — it is single-use, so a second
 * callback (e.g. a refresh of the callback URL) can't replay it.
 */
export function takeHandshake(): Handshake | null {
  const raw = sessionStorage.getItem(HANDSHAKE_KEY);
  if (!raw) return null;
  sessionStorage.removeItem(HANDSHAKE_KEY);
  return JSON.parse(raw) as Handshake;
}

export function saveTokens(tokens: TokenResponse): void {
  sessionStorage.setItem(TOKENS_KEY, JSON.stringify(tokens));
}

export function loadTokens(): TokenResponse | null {
  const raw = sessionStorage.getItem(TOKENS_KEY);
  return raw ? (JSON.parse(raw) as TokenResponse) : null;
}

export function clearTokens(): void {
  sessionStorage.removeItem(TOKENS_KEY);
}
