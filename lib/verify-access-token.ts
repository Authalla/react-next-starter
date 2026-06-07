/**
 * Server-side verification of an Authalla access token.
 *
 * This is the resource-server half of the integration: code that *consumes* a
 * token rather than obtaining one. It belongs on the server — never trust a
 * token a client merely claims is valid; verify its signature yourself.
 *
 * Authalla access tokens are RS256-signed JWTs. Verifying one means:
 *   1. fetch the tenant's public keys (JWKS) advertised by OIDC discovery,
 *   2. check the token's signature against the key named by its `kid` header,
 *   3. check the standard claims: `iss` (issuer), `aud` (audience), and the
 *      time bounds `exp`/`nbf` — all done by `jwtVerify`.
 *
 * NOTE: this module is server-only (it talks to the JWKS endpoint and is used
 * from a Route Handler). Don't import it into a Client Component.
 */

import { createRemoteJWKSet, jwtVerify, type JWTPayload } from "jose";
import { fetchDiscovery } from "./authalla";

/**
 * The Authalla-specific claims layered on top of the registered JWT claims.
 * See the access-token shape produced by the Authalla OAuth2 server.
 */
export interface AccessTokenClaims extends JWTPayload {
  /** Granted OAuth2 scopes. */
  scopes?: string[];
  /** Public tenant id. */
  tid?: string;
  /** OAuth2 client the token was issued to. */
  client_id?: string;
}

// `createRemoteJWKSet` caches keys in memory and refetches when it sees an
// unknown `kid` (e.g. after key rotation), so we keep one instance per issuer
// for the life of the process rather than refetching on every request.
const jwksByIssuer = new Map<string, ReturnType<typeof createRemoteJWKSet>>();

async function getJwks(issuer: string) {
  const cached = jwksByIssuer.get(issuer);
  if (cached) return cached;

  const discovery = await fetchDiscovery(issuer);
  const jwks = createRemoteJWKSet(new URL(discovery.jwks_uri));
  jwksByIssuer.set(issuer, jwks);
  return jwks;
}

/**
 * Verifies an access token and returns its claims. Throws if the signature is
 * invalid, the token is expired, or the issuer/audience don't match — the
 * caller should treat any throw as "401 Unauthorized".
 *
 * `audience` is the client id: Authalla issues access tokens with the
 * requesting client as the audience.
 */
export async function verifyAccessToken(
  token: string,
  opts: { issuer: string; audience: string },
): Promise<AccessTokenClaims> {
  const jwks = await getJwks(opts.issuer);
  const { payload } = await jwtVerify(token, jwks, {
    issuer: opts.issuer,
    audience: opts.audience,
  });
  return payload as AccessTokenClaims;
}
