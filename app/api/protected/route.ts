/**
 * A protected API endpoint (`GET /api/protected`).
 *
 * This is a Route Handler that runs on the server. It demonstrates the resource
 * server pattern: the client calls it with `Authorization: Bearer <access_token>`,
 * and the handler verifies that token (signature + issuer + audience + expiry)
 * before returning any data. An invalid or missing token gets a 401.
 *
 * Reading the request headers makes this handler dynamic (per-request), so it is
 * never cached.
 */

import { readConfig } from "@/lib/config";
import { verifyAccessToken } from "@/lib/verify-access-token";

export async function GET(request: Request) {
  // 1. Pull the bearer token out of the Authorization header.
  const authHeader = request.headers.get("authorization") ?? "";
  const [scheme, token] = authHeader.split(" ");
  if (scheme?.toLowerCase() !== "bearer" || !token) {
    return Response.json(
      {
        error: "missing_token",
        message:
          "Send the access token as `Authorization: Bearer <token>`.",
      },
      { status: 401 },
    );
  }

  // 2. We need the issuer (to fetch JWKS) and the expected audience (client id).
  const cfg = readConfig();
  if (!cfg.ok) {
    return Response.json(
      {
        error: "server_misconfigured",
        message: `Missing configuration: ${cfg.missing.join(", ")}`,
      },
      { status: 500 },
    );
  }

  // 3. Verify. Any failure (bad signature, expired, wrong iss/aud) throws.
  try {
    const claims = await verifyAccessToken(token, {
      issuer: cfg.config.issuer,
      audience: cfg.config.clientId,
    });

    return Response.json({
      message: `Access token verified on the server. Hello, ${claims.sub}.`,
      subject: claims.sub,
      issuer: claims.iss,
      audience: claims.aud,
      scopes: claims.scopes ?? [],
      tenant: claims.tid,
      clientId: claims.client_id,
      issuedAt: claims.iat ? new Date(claims.iat * 1000).toISOString() : null,
      expiresAt: claims.exp ? new Date(claims.exp * 1000).toISOString() : null,
    });
  } catch (err) {
    return Response.json(
      {
        error: "invalid_token",
        message: err instanceof Error ? err.message : String(err),
      },
      { status: 401 },
    );
  }
}
