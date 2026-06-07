/**
 * Reads and validates the Authalla configuration the starter needs.
 *
 * This is a public SPA (a public OAuth2 client with no client secret), so the
 * configuration lives in NEXT_PUBLIC_* environment variables and is inlined into
 * the browser bundle at build time. None of these values are secret.
 */

export interface AuthallaConfig {
  /** Issuer URL of your Authalla tenant, e.g. https://<tenant-id>.authalla.com */
  issuer: string;
  /** client_id of the `spa` OAuth2 client you created in Authalla. */
  clientId: string;
}

export type ConfigResult =
  | { ok: true; config: AuthallaConfig }
  | { ok: false; missing: string[] };

/**
 * Pure validation of raw environment values. Kept separate from the
 * `process.env` access below so it can be unit-tested without touching the
 * environment.
 */
export function validateConfig(env: {
  issuer: string | undefined;
  clientId: string | undefined;
}): ConfigResult {
  const missing: string[] = [];
  if (!env.issuer) missing.push("NEXT_PUBLIC_AUTHALLA_ISSUER");
  if (!env.clientId) missing.push("NEXT_PUBLIC_AUTHALLA_CLIENT_ID");

  if (missing.length > 0) {
    return { ok: false, missing };
  }

  return {
    ok: true,
    config: {
      // Trim a trailing slash so we can safely concatenate paths onto the issuer.
      issuer: env.issuer!.replace(/\/+$/, ""),
      clientId: env.clientId!,
    },
  };
}

/**
 * Reads the configuration from the environment.
 *
 * NOTE: the `process.env.NEXT_PUBLIC_*` accesses must be written out literally
 * (not via a computed key) — Next.js only inlines static references into the
 * browser bundle.
 */
export function readConfig(): ConfigResult {
  return validateConfig({
    issuer: process.env.NEXT_PUBLIC_AUTHALLA_ISSUER,
    clientId: process.env.NEXT_PUBLIC_AUTHALLA_CLIENT_ID,
  });
}

/**
 * The OAuth2 redirect URI this app sends to Authalla. It is derived from the
 * current origin so the same code works on localhost and on a deployed host —
 * just remember to register the matching URI on your Authalla client
 * (`http://localhost:3000/callback` for local development).
 */
export function getRedirectUri(): string {
  const origin =
    typeof window !== "undefined"
      ? window.location.origin
      : "http://localhost:3000";
  return `${origin}/callback`;
}

/**
 * Where Authalla should send the user after logout. Must also be registered on
 * the Authalla client as an allowed post-logout URI.
 */
export function getPostLogoutUri(): string {
  return typeof window !== "undefined"
    ? window.location.origin
    : "http://localhost:3000";
}
