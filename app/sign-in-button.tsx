"use client";

/**
 * The entry point into the OAuth2 login flow.
 *
 * This is a Client Component because starting the flow needs browser APIs
 * (Web Crypto for PKCE, sessionStorage, and a redirect). On click it:
 *   1. resolves the provider's endpoints via OIDC discovery,
 *   2. generates a PKCE verifier/challenge plus a random state and nonce,
 *   3. stashes the verifier/state/nonce so the callback can complete the flow,
 *   4. redirects the browser to Authalla's authorize endpoint.
 */

import { useState } from "react";
import type { AuthallaConfig } from "@/lib/config";
import { getRedirectUri } from "@/lib/config";
import {
  buildAuthorizeUrl,
  createPkcePair,
  fetchDiscovery,
  randomUrlSafeString,
  saveHandshake,
} from "@/lib/authalla";

export function SignInButton({ config }: { config: AuthallaConfig }) {
  const [starting, setStarting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function startLogin() {
    setStarting(true);
    setError(null);
    try {
      const discovery = await fetchDiscovery(config.issuer);

      // Generate the per-attempt secrets.
      const { verifier, challenge } = await createPkcePair();
      const state = randomUrlSafeString();
      const nonce = randomUrlSafeString();

      // Persist what the callback needs before we leave the page.
      saveHandshake({ state, nonce, codeVerifier: verifier });

      const authorizeUrl = buildAuthorizeUrl(discovery, {
        clientId: config.clientId,
        redirectUri: getRedirectUri(),
        scope: "openid profile email",
        state,
        nonce,
        codeChallenge: challenge,
      });

      window.location.assign(authorizeUrl);
    } catch (err) {
      // Discovery or PKCE failed before we redirected — show why and let the
      // user retry rather than leaving them on a dead button.
      setError(err instanceof Error ? err.message : String(err));
      setStarting(false);
    }
  }

  return (
    <div>
      <button
        type="button"
        onClick={startLogin}
        disabled={starting}
        className="inline-flex h-12 items-center justify-center rounded-full bg-black px-6 font-medium text-white transition-colors hover:bg-zinc-800 disabled:cursor-not-allowed disabled:opacity-60 dark:bg-white dark:text-black dark:hover:bg-zinc-200"
      >
        {starting ? "Redirecting…" : "Sign in with Authalla"}
      </button>

      {error && (
        <p className="mt-4 text-sm text-red-600 dark:text-red-400">{error}</p>
      )}
    </div>
  );
}
