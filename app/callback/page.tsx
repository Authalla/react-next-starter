"use client";

/**
 * The OAuth2 redirect target (`/callback`).
 *
 * Authalla sends the browser back here with `?code=...&state=...` after the
 * user authenticates. This Client Component finishes the Authorization Code +
 * PKCE flow:
 *   1. read `code`/`state` (or an `error`) from the URL,
 *   2. recover the one-time handshake we stored before redirecting,
 *   3. verify `state` (CSRF defense),
 *   4. exchange the code for tokens using the PKCE verifier,
 *   5. verify the `id_token` nonce (replay defense),
 *   6. store the tokens and show them raw + decoded.
 */

import { useEffect, useRef, useState } from "react";
import Link from "next/link";
import { CallProtectedButton } from "@/app/call-protected-button";
import { readConfig } from "@/lib/config";
import { getRedirectUri } from "@/lib/config";
import {
  decodeClaims,
  exchangeCodeForTokens,
  fetchDiscovery,
  saveTokens,
  takeHandshake,
  verifyNonce,
  verifyState,
  type TokenResponse,
} from "@/lib/authalla";

type Status =
  | { phase: "working" }
  | { phase: "error"; message: string }
  | { phase: "done"; tokens: TokenResponse };

export default function CallbackPage() {
  const [status, setStatus] = useState<Status>({ phase: "working" });

  // The callback must run exactly once. React 19 / StrictMode runs effects
  // twice in development, and the handshake + authorization code are both
  // single-use — a second run would fail. This ref guards against that.
  const started = useRef(false);

  useEffect(() => {
    if (started.current) return;
    started.current = true;

    async function complete() {
      try {
        const params = new URLSearchParams(window.location.search);

        // The provider can report an error instead of returning a code.
        const oauthError = params.get("error");
        if (oauthError) {
          const description = params.get("error_description");
          throw new Error(
            description ? `${oauthError}: ${description}` : oauthError,
          );
        }

        const code = params.get("code");
        const returnedState = params.get("state");
        if (!code) throw new Error("No authorization code in the callback URL.");

        const handshake = takeHandshake();
        if (!handshake) {
          throw new Error(
            "Missing login handshake. Start the sign-in from the home page (the handshake is single-use and tab-scoped).",
          );
        }

        // CSRF defense: the state must match what we generated.
        verifyState(returnedState, handshake.state);

        const cfg = readConfig();
        if (!cfg.ok) {
          throw new Error(`Missing configuration: ${cfg.missing.join(", ")}`);
        }

        const discovery = await fetchDiscovery(cfg.config.issuer);
        const tokens = await exchangeCodeForTokens(discovery, {
          code,
          redirectUri: getRedirectUri(),
          clientId: cfg.config.clientId,
          codeVerifier: handshake.codeVerifier,
        });

        // Replay defense: the id_token's nonce must match our handshake.
        verifyNonce(tokens.id_token, handshake.nonce);

        saveTokens(tokens);
        setStatus({ phase: "done", tokens });
      } catch (err) {
        setStatus({
          phase: "error",
          message: err instanceof Error ? err.message : String(err),
        });
      }
    }

    complete();
  }, []);

  return (
    <div className="flex flex-1 items-center justify-center bg-zinc-50 p-6 dark:bg-black">
      <main className="w-full max-w-3xl rounded-2xl border border-black/[.08] bg-white p-8 shadow-sm dark:border-white/[.12] dark:bg-zinc-950 sm:p-10">
        {status.phase === "working" && (
          <p className="text-zinc-600 dark:text-zinc-400">
            Completing sign-in…
          </p>
        )}

        {status.phase === "error" && (
          <div>
            <h1 className="text-xl font-semibold text-red-700 dark:text-red-400">
              Sign-in failed
            </h1>
            <p className="mt-2 break-words text-sm text-red-600 dark:text-red-400">
              {status.message}
            </p>
            <Link
              href="/"
              className="mt-6 inline-flex h-10 items-center justify-center rounded-full border border-black/[.12] px-5 text-sm font-medium dark:border-white/[.2]"
            >
              Back to start
            </Link>
          </div>
        )}

        {status.phase === "done" && <Tokens tokens={status.tokens} />}
      </main>
    </div>
  );
}

function Tokens({ tokens }: { tokens: TokenResponse }) {
  return (
    <div>
      <h1 className="text-2xl font-semibold tracking-tight text-black dark:text-zinc-50">
        Signed in
      </h1>
      <p className="mt-2 text-zinc-600 dark:text-zinc-400">
        The authorization code was exchanged for tokens. They are stored in this
        tab&rsquo;s <code className="font-mono">sessionStorage</code>.
      </p>

      <TokenBlock label="id_token" token={tokens.id_token} />
      <TokenBlock label="access_token" token={tokens.access_token} />

      <CallProtectedButton accessToken={tokens.access_token} />

      <Link
        href="/"
        className="mt-8 inline-flex h-10 items-center justify-center rounded-full border border-black/[.12] px-5 text-sm font-medium dark:border-white/[.2]"
      >
        Back to start
      </Link>
    </div>
  );
}

function TokenBlock({ label, token }: { label: string; token: string }) {
  const claims = decodeClaims(token);

  return (
    <section className="mt-6">
      <h2 className="font-mono text-sm font-semibold text-zinc-700 dark:text-zinc-300">
        {label}
      </h2>
      <pre className="mt-2 overflow-x-auto rounded-lg bg-zinc-100 p-3 text-xs text-zinc-800 dark:bg-zinc-900 dark:text-zinc-200">
        {token}
      </pre>
      <p className="mt-2 text-xs text-zinc-500 dark:text-zinc-500">
        {claims ? "Decoded claims:" : "Opaque token (not a JWT) — no claims to decode."}
      </p>
      {claims && (
        <pre className="mt-1 overflow-x-auto rounded-lg bg-zinc-100 p-3 text-xs text-zinc-800 dark:bg-zinc-900 dark:text-zinc-200">
          {JSON.stringify(claims, null, 2)}
        </pre>
      )}
    </section>
  );
}
