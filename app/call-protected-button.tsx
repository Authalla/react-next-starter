"use client";

/**
 * Calls the protected API (`/api/protected`) with the access token and shows the
 * response. This is the client side of the resource-server demo: it proves the
 * token we obtained actually opens a server endpoint that verifies it.
 */

import { useState } from "react";

type Result =
  | { phase: "idle" }
  | { phase: "loading" }
  | { phase: "done"; ok: boolean; status: number; body: string };

export function CallProtectedButton({ accessToken }: { accessToken: string }) {
  const [result, setResult] = useState<Result>({ phase: "idle" });

  async function call() {
    setResult({ phase: "loading" });
    try {
      const res = await fetch("/api/protected", {
        headers: { Authorization: `Bearer ${accessToken}` },
      });
      const body = await res.json();
      setResult({
        phase: "done",
        ok: res.ok,
        status: res.status,
        body: JSON.stringify(body, null, 2),
      });
    } catch (err) {
      setResult({
        phase: "done",
        ok: false,
        status: 0,
        body: err instanceof Error ? err.message : String(err),
      });
    }
  }

  return (
    <section className="mt-8">
      <h2 className="text-sm font-semibold text-zinc-700 dark:text-zinc-300">
        Protected API
      </h2>
      <p className="mt-1 text-xs text-zinc-500 dark:text-zinc-500">
        Calls <code className="font-mono">GET /api/protected</code> with{" "}
        <code className="font-mono">Authorization: Bearer &lt;access_token&gt;</code>
        . The server verifies the token&rsquo;s signature against the tenant JWKS
        before responding.
      </p>

      <button
        type="button"
        onClick={call}
        disabled={result.phase === "loading"}
        className="mt-3 inline-flex h-10 items-center justify-center rounded-full bg-black px-5 text-sm font-medium text-white transition-colors hover:bg-zinc-800 disabled:cursor-not-allowed disabled:opacity-60 dark:bg-white dark:text-black dark:hover:bg-zinc-200"
      >
        {result.phase === "loading" ? "Calling…" : "Call protected API"}
      </button>

      {result.phase === "done" && (
        <div className="mt-3">
          <p
            className={
              result.ok
                ? "text-xs font-medium text-green-700 dark:text-green-400"
                : "text-xs font-medium text-red-600 dark:text-red-400"
            }
          >
            HTTP {result.status} {result.ok ? "— authorized" : "— rejected"}
          </p>
          <pre className="mt-1 overflow-x-auto rounded-lg bg-zinc-100 p-3 text-xs text-zinc-800 dark:bg-zinc-900 dark:text-zinc-200">
            {result.body}
          </pre>
        </div>
      )}
    </section>
  );
}
