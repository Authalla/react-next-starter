import { readConfig } from "@/lib/config";
import { SignInButton } from "./sign-in-button";

/**
 * Home page. A Server Component that checks whether the Authalla configuration
 * is present and either:
 *   - shows a clear "you need to configure this" card (so a fresh fork fails
 *     loudly with instructions rather than breaking mid-flow), or
 *   - shows the entry point into the OAuth2 login flow.
 */
export default function Home() {
  const result = readConfig();

  return (
    <div className="flex flex-1 items-center justify-center bg-zinc-50 p-6 dark:bg-black">
      <main className="w-full max-w-xl rounded-2xl border border-black/[.08] bg-white p-8 shadow-sm dark:border-white/[.12] dark:bg-zinc-950 sm:p-10">
        <h1 className="text-2xl font-semibold tracking-tight text-black dark:text-zinc-50">
          Authalla + Next.js Starter
        </h1>
        <p className="mt-2 text-zinc-600 dark:text-zinc-400">
          A minimal example of signing in with Authalla using OAuth2
          Authorization Code + PKCE, entirely in the browser.
        </p>

        <div className="mt-8">
          {result.ok ? (
            <SignInButton config={result.config} />
          ) : (
            <MissingConfig missing={result.missing} />
          )}
        </div>
      </main>
    </div>
  );
}

/**
 * Rendered when the required environment variables are not set. Tells the
 * developer exactly what to do.
 */
function MissingConfig({ missing }: { missing: string[] }) {
  return (
    <div className="rounded-xl border border-amber-300 bg-amber-50 p-5 text-sm dark:border-amber-500/40 dark:bg-amber-500/10">
      <p className="font-medium text-amber-900 dark:text-amber-200">
        Authalla is not configured yet.
      </p>
      <p className="mt-2 text-amber-800 dark:text-amber-300/90">
        Copy <code className="font-mono">.env.example</code> to{" "}
        <code className="font-mono">.env.local</code>, fill in the values for
        your Authalla tenant, and restart the dev server. Missing:
      </p>
      <ul className="mt-2 list-inside list-disc font-mono text-amber-900 dark:text-amber-200">
        {missing.map((key) => (
          <li key={key}>{key}</li>
        ))}
      </ul>
    </div>
  );
}
