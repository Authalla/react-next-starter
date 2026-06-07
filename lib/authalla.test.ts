import { describe, it, expect } from "vitest";
import {
  buildAuthorizeUrl,
  createPkcePair,
  verifyNonce,
  verifyState,
  type OidcDiscovery,
} from "./authalla";
import { SignJWT } from "jose";

const discovery: OidcDiscovery = {
  issuer: "https://tenant.authalla.com",
  authorization_endpoint: "https://tenant.authalla.com/authorize",
  token_endpoint: "https://tenant.authalla.com/token",
  jwks_uri: "https://tenant.authalla.com/jwks",
  userinfo_endpoint: "https://tenant.authalla.com/userinfo",
  end_session_endpoint: "https://tenant.authalla.com/logout",
};

describe("createPkcePair", () => {
  it("derives the S256 challenge for a known verifier (RFC 7636 test vector)", async () => {
    // From RFC 7636, Appendix B.
    const { verifier, challenge } = await createPkcePair(
      "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
    );

    expect(verifier).toBe("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk");
    expect(challenge).toBe("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
  });

  it("produces a different verifier each time by default", async () => {
    const a = await createPkcePair();
    const b = await createPkcePair();
    expect(a.verifier).not.toBe(b.verifier);
  });
});

describe("buildAuthorizeUrl", () => {
  it("includes the full required parameter set", () => {
    const url = new URL(
      buildAuthorizeUrl(discovery, {
        clientId: "client-123",
        redirectUri: "http://localhost:3000/callback",
        scope: "openid profile email",
        state: "state-xyz",
        nonce: "nonce-abc",
        codeChallenge: "challenge-789",
      }),
    );

    expect(url.origin + url.pathname).toBe(
      "https://tenant.authalla.com/authorize",
    );
    expect(url.searchParams.get("response_type")).toBe("code");
    expect(url.searchParams.get("client_id")).toBe("client-123");
    expect(url.searchParams.get("redirect_uri")).toBe(
      "http://localhost:3000/callback",
    );
    expect(url.searchParams.get("scope")).toBe("openid profile email");
    expect(url.searchParams.get("state")).toBe("state-xyz");
    expect(url.searchParams.get("nonce")).toBe("nonce-abc");
    expect(url.searchParams.get("code_challenge")).toBe("challenge-789");
    expect(url.searchParams.get("code_challenge_method")).toBe("S256");
  });
});

describe("verifyState", () => {
  it("passes when the returned state matches", () => {
    expect(() => verifyState("abc", "abc")).not.toThrow();
  });

  it("rejects a mismatched state", () => {
    expect(() => verifyState("evil", "abc")).toThrow(/state mismatch/i);
  });

  it("rejects a missing state", () => {
    expect(() => verifyState(null, "abc")).toThrow(/state mismatch/i);
  });
});

describe("verifyNonce", () => {
  async function idTokenWithNonce(nonce: string): Promise<string> {
    // An unsigned-but-decodable JWT is enough: verifyNonce only reads the claim.
    return new SignJWT({ nonce })
      .setProtectedHeader({ alg: "HS256" })
      .sign(new TextEncoder().encode("test-secret-for-nonce-check-only"));
  }

  it("passes when the id_token nonce matches", async () => {
    const idToken = await idTokenWithNonce("nonce-abc");
    expect(() => verifyNonce(idToken, "nonce-abc")).not.toThrow();
  });

  it("rejects a mismatched nonce", async () => {
    const idToken = await idTokenWithNonce("nonce-from-attacker");
    expect(() => verifyNonce(idToken, "nonce-abc")).toThrow(/nonce mismatch/i);
  });
});
