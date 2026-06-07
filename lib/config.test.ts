import { describe, it, expect } from "vitest";
import { validateConfig } from "./config";

describe("validateConfig", () => {
  it("returns the config when both values are present", () => {
    const result = validateConfig({
      issuer: "https://tenant.authalla.com",
      clientId: "abc123",
    });

    expect(result).toEqual({
      ok: true,
      config: { issuer: "https://tenant.authalla.com", clientId: "abc123" },
    });
  });

  it("strips a trailing slash from the issuer", () => {
    const result = validateConfig({
      issuer: "https://tenant.authalla.com/",
      clientId: "abc123",
    });

    expect(result.ok && result.config.issuer).toBe(
      "https://tenant.authalla.com",
    );
  });

  it("reports the issuer as missing when it is undefined", () => {
    const result = validateConfig({ issuer: undefined, clientId: "abc123" });

    expect(result).toEqual({
      ok: false,
      missing: ["NEXT_PUBLIC_AUTHALLA_ISSUER"],
    });
  });

  it("reports the client id as missing when it is undefined", () => {
    const result = validateConfig({
      issuer: "https://tenant.authalla.com",
      clientId: undefined,
    });

    expect(result).toEqual({
      ok: false,
      missing: ["NEXT_PUBLIC_AUTHALLA_CLIENT_ID"],
    });
  });

  it("reports both as missing when neither is set, and treats empty strings as missing", () => {
    const result = validateConfig({ issuer: "", clientId: "" });

    expect(result).toEqual({
      ok: false,
      missing: [
        "NEXT_PUBLIC_AUTHALLA_ISSUER",
        "NEXT_PUBLIC_AUTHALLA_CLIENT_ID",
      ],
    });
  });
});
