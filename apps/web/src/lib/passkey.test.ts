import { afterEach, expect, it, vi } from "vitest";
import { startAuthentication, startRegistration } from "@simplewebauthn/browser";
import { issueRecoveryCode, recoverAccount } from "./passkey";

vi.mock("@simplewebauthn/browser", () => ({
  startAuthentication: vi.fn(),
  startRegistration: vi.fn(),
}));

afterEach(() => {
  vi.unstubAllGlobals();
  vi.resetAllMocks();
});

function mockApi() {
  const fetch = vi.fn()
    .mockResolvedValueOnce(Response.json({ challenge_id: "one-use", options: { challenge: "random" } }))
    .mockResolvedValueOnce(Response.json({ code: "replacement" }));
  vi.stubGlobal("fetch", fetch);
  return fetch;
}

it("never asks for a new recovery code when the passkey prompt is cancelled", async () => {
  const fetch = mockApi();
  vi.mocked(startAuthentication).mockRejectedValueOnce(new Error("cancelled"));
  await expect(issueRecoveryCode()).rejects.toThrow("cancelled");
  expect(fetch).toHaveBeenCalledTimes(1);
  expect(fetch.mock.calls[0][0]).toBe("/api/auth/recovery/issue/options");
});

it.each(["issue", "recover"])("keeps PRF output out of the %s request", async (flow) => {
  const fetch = mockApi();
  const credential = {
    id: "credential",
    rawId: "credential",
    type: "public-key" as const,
    response: { clientDataJSON: "", authenticatorData: "", signature: "", attestationObject: "" },
    clientExtensionResults: { credProps: { rk: true }, prf: { results: { first: new Uint8Array(32) } } },
  };
  vi.mocked(startAuthentication).mockResolvedValueOnce(credential);
  vi.mocked(startRegistration).mockResolvedValueOnce(credential);
  const result = flow === "issue" ? await issueRecoveryCode() : await recoverAccount("offline-code");
  expect(result.code).toBe("replacement");
  expect(fetch.mock.calls.map(([url]) => url)).toEqual(flow === "issue"
    ? ["/api/auth/recovery/issue/options", "/api/auth/recovery/issue"]
    : ["/api/auth/recovery/options", "/api/auth/recovery/verify"]);
  const request = fetch.mock.calls[1][1];
  expect(request.method).toBe("POST");
  expect(JSON.parse(request.body).credential.clientExtensionResults).toEqual({ credProps: { rk: true } });
  expect(JSON.parse(request.body)).toMatchObject({ challenge_id: "one-use", credential: { id: "credential" } });
});
