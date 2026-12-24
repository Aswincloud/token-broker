// token-broker: hands GitHub Actions workflows short-lived, narrowly scoped
// aswincloud-bot App tokens, so the App's private key never lives in GitHub.
//
//   POST /token   Authorization: Bearer <GitHub Actions OIDC token, aud=AUDIENCE>
//                 body: {"repositories": ["<repo>"], "permissions": {"contents": "write"}}
//   -> 200 {"token", "expires_at", "repositories", "permissions"}
//   POST /local/token  Authorization: Bearer <local caller secret>
//                 same body/response; only the "nightly-local" rule applies.
//                 Disabled (404) unless LOCAL_NIGHTLY_SHA256 is set.
//   GET  /health  -> 200 {"ok": true}
//
// Refusals return a short generic reason; details go to the Worker log only.

import { decide, decideLocal, type Decision, type Request as TokenRequest } from "./policy.ts";
import { cachedJwks, verifyGithubOidc } from "./oidc.ts";
import { appJwt, importPkcs8, mintInstallationToken } from "./github.ts";

export interface Env {
  APP_ID: string;
  APP_INSTALLATION_ID: string;
  /** PKCS#8 PEM. Worker secret only — never in wrangler config or a build. */
  APP_PRIVATE_KEY: string;
  /** OIDC audience the workflows request, e.g. "https://token-broker.aswincloud.com". */
  AUDIENCE: string;
  /**
   * Hex SHA-256 of the nightly agent machine's secret (Worker secret). Unset =
   * /local/token is disabled.
   */
  LOCAL_NIGHTLY_SHA256?: string;
  /** aswincloud-merger App (rules with app: "merger"). Unset = those rules fail closed. */
  MERGER_APP_ID?: string;
  MERGER_APP_INSTALLATION_ID?: string;
  /** PEM (PKCS#1 as downloaded from GitHub, or PKCS#8). Worker secret only. */
  MERGER_APP_PRIVATE_KEY?: string;
}

const jwks = cachedJwks();
const MAX_BODY_BYTES = 4096;

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
  });

export async function handle(req: Request, env: Env): Promise<Response> {
  const url = new URL(req.url);
  if (url.pathname === "/health" && req.method === "GET") return json(200, { ok: true });
  if (url.pathname === "/local/token") return handleLocal(req, env);
  if (url.pathname !== "/token") return json(404, { error: "not found" });
  if (req.method !== "POST") return json(405, { error: "method not allowed" });

  const auth = req.headers.get("Authorization") ?? "";
  const m = /^Bearer\s+([A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+)$/.exec(auth);
  if (!m) return json(401, { error: "missing or malformed bearer token" });

  let claims;
  try {
    claims = await verifyGithubOidc(m[1]!, env.AUDIENCE, jwks);
  } catch (e) {
    console.log(JSON.stringify({ event: "oidc_rejected", reason: (e as Error).message }));
    return json(401, { error: "invalid OIDC token" });
  }

  const raw = await req.text();
  if (raw.length > MAX_BODY_BYTES) return json(413, { error: "body too large" });
  let body: TokenRequest;
  try {
    body = JSON.parse(raw) as TokenRequest;
  } catch {
    return json(400, { error: "body must be JSON" });
  }

  const d = decide(claims, body);
  const who = { repository: claims.repository, workflow: claims.job_workflow_ref, github_event: claims.event_name, runner: claims.runner_environment ?? "unknown", visibility: claims.repository_visibility ?? "unknown" };
  if (!d.ok) {
    console.log(JSON.stringify({ event: "denied", ...who, reason: d.reason }));
    return json(403, { error: "not allowed", reason: d.reason });
  }

  return mint(env, d, who);
}

async function mint(env: Env, d: Extract<Decision, { ok: true }>, who: Record<string, string>): Promise<Response> {
  try {
    const merger = d.rule.app === "merger";
    const [appId, installation, pem] = merger
      ? [env.MERGER_APP_ID, env.MERGER_APP_INSTALLATION_ID, env.MERGER_APP_PRIVATE_KEY]
      : [env.APP_ID, env.APP_INSTALLATION_ID, env.APP_PRIVATE_KEY];
    if (!appId || !installation || !pem) {
      console.log(JSON.stringify({ event: "app_not_configured", ...who, rule: d.rule.name }));
      return json(503, { error: "app not configured" });
    }
    const key = await importPkcs8(pem);
    const jwt = await appJwt(appId, key);
    const t = await mintInstallationToken(jwt, installation, d.repositories, d.permissions);
    console.log(JSON.stringify({ event: "issued", ...who, rule: d.rule.name, app: d.rule.app ?? "bot", repositories: t.repositories, permissions: t.permissions, expires_at: t.expires_at }));
    return json(200, t);
  } catch (e) {
    console.log(JSON.stringify({ event: "mint_failed", ...who, reason: (e as Error).message }));
    return json(502, { error: "could not mint token" });
  }
}

const hex = (b: ArrayBuffer) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");

/** Constant-time comparison of two equal-length hex strings. */
function sameHex(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function handleLocal(req: Request, env: Env): Promise<Response> {
  const want = (env.LOCAL_NIGHTLY_SHA256 ?? "").trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(want)) return json(404, { error: "not found" });
  if (req.method !== "POST") return json(405, { error: "method not allowed" });

  const m = /^Bearer\s+([A-Za-z0-9_\-]{40,128})$/.exec(req.headers.get("Authorization") ?? "");
  if (!m) return json(401, { error: "missing or malformed bearer token" });
  const got = hex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(m[1]!)));
  const who = { caller: "nightly-local" };
  if (!sameHex(got, want)) {
    console.log(JSON.stringify({ event: "local_rejected", ...who }));
    return json(401, { error: "invalid credentials" });
  }

  const raw = await req.text();
  if (raw.length > MAX_BODY_BYTES) return json(413, { error: "body too large" });
  let body: TokenRequest;
  try {
    body = JSON.parse(raw) as TokenRequest;
  } catch {
    return json(400, { error: "body must be JSON" });
  }
  const d = decideLocal(body);
  if (!d.ok) {
    console.log(JSON.stringify({ event: "denied", ...who, reason: d.reason }));
    return json(403, { error: "not allowed", reason: d.reason });
  }
  return mint(env, d, who);
}

export default { fetch: handle } satisfies ExportedHandler<Env>;
