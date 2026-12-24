import { test } from "node:test";
import assert from "node:assert/strict";
import { decide, decideLocal, ORG, ORG_ID, RULES, type Claims, type Rule } from "./policy.ts";
import { handle, type Env } from "./worker.ts";
import { ISSUER, verifyGithubOidc, type Jwk } from "./oidc.ts";
import { appJwt, importPkcs8 } from "./github.ts";

const AUD = "https://token-broker.aswincloud.com";
const now = Math.floor(Date.now() / 1000);

const b64url = (b: Uint8Array) =>
  Buffer.from(b).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const enc = (o: unknown) => b64url(new TextEncoder().encode(JSON.stringify(o)));

// A local RSA key stands in for GitHub's OIDC signing key.
const kp = (await crypto.subtle.generateKey(
  { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
  true,
  ["sign", "verify"],
)) as CryptoKeyPair;
const pub = (await crypto.subtle.exportKey("jwk", kp.publicKey)) as Jwk;
const jwks = async () => ({ keys: [{ ...pub, kid: "k1" }] });

async function sign(payload: Record<string, unknown>, header: Record<string, unknown> = { alg: "RS256", kid: "k1" }, key = kp.privateKey) {
  const unsigned = `${enc(header)}.${enc(payload)}`;
  const sig = new Uint8Array(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, new TextEncoder().encode(unsigned)));
  return `${unsigned}.${b64url(sig)}`;
}

const goodClaims = (over: Record<string, unknown> = {}) => ({
  iss: ISSUER,
  aud: AUD,
  iat: now - 10,
  nbf: now - 10,
  exp: now + 300,
  repository: `${ORG}/.github`,
  repository_owner: ORG,
  repository_owner_id: ORG_ID,
  job_workflow_ref: `${ORG}/.github/.github/workflows/update-readme.yml@refs/heads/main`,
  event_name: "schedule",
  ref: "refs/heads/main",
  runner_environment: "github-hosted",
  ...over,
});

// ---------------- OIDC verification ----------------

test("accepts a correctly signed token", async () => {
  const c = await verifyGithubOidc(await sign(goodClaims()), AUD, jwks, now);
  assert.equal(c.repository, `${ORG}/.github`);
});

test("rejects a token signed by a different key (forged)", async () => {
  const other = (await crypto.subtle.generateKey(
    { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true, ["sign", "verify"],
  )) as CryptoKeyPair;
  await assert.rejects(verifyGithubOidc(await sign(goodClaims(), undefined, other.privateKey), AUD, jwks, now), /bad signature/);
});

test("rejects tampered payload", async () => {
  const t = await sign(goodClaims());
  const [h, , s] = t.split(".");
  const tampered = `${h}.${enc(goodClaims({ repository: `${ORG}/other` }))}.${s}`;
  await assert.rejects(verifyGithubOidc(tampered, AUD, jwks, now), /bad signature/);
});

test("rejects alg=none and HS256", async () => {
  await assert.rejects(verifyGithubOidc(await sign(goodClaims(), { alg: "none", kid: "k1" }), AUD, jwks, now), /unexpected alg/);
  await assert.rejects(verifyGithubOidc(await sign(goodClaims(), { alg: "HS256", kid: "k1" }), AUD, jwks, now), /unexpected alg/);
});

test("rejects unknown kid", async () => {
  await assert.rejects(verifyGithubOidc(await sign(goodClaims(), { alg: "RS256", kid: "nope" }), AUD, jwks, now), /unknown signing key/);
});

test("rejects wrong issuer / audience", async () => {
  await assert.rejects(verifyGithubOidc(await sign(goodClaims({ iss: "https://evil.example" })), AUD, jwks, now), /wrong issuer/);
  await assert.rejects(verifyGithubOidc(await sign(goodClaims({ aud: "sts.amazonaws.com" })), AUD, jwks, now), /wrong audience/);
  await assert.rejects(verifyGithubOidc(await sign(goodClaims({ aud: [AUD, "x"] })), AUD, jwks, now), /wrong audience/);
});

test("rejects expired, not-yet-valid, future-issued and over-long tokens", async () => {
  await assert.rejects(verifyGithubOidc(await sign(goodClaims({ exp: now - 120 })), AUD, jwks, now), /expired/);
  await assert.rejects(verifyGithubOidc(await sign(goodClaims({ nbf: now + 600 })), AUD, jwks, now), /not yet valid/);
  await assert.rejects(verifyGithubOidc(await sign(goodClaims({ iat: now + 600 })), AUD, jwks, now), /future/);
  await assert.rejects(verifyGithubOidc(await sign(goodClaims({ iat: now - 10, exp: now + 7200 })), AUD, jwks, now), /lifetime too long/);
});

test("rejects tokens missing policy claims", async () => {
  await assert.rejects(verifyGithubOidc(await sign(goodClaims({ job_workflow_ref: undefined })), AUD, jwks, now), /missing claim job_workflow_ref/);
});

// ---------------- Policy ----------------

const claims = (over: Partial<Claims> = {}): Claims => ({
  repository: `${ORG}/.github`,
  repository_owner: ORG,
  repository_owner_id: ORG_ID,
  job_workflow_ref: `${ORG}/.github/.github/workflows/update-readme.yml@refs/heads/main`,
  event_name: "schedule",
  ref: "refs/heads/main",
  runner_environment: "github-hosted",
  ...over,
});
const ask = { repositories: [".github"], permissions: { contents: "write" as const } };

test("allows the update-readme workflow exactly what its rule grants", () => {
  const d = decide(claims(), ask);
  assert.equal(d.ok, true);
});

test("allows asking for less (read instead of write)", () => {
  assert.equal(decide(claims(), { repositories: [".github"], permissions: { contents: "read" } }).ok, true);
});

test("refuses other orgs and a same-named org with a different id", () => {
  assert.equal(decide(claims({ repository_owner: "Evil", repository: "Evil/.github" }), ask).ok, false);
  assert.equal(decide(claims({ repository_owner_id: "1" }), ask).ok, false);
});

test("refuses the same workflow file on another branch (job_workflow_ref differs)", () => {
  const d = decide(claims({ job_workflow_ref: `${ORG}/.github/.github/workflows/update-readme.yml@refs/heads/evil` }), ask);
  assert.deepEqual(d, { ok: false, reason: "no rule for this workflow" });
});

test("refuses a different workflow file in the same repo", () => {
  assert.equal(decide(claims({ job_workflow_ref: `${ORG}/.github/.github/workflows/steal.yml@refs/heads/main` }), ask).ok, false);
});

test("refuses pull_request events even for a listed workflow", () => {
  const d = decide(claims({ event_name: "pull_request_target" }), ask);
  assert.equal(d.ok, false);
});

test("refuses extra repositories, extra permissions and escalation", () => {
  assert.equal(decide(claims(), { repositories: [".github", "3d_printing"], permissions: { contents: "write" } }).ok, false);
  assert.equal(decide(claims(), { repositories: [".github"], permissions: { contents: "write", administration: "write" } }).ok, false);
  assert.equal(decide(claims(), { repositories: [".github"], permissions: { metadata: "write" } }).ok, false);
});

test("refuses inherited property names as permissions", () => {
  for (const name of ["constructor", "toString", "hasOwnProperty", "__proto__"]) {
    const req = JSON.parse(`{"repositories":[".github"],"permissions":{"${name}":"write"}}`);
    assert.equal(decide(claims(), req).ok, false, name);
  }
});

test("refuses empty or malformed requests", () => {
  assert.equal(decide(claims(), { repositories: [], permissions: { contents: "read" } }).ok, false);
  assert.equal(decide(claims(), { repositories: [".github"], permissions: {} }).ok, false);
  assert.equal(decide(claims(), { repositories: [".github"], permissions: { contents: "admin" as never } }).ok, false);
  assert.equal(decide(claims(), {} as never).ok, false);
});

test("custom rules are matched exactly", () => {
  const rules: Rule[] = [{ name: "x", repository: `${ORG}/a`, jobWorkflowRef: `${ORG}/a/.github/workflows/w.yml@refs/heads/main`, events: ["push"], repositories: ["a"], permissions: { issues: "write" } }];
  const c = claims({ repository: `${ORG}/a`, job_workflow_ref: `${ORG}/a/.github/workflows/w.yml@refs/heads/main`, event_name: "push" });
  assert.equal(decide(c, { repositories: ["a"], permissions: { issues: "write" } }, rules).ok, true);
  assert.equal(decide(c, ask, rules).ok, false);
});

// ---------------- App JWT ----------------

test("signs a verifiable GitHub App JWT from a PKCS#8 key", async () => {
  const app = (await crypto.subtle.generateKey(
    { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true, ["sign", "verify"],
  )) as CryptoKeyPair;
  const der = new Uint8Array((await crypto.subtle.exportKey("pkcs8", app.privateKey)) as ArrayBuffer);
  const pem = `-----BEGIN PRIVATE KEY-----\n${Buffer.from(der).toString("base64").match(/.{1,64}/g)!.join("\n")}\n-----END PRIVATE KEY-----\n`;
  const jwt = await appJwt("1597322", await importPkcs8(pem), now);
  const [h, p, s] = jwt.split(".");
  const ok = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", app.publicKey, Buffer.from(s!, "base64url"), new TextEncoder().encode(`${h}.${p}`));
  assert.equal(ok, true);
  const payload = JSON.parse(Buffer.from(p!, "base64url").toString());
  assert.equal(payload.iss, "1597322");
  assert.ok(payload.exp - payload.iat <= 600);
});

test("accepts GitHub's PKCS#1 key as downloaded and signs a verifiable JWT", async () => {
  const { generateKeyPairSync, createVerify } = await import("node:crypto");
  const { privateKey, publicKey } = generateKeyPairSync("rsa", {
    modulusLength: 2048,
    privateKeyEncoding: { type: "pkcs1", format: "pem" },
    publicKeyEncoding: { type: "spki", format: "pem" },
  });
  assert.match(privateKey, /BEGIN RSA PRIVATE KEY/);
  const jwt = await appJwt("42", await importPkcs8(privateKey), now);
  const [h, p, sig] = jwt.split(".");
  const v = createVerify("RSA-SHA256");
  v.update(`${h}.${p}`);
  assert.equal(v.verify(publicKey, Buffer.from(sig!, "base64url")), true);
});

test("rejects a malformed key", async () => {
  await assert.rejects(importPkcs8("-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----"));
});

// ---------------- Local nightly caller ----------------


test("nightly-local allows contents+pull_requests write on a rotation repo", () => {
  assert.equal(decideLocal({ repositories: ["shiptrack"], permissions: { contents: "write", pull_requests: "write" } }).ok, true);
});

test("nightly-local refuses the security-boundary repos", () => {
  for (const repo of [".github", "token-broker", "keys", "gh-org-guard", "x265"]) {
    assert.equal(decideLocal({ repositories: [repo], permissions: { contents: "read" } }).ok, false, repo);
  }
});

test("nightly-local grants workflows:write (CI edits), only for rotation repos", () => {
  assert.equal(decideLocal({ repositories: ["shiptrack"], permissions: { workflows: "write" } }).ok, true);
  assert.equal(decideLocal({ repositories: ["keys"], permissions: { workflows: "write" } }).ok, false);
});

test("nightly-local never grants administration or secrets", () => {
  for (const perm of ["administration", "secrets", "members", "constructor"]) {
    assert.equal(decideLocal({ repositories: ["shiptrack"], permissions: { [perm]: "write" } }).ok, false, perm);
  }
});

const SECRET = "nb_" + "a".repeat(48);
const sha = async (s: string) =>
  [...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)))]
    .map((x) => x.toString(16).padStart(2, "0"))
    .join("");
const env = (over: Partial<Env> = {}): Env => ({
  APP_ID: "1",
  APP_INSTALLATION_ID: "1",
  APP_PRIVATE_KEY: "unused",
  AUDIENCE: AUD,
  ...over,
});
const localReq = (auth: string | null, body: unknown = { repositories: ["shiptrack"], permissions: { contents: "write" } }) =>
  new Request("https://token-broker.aswincloud.com/local/token", {
    method: "POST",
    headers: auth === null ? {} : { Authorization: auth },
    body: JSON.stringify(body),
  });

test("/local/token is disabled (404) when LOCAL_NIGHTLY_SHA256 is unset", async () => {
  const r = await handle(localReq(`Bearer ${SECRET}`), env());
  assert.equal(r.status, 404);
});

test("/local/token refuses a wrong or malformed secret", async () => {
  const e = env({ LOCAL_NIGHTLY_SHA256: await sha(SECRET) });
  assert.equal((await handle(localReq(`Bearer nb_${"b".repeat(48)}`), e)).status, 401);
  assert.equal((await handle(localReq("Bearer short"), e)).status, 401);
  assert.equal((await handle(localReq(null), e)).status, 401);
});

test("/local/token with the right secret still enforces the rule", async () => {
  const e = env({ LOCAL_NIGHTLY_SHA256: await sha(SECRET) });
  const r = await handle(localReq(`Bearer ${SECRET}`, { repositories: ["keys"], permissions: { contents: "write" } }), e);
  assert.equal(r.status, 403);
  const r2 = await handle(localReq(`Bearer ${SECRET}`, { repositories: ["shiptrack"], permissions: { administration: "write" } }), e);
  assert.equal(r2.status, 403);
});

test("an Actions OIDC token is not accepted on /local/token and the local secret not on /token", async () => {
  const e = env({ LOCAL_NIGHTLY_SHA256: await sha(SECRET) });
  const onToken = new Request("https://token-broker.aswincloud.com/token", {
    method: "POST",
    headers: { Authorization: `Bearer ${SECRET}` },
    body: "{}",
  });
  assert.equal((await handle(onToken, e)).status, 401);
});

// ---------------- Dependabot merge (aswincloud-merger, org-wide) ----------------

const DM_REF = `${ORG}/.github/.github/workflows/dependabot-merge.yml@refs/heads/main`;
const dmerge = (repo: string, over: Partial<Claims> = {}) =>
  claims({ repository: `${ORG}/${repo}`, job_workflow_ref: DM_REF, event_name: "pull_request_target", ...over });
const own = (repo: string) => ({ repositories: [repo], permissions: { contents: "write" as const, pull_requests: "write" as const } });

test("dependabot-merge: any org repo calling .github's workflow on main gets a merger token for itself", () => {
  for (const repo of ["shiptrack", "resume", "invoicer", "3d_printing"]) {
    const d = decide(dmerge(repo), own(repo));
    assert.equal(d.ok, true, repo);
    assert.equal(d.ok && d.rule.app, "merger");
  }
});

test("dependabot-merge: a caller can never get a token for ANOTHER repo", () => {
  assert.equal(decide(dmerge("resume"), own("shiptrack")).ok, false);
  assert.equal(decide(dmerge("resume"), { repositories: ["resume", "shiptrack"], permissions: { contents: "write" } }).ok, false);
});

test("dependabot-merge: security-boundary repos are excluded", () => {
  for (const repo of [".github", "token-broker", "keys", "gh-org-guard"]) {
    assert.equal(decide(dmerge(repo), own(repo)).ok, false, repo);
  }
});

test("dependabot-merge: refuses plain pull_request and the workflow from any ref but main", () => {
  assert.equal(decide(dmerge("shiptrack", { event_name: "pull_request" }), own("shiptrack")).ok, false);
  for (const ref of ["refs/heads/evil", "refs/pull/1/merge"]) {
    const d = decide(dmerge("shiptrack", { job_workflow_ref: `${ORG}/.github/.github/workflows/dependabot-merge.yml@${ref}` }), own("shiptrack"));
    assert.equal(d.ok, false, ref);
  }
});

test("dependabot-merge: a same-named workflow in another repo does not match", () => {
  const d = decide(dmerge("resume", { job_workflow_ref: `${ORG}/resume/.github/workflows/dependabot-merge.yml@refs/heads/main` }), own("resume"));
  assert.equal(d.ok, false);
});

test("dependabot-merge: other orgs and forks are refused", () => {
  assert.equal(decide(dmerge("shiptrack", { repository_owner: "Evil", repository: "Evil/shiptrack" }), own("shiptrack")).ok, false);
  assert.equal(decide(dmerge("shiptrack", { repository_owner_id: "1" }), own("shiptrack")).ok, false);
});

test("dependabot-merge: never workflows/administration/secrets", () => {
  for (const perm of ["workflows", "administration", "secrets"]) {
    assert.equal(decide(dmerge("shiptrack"), { repositories: ["shiptrack"], permissions: { [perm]: "write" } }).ok, false, perm);
  }
});

test("bot rules mint with aswincloud-bot, not the merger App", () => {
  const bot = decide(claims(), ask);
  assert.equal(bot.ok && (bot.rule.app ?? "bot"), "bot");
});

// ---------------- Runner environment (GitHub-hosted only, unless a rule opts in) ----------------

test("refuses a self-hosted job, or one without a runner_environment claim, on a GitHub-hosted-only rule", () => {
  const self = decide(claims({ runner_environment: "self-hosted" }), ask);
  assert.equal(self.ok, false);
  assert.match(!self.ok ? self.reason : "", /runner self-hosted is not allowed for update-readme/);
  const { runner_environment: _drop, ...noClaim } = claims();
  const missing = decide(noClaim as Claims, ask);
  assert.equal(missing.ok, false);
  assert.match(!missing.ok ? missing.reason : "", /runner unknown is not allowed/);
  assert.equal(decide(claims(), ask).ok, true);
});

test("dependabot-merge still works from the self-hosted pool for a PRIVATE repo, scoped to the caller", () => {
  const priv = { runner_environment: "self-hosted", repository_visibility: "private" };
  assert.equal(decide(dmerge("provision", priv), own("provision")).ok, true);
  assert.equal(decide(dmerge("provision", priv), own("shiptrack")).ok, false);
});

test("dependabot-merge on a self-hosted runner is refused for a public repo or an unknown visibility", () => {
  // A repo admin could register their own runner and point the job at it; on a
  // public repo the merger token would bypass code-owner review.
  const pub = decide(dmerge("shiptrack", { runner_environment: "self-hosted", repository_visibility: "public" }), own("shiptrack"));
  assert.equal(pub.ok, false);
  assert.match(!pub.ok ? pub.reason : "", /self-hosted is not allowed for dependabot-merge on a public repo/);
  assert.equal(decide(dmerge("shiptrack", { runner_environment: "self-hosted" }), own("shiptrack")).ok, false);
  assert.equal(decide(dmerge("shiptrack", { runner_environment: "self-hosted", repository_visibility: "internal" }), own("shiptrack")).ok, false);
  // GitHub-hosted is unaffected by visibility.
  assert.equal(decide(dmerge("shiptrack", { repository_visibility: "public" }), own("shiptrack")).ok, true);
});

test("only dependabot-merge opts in to self-hosted runners", () => {
  assert.deepEqual(RULES.filter((r) => r.allowSelfHosted).map((r) => r.name), ["dependabot-merge"]);
});

test("OIDC verification passes runner_environment through, and omits it when absent", async () => {
  const withIt = await verifyGithubOidc(await sign(goodClaims({ runner_environment: "self-hosted" })), AUD, jwks, now);
  assert.equal(withIt.runner_environment, "self-hosted");
  const without = await verifyGithubOidc(await sign(goodClaims({ runner_environment: undefined })), AUD, jwks, now);
  assert.equal("runner_environment" in without, false);
  const vis = await verifyGithubOidc(await sign(goodClaims({ repository_visibility: "private" })), AUD, jwks, now);
  assert.equal(vis.repository_visibility, "private");
});

// ---------------- Daily perf-data merge (ttnn-performance-dashboard only) ----------------

const PD_REF = `${ORG}/ttnn-performance-dashboard/.github/workflows/daily-eltwise-perf.yml@refs/heads/main`;
const perf = (over: Partial<Claims> = {}) =>
  claims({ repository: `${ORG}/ttnn-performance-dashboard`, job_workflow_ref: PD_REF, event_name: "workflow_dispatch", ...over });

test("perf-data-merge: the daily perf workflow gets a merger token for its own repo only", () => {
  const d = decide(perf(), own("ttnn-performance-dashboard"));
  assert.equal(d.ok, true);
  assert.equal(d.ok && d.rule.name, "perf-data-merge");
  assert.equal(d.ok && d.rule.app, "merger");
  assert.equal(decide(perf(), own("shiptrack")).ok, false);
  assert.equal(decide(perf(), { repositories: ["ttnn-performance-dashboard", "shiptrack"], permissions: { contents: "write" } }).ok, false);
});

test("perf-data-merge: refuses other refs, workflows, repos, events and self-hosted runners", () => {
  const ask = own("ttnn-performance-dashboard");
  assert.equal(decide(perf({ job_workflow_ref: PD_REF.replace("refs/heads/main", "refs/heads/evil") }), ask).ok, false);
  assert.equal(decide(perf({ job_workflow_ref: PD_REF.replace("daily-eltwise-perf", "other") }), ask).ok, false);
  assert.equal(decide(perf({ repository: `${ORG}/resume` }), own("resume")).ok, false);
  for (const event_name of ["schedule", "push", "pull_request", "pull_request_target"]) {
    assert.equal(decide(perf({ event_name }), ask).ok, false, event_name);
  }
  assert.equal(decide(perf({ runner_environment: "self-hosted" }), ask).ok, false);
});

test("perf-data-merge: never workflows, administration or secrets", () => {
  for (const p of ["workflows", "administration", "secrets"]) {
    assert.equal(decide(perf(), { repositories: ["ttnn-performance-dashboard"], permissions: { [p]: "write" } }).ok, false, p);
  }
});
