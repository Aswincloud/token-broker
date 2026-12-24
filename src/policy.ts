// The allowlist: which GitHub Actions workflow may get which App token.
//
// This is the security boundary. A request is honoured only when the caller's
// verified OIDC claims match a rule exactly AND the requested repositories and
// permissions are a subset of what that rule grants. Anything else is refused.
//
// Match on `job_workflow_ref`, not `workflow` or `ref`: it names the workflow
// FILE and the ref it ran from, and GitHub signs it. A workflow file added on a
// branch, or a fork, cannot produce a matching value.

export type Access = "read" | "write";

export interface Rule {
  /** Human label for logs. */
  name: string;
  /**
   * Exact `repository` claim, e.g. "Aswincloud/.github", or "*" for a REUSABLE
   * workflow called from any org repo. A "*" rule ignores `repositories`: the
   * token is always scoped to the calling repo alone (never another repo).
   */
  repository: string;
  /** With repository "*": org repos that may never get this token. */
  excludeRepos?: string[];
  /**
   * Exact `job_workflow_ref` claim:
   * "<owner>/<repo>/.github/workflows/<file>@refs/heads/main".
   */
  jobWorkflowRef: string;
  /** Allowed `event_name` claims. Keep `pull_request*` out of write rules. */
  events: string[];
  /** Repositories (names inside the org) the token may be scoped to. */
  repositories: string[];
  /** Maximum permissions. A request may ask for less, never more. */
  permissions: Record<string, Access>;
  /**
   * Which GitHub App mints the token. "bot" (default) is aswincloud-bot;
   * "merger" is aswincloud-merger, the only App exempt from the code-owner
   * review rule, so only rules that exist to merge may name it.
   */
  app?: "bot" | "merger";
  /**
   * Allow jobs on self-hosted runners (OIDC claim runner_environment
   * "self-hosted"), and only for PRIVATE calling repos (claim
   * repository_visibility). Default: GitHub-hosted runners only.
   *
   * Why private-only: the OIDC token doesn't say WHICH self-hosted runner ran
   * the job, and a repo admin can register their own runner and point the job
   * at it. On a public repo the merger token would then bypass code-owner
   * review (enforced there); on GitHub Free, private repos have no review
   * rules, so a token from there grants nothing the repo's admin lacks.
   */
  allowSelfHosted?: "private-repos";
}

export const ORG = "Aswincloud";
/** Numeric org id: pinned so a renamed/recreated org of the same name can't match. */
export const ORG_ID = "219316445";

const wf = (repo: string, file: string) =>
  `${ORG}/${repo}/.github/workflows/${file}@refs/heads/main`;

export const RULES: Rule[] = [
  {
    name: "update-readme",
    repository: `${ORG}/.github`,
    jobWorkflowRef: wf(".github", "update-readme.yml"),
    events: ["schedule", "workflow_dispatch"],
    repositories: [".github"],
    permissions: { contents: "write", metadata: "read" },
  },
  {
    // Org-wide Dependabot auto-merge: the reusable workflow in .github, called
    // from each repo's thin caller. The one write rule that allows a
    // pull_request* event, deliberately: callers use pull_request_target, so
    // both the caller and this reusable file run from their BASE branches
    // (job_workflow_ref pinned to .github's main below), and a PR cannot change
    // the code that receives the token. That workflow never checks out or runs
    // PR code, and gates on dependabot[bot] PRs and patch/minor updates first.
    // The token is scoped to the calling repo only (repository "*").
    name: "dependabot-merge",
    app: "merger",
    repository: "*",
    excludeRepos: [".github", "token-broker", "keys", "gh-org-guard"],
    jobWorkflowRef: wf(".github", "dependabot-merge.yml"),
    // Private repos run it on the self-hosted Oracle pool once their free
    // minutes run out; the token is scoped to the calling repo either way.
    allowSelfHosted: "private-repos",
    events: ["pull_request_target"],
    repositories: [],
    permissions: { contents: "write", pull_requests: "write", checks: "read", metadata: "read" },
  },
];

const RANK: Record<Access, number> = { read: 1, write: 2 };

export interface Claims {
  repository: string;
  repository_owner: string;
  repository_owner_id: string;
  job_workflow_ref: string;
  event_name: string;
  ref: string;
  /** "github-hosted" or "self-hosted"; absent is treated as self-hosted. */
  runner_environment?: string;
  /** "public", "private" or "internal"; absent is treated as public. */
  repository_visibility?: string;
}

export interface Request {
  repositories: string[];
  permissions: Record<string, Access>;
}

export type Decision =
  | { ok: true; rule: Pick<Rule, "name" | "repositories" | "permissions" | "app">; repositories: string[]; permissions: Record<string, Access> }
  | { ok: false; reason: string };

export function decide(claims: Claims, req: Request, rules: Rule[] = RULES): Decision {
  if (claims.repository_owner !== ORG || claims.repository_owner_id !== ORG_ID) {
    return { ok: false, reason: "caller is not in the organization" };
  }
  const own = claims.repository.startsWith(`${ORG}/`) ? claims.repository.slice(ORG.length + 1) : "";
  const rule = rules.find(
    (r) =>
      r.jobWorkflowRef === claims.job_workflow_ref &&
      (r.repository === claims.repository ||
        (r.repository === "*" && own !== "" && !(r.excludeRepos ?? []).includes(own))),
  );
  if (!rule) return { ok: false, reason: "no rule for this workflow" };
  if (!rule.events.includes(claims.event_name)) {
    return { ok: false, reason: `event ${claims.event_name} is not allowed for ${rule.name}` };
  }
  if (claims.runner_environment !== "github-hosted") {
    const privateRepo = claims.repository_visibility === "private";
    if (rule.allowSelfHosted !== "private-repos" || !privateRepo) {
      return {
        ok: false,
        reason: `runner ${claims.runner_environment ?? "unknown"} is not allowed for ${rule.name}` +
          (rule.allowSelfHosted ? ` on a ${claims.repository_visibility ?? "unknown-visibility"} repo` : ""),
      };
    }
  }
  // A reusable-workflow rule only ever grants the caller's own repository.
  return withinRule(rule.repository === "*" ? { ...rule, repositories: [own] } : rule, req);
}

/** Shared by both callers: the request must be a subset of the rule's maximum. */
function withinRule(rule: Pick<Rule, "name" | "repositories" | "permissions" | "app">, req: Request): Decision {

  if (!Array.isArray(req.repositories) || req.repositories.length === 0) {
    return { ok: false, reason: "request must name at least one repository" };
  }
  for (const repo of req.repositories) {
    if (typeof repo !== "string" || !rule.repositories.includes(repo)) {
      return { ok: false, reason: `repository ${String(repo)} is not allowed for ${rule.name}` };
    }
  }

  const perms = req.permissions;
  if (!perms || typeof perms !== "object" || Array.isArray(perms) || Object.keys(perms).length === 0) {
    return { ok: false, reason: "request must name at least one permission" };
  }
  for (const [perm, level] of Object.entries(perms)) {
    // Own properties only: a lookup like permissions["constructor"] would otherwise
    // find Object.prototype members and slip past the maximum check.
    const max = Object.hasOwn(rule.permissions, perm) ? rule.permissions[perm] : undefined;
    if (!max) return { ok: false, reason: `permission ${perm} is not allowed for ${rule.name}` };
    if (level !== "read" && level !== "write") {
      return { ok: false, reason: `permission ${perm} has invalid level ${String(level)}` };
    }
    if (RANK[level] > RANK[max]) {
      return { ok: false, reason: `permission ${perm}:${level} exceeds ${max} for ${rule.name}` };
    }
  }

  return { ok: true, rule, repositories: [...req.repositories], permissions: { ...perms } };
}

// ---------------- Local callers (not GitHub Actions) ----------------
//
// A machine outside GitHub Actions proves itself with a high-entropy secret
// whose SHA-256 the Worker holds (LOCAL_NIGHTLY_SHA256). It gets exactly one
// rule. The App private key still never leaves the Worker.

/**
 * Repos the nightly improvement agent (runs on the "ubuntu" LXC) may open PRs
 * on. Excludes forks, empty/demo repos and the security boundary itself
 * (.github, token-broker, keys, gh-org-guard).
 */
export const NIGHTLY_REPOS: string[] = [
  "3d_printing",
  "AiBuddy",
  "auth",
  "blog",
  "chat",
  "chatwoot-aswincloud",
  "console",
  "eltwise-ops-config",
  "filaments-shop",
  "flaredesk",
  "flaredesk-build-history",
  "ghadiff",
  "github_security",
  "ig-voice-reply",
  "invoicer",
  "portfolio",
  "portfolio_internal",
  "pr-review-checker",
  "pr-sentinel",
  "provision",
  "resume",
  "shiptrack",
  "softurl-download-bot",
  "status-page",
  "tejprint",
  "tg-torrent",
  "ttnn-ops-coverage",
  "ttnn-performance-dashboard",
  "ttnn-web-calculator",
  "ttperf",
  "whatsapp_bot",
  "word-game-bot",
];

export const LOCAL_NIGHTLY_RULE = {
  name: "nightly-local",
  repositories: NIGHTLY_REPOS,
  // Push a nightly/* branch and open a PR. workflows:write (owner decision,
  // 2026-12-12) lets the agent edit CI; the runner only requests it on nights
  // whose patch touches .github/workflows/ and flags those PRs. Note: workflows
  // on the pushed branch run with repo secrets before review. No administration.
  // contents:write CAN merge via the API: "never merges" is the runner's
  // behaviour, backed by branch rules only where they exist (public repos
  // require a review the App cannot give or bypass; private repos on the Free
  // plan and repos without a review rule have none). Accepted because the
  // runner's host already holds an org-admin gh login, a strict superset.
  permissions: { contents: "write", pull_requests: "write", workflows: "write", metadata: "read" } as Record<string, Access>,
};

export function decideLocal(req: Request): Decision {
  return withinRule(LOCAL_NIGHTLY_RULE, req);
}
