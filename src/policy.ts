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
  /** Exact `repository` claim, e.g. "Aswincloud/.github". */
  repository: string;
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
    // shiptrack's Dependabot auto-merge. The one write rule that allows a
    // pull_request* event, deliberately: pull_request_target runs the workflow
    // file from the BASE branch (job_workflow_ref is pinned to main below), so
    // a PR cannot change the code that receives this token, and that workflow
    // never checks out or runs PR code. It gates on the PR author being
    // dependabot[bot] and on patch/minor updates before asking for a token.
    name: "dependabot-merge",
    app: "merger",
    repository: `${ORG}/shiptrack`,
    jobWorkflowRef: `${ORG}/shiptrack/.github/workflows/dependabot-automerge.yml@refs/heads/main`,
    events: ["pull_request_target"],
    repositories: ["shiptrack"],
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
  const rule = rules.find(
    (r) => r.repository === claims.repository && r.jobWorkflowRef === claims.job_workflow_ref,
  );
  if (!rule) return { ok: false, reason: "no rule for this workflow" };
  if (!rule.events.includes(claims.event_name)) {
    return { ok: false, reason: `event ${claims.event_name} is not allowed for ${rule.name}` };
  }
  return withinRule(rule, req);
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
  // Push a nightly/* branch and open a PR. No workflows/administration.
  // contents:write CAN merge via the API: "never merges" is the runner's
  // behaviour, backed by branch rules only where they exist (public repos
  // require a review the App cannot give or bypass; private repos on the Free
  // plan and repos without a review rule have none). Accepted because the
  // runner's host already holds an org-admin gh login, a strict superset.
  permissions: { contents: "write", pull_requests: "write", metadata: "read" } as Record<string, Access>,
};

export function decideLocal(req: Request): Decision {
  return withinRule(LOCAL_NIGHTLY_RULE, req);
}
