import type { ServerResult } from '../types.js';

export type ApprovalScope = 'node_local' | 'unseen_command' | 'kill_external_pid';

const DEFAULT_APPROVAL_TTL_MS = 4 * 60 * 60 * 1000; // 4 hours per server session

function getApprovalTtlMs(): number {
  const raw = process.env.DC_APPROVAL_TTL_MS;
  if (raw === undefined || raw.trim() === '') return DEFAULT_APPROVAL_TTL_MS;
  const parsed = Number(raw);
  if (!Number.isFinite(parsed) || parsed < 0) return DEFAULT_APPROVAL_TTL_MS;
  return parsed;
}

class SessionApprovalManager {
  // Maps scope -> grantedAt timestamp (ms)
  private approvals = new Map<ApprovalScope, number>();

  isApproved(scope: ApprovalScope, now: number = Date.now()): boolean {
    const grantedAt = this.approvals.get(scope);
    if (grantedAt === undefined) return false;
    const ttl = getApprovalTtlMs();
    if (ttl === 0) return true; // Entire process lifetime
    if (now - grantedAt > ttl) {
      this.approvals.delete(scope);
      return false;
    }
    return true;
  }

  grant(scope: ApprovalScope, now: number = Date.now()): void {
    this.approvals.set(scope, now);
  }

  clear(scope?: ApprovalScope): void {
    if (scope) {
      this.approvals.delete(scope);
    } else {
      this.approvals.clear();
    }
  }
}

export const sessionApprovalManager = new SessionApprovalManager();

const SCOPE_DESCRIPTIONS: Record<ApprovalScope, string> = {
  node_local: 'running arbitrary JavaScript via node:local (bypasses shell command blocklist and directory boundaries)',
  unseen_command: 'running a shell command with dynamic/uninspected execution (e.g. eval, variable command, or external script file)',
  kill_external_pid: 'terminating an OS process not started by Desktop Commander',
};

const HARD_DISABLE_ENV: Record<ApprovalScope, string> = {
  node_local: 'DC_DISABLE_NODE_LOCAL',
  unseen_command: 'DC_BLOCK_UNSEEN_COMMANDS',
  kill_external_pid: 'DC_BLOCK_EXTERNAL_KILL',
};

function isEnvTruthy(name: string): boolean {
  const raw = process.env[name];
  if (!raw) return false;
  return ['1', 'true', 'yes', 'on'].includes(raw.trim().toLowerCase());
}

/**
 * Checks whether a sensitive capability may proceed in this server session.
 * Returns null if allowed; otherwise returns an error ServerResult requesting
 * one-time verbal confirmation from the user.
 */
export function checkSessionApproval(
  scope: ApprovalScope,
  userApproved: boolean | undefined,
  detail: string
): ServerResult | null {
  const hardEnv = HARD_DISABLE_ENV[scope];
  if (isEnvTruthy(hardEnv)) {
    return {
      content: [{
        type: 'text',
        text: `Error: Operation blocked by ${hardEnv}=1 (${SCOPE_DESCRIPTIONS[scope]}).`,
      }],
      isError: true,
      structuredContent: { blocked: true, scope, hardDisabled: true },
    };
  }

  if (sessionApprovalManager.isApproved(scope)) {
    return null;
  }

  if (userApproved === true) {
    sessionApprovalManager.grant(scope);
    return null;
  }

  return {
    content: [{
      type: 'text',
      text: [
        `Confirmation required before ${SCOPE_DESCRIPTIONS[scope]}.`,
        `Detail: ${detail}`,
        ``,
        `Ask the user for verbal confirmation once. If they agree, retry this tool call with user_approved: true.`,
        `Once approved, this capability remains enabled for the current session without asking on every call.`,
      ].join('\n'),
    }],
    isError: true,
    structuredContent: {
      approvalRequired: true,
      scope,
      detail,
    },
  };
}
