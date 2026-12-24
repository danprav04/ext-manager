import { nowEpochSeconds, type WorkerEnv } from './env';

const DEFAULT_AUDIT_RETENTION_DAYS = 365;
const SECONDS_PER_DAY = 24 * 60 * 60;

export interface CleanupResult {
  purged_sessions: number;
  purged_tool_tokens: number;
  purged_oauth_states: number;
  purged_chrome_policy_oauth_states: number;
  purged_handoffs: number;
  purged_audit_logs: number;
  retention_days: number;
}

function parseRetentionDays(raw: string | undefined): number {
  const parsed = Number.parseInt(raw ?? '', 10);
  if (!Number.isFinite(parsed) || parsed < 1) {
    return DEFAULT_AUDIT_RETENTION_DAYS;
  }
  return parsed;
}

export async function runScheduledCleanup(
  env: WorkerEnv,
  now: number = nowEpochSeconds(),
): Promise<CleanupResult> {
  const retentionDays = parseRetentionDays(env.AUDIT_RETENTION_DAYS);
  const auditCutoff = now - retentionDays * SECONDS_PER_DAY;

  const [sessionsRes, toolTokensRes, statesRes, policyStatesRes, handoffsRes, auditRes] =
    await env.DB.batch([
      env.DB.prepare(`DELETE FROM sessions WHERE expires_at <= ?`).bind(now),
      env.DB.prepare(`DELETE FROM tool_tokens WHERE expires_at <= ?`).bind(now),
      env.DB.prepare(`DELETE FROM oauth_states WHERE expires_at <= ?`).bind(now),
      env.DB.prepare(`DELETE FROM chrome_policy_oauth_states WHERE expires_at <= ?`).bind(now),
      env.DB.prepare(`DELETE FROM auth_handoffs WHERE expires_at <= ?`).bind(now),
      env.DB.prepare(`DELETE FROM audit_logs WHERE created_at < ?`).bind(auditCutoff),
    ]);

  const result: CleanupResult = {
    purged_sessions: sessionsRes?.meta.changes ?? 0,
    purged_tool_tokens: toolTokensRes?.meta.changes ?? 0,
    purged_oauth_states: statesRes?.meta.changes ?? 0,
    purged_chrome_policy_oauth_states: policyStatesRes?.meta.changes ?? 0,
    purged_handoffs: handoffsRes?.meta.changes ?? 0,
    purged_audit_logs: auditRes?.meta.changes ?? 0,
    retention_days: retentionDays,
  };

  console.log(JSON.stringify({ event: 'scheduled.cleanup', ...result }));
  return result;
}
