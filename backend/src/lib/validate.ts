import { zValidator } from '@hono/zod-validator';
import type { ValidationTargets } from 'hono';
import type { ZodType } from 'zod';
import { apiError } from './errors';
import type { AppEnv } from '../env';
import type { Context } from 'hono';

function formatZodIssues(issues: readonly { path: PropertyKey[]; message: string }[]): string {
  if (issues.length === 0) return 'Validation failed';
  return issues
    .slice(0, 5)
    .map((issue) => {
      const path = issue.path.length > 0 ? `${issue.path.map(String).join('.')}: ` : '';
      return `${path}${issue.message}`;
    })
    .join('; ');
}

export function validate<Target extends keyof ValidationTargets, Schema extends ZodType>(
  target: Target,
  schema: Schema,
) {
  return zValidator(target, schema, (result, c) => {
    if (!result.success) {
      return apiError(
        c as unknown as Context<AppEnv>,
        400,
        'VALIDATION_FAILED',
        formatZodIssues(result.error.issues),
      );
    }
    return undefined;
  });
}
