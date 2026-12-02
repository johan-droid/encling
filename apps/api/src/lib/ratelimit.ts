import type { RateLimit } from "../types";

export async function checkRateLimit(
  limiter: RateLimit | undefined,
  key: string
): Promise<boolean> {
  if (!limiter) {
    // Allow when binding is not configured (e.g., local unit tests).
    return true;
  }
  const { success } = await limiter.limit({ key });
  return success;
}
