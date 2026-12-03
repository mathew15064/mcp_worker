import { MemoryStore, rateLimit } from 'express-rate-limit';

const store = new MemoryStore();

export const personalEnrollmentLimiter = rateLimit({
  store,
  windowMs: 60 * 60 * 1000,
  limit: 5,
  // Account-scoped, not IP-scoped: separate users can share a network.
  keyGenerator: (req) => req.currentUser.id,
  standardHeaders: true,
  legacyHeaders: false,
});

// The gateway runs a single process. Reset only the same account key used by issuance.
export function resetPersonalEnrollmentRateLimit(userId: string) {
  return store.resetKey(userId);
}
