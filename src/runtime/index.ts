/**
 * Runtime protection module
 * 
 * Provides real-time command interception and validation.
 */

export { RuntimeGuard, createDefaultGuard } from './guard.js';
export type { GuardConfig, BlockedCommand } from './guard.js';
