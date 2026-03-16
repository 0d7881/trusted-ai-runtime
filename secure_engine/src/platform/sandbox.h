/**
 * @file sandbox.h
 * @brief seccomp BPF syscall filter + mount namespace isolation.
 *
 * Provides process-level hardening for the runtime simulator:
 *   - seccomp: whitelist only necessary syscalls
 *   - mount namespace: isolate filesystem view
 *
 * Two-phase design:
 *   Phase 1 (init): allows openat for config loading
 *   Phase 2 (locked): removes openat — TA cannot open new files
 */

#ifndef TAGW_SANDBOX_H
#define TAGW_SANDBOX_H

/**
 * Apply Phase 1 sandbox: mount namespace + basic seccomp filter
 * that allows openat (needed during initialization).
 *
 * @return 0 on success, -1 on error.
 */
int sandbox_apply_phase1(void);

/**
 * Apply Phase 2 sandbox: tighten seccomp to remove openat.
 * Must be called after all files are opened.
 *
 * @return 0 on success, -1 on error.
 */
int sandbox_apply_phase2(void);

#endif /* TAGW_SANDBOX_H */
