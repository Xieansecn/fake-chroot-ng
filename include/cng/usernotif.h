/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Sylirre */
/* Optional out-of-process seccomp user_notif supervisor (M10, Linux >= 5.0).
 *
 * Activated explicitly via -N / --user-notif / CNG_USER_NOTIF=1.  Routes
 * high-frequency stateless path and fd-returning syscalls through a detached
 * supervisor process using SECCOMP_RET_USER_NOTIF and NOTIF_ADDFD, while
 * keeping RET_TRAP / SIGSYS as the correctness floor for process lifecycle,
 * execve, IPC, signals, and fallback cases.
 */
#ifndef CNG_USERNOTIF_H
#define CNG_USERNOTIF_H

struct cng_seccomp_notif_sizes;
struct sock_filter;

/* Opt-in flag set by -N / --user-notif or CNG_USER_NOTIF=1. */
extern int cng_g_user_notif;

/* Nonzero while the active process's syscalls are supervised via user_notif. */
extern int cng_g_user_notif_live;

/* Spawn the detached supervisor, install filter `f` (`n` insns) with
 * SECCOMP_FILTER_FLAG_NEW_LISTENER, transfer the listener fd over SCM_RIGHTS,
 * and close the guest-side descriptors. Returns 0 on success or -errno. */
int cng_usernotif_install(struct sock_filter *f, int n);

/* Probe kernel support (GET_NOTIF_SIZES, NEW_LISTENER, SCM_RIGHTS, NOTIF_RECV,
 * ID_VALID, NOTIF_ADDFD|SEND, and openat2 RESOLVE_IN_ROOT) inside a short-lived
 * child so the caller's own state is untouched. Returns 0 or -errno. */
int cng_usernotif_probe(struct cng_seccomp_notif_sizes *sizes,
                        int *openat2_in_root);

/* If user_notif is active, stack a plain RET_TRAP base filter so RET_TRAP
 * overrides RET_USER_NOTIF (e.g. after guest chroot() narrows the view).
 * Implemented in seccomp.c. */
int cng_usernotif_trap_override(void);

#endif /* CNG_USERNOTIF_H */
