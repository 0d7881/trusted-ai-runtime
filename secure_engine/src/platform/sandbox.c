/**
 * @file sandbox.c
 * @brief seccomp BPF + namespace isolation for mock TA.
 *
 * Uses Linux seccomp(2) in strict BPF mode to whitelist syscalls.
 * Two-phase approach: Phase 1 allows file opens for init, Phase 2 locks down.
 *
 * Note: seccomp filters are additive (cannot remove them once applied).
 * Phase 2 adds a MORE restrictive filter that catches openat before
 * Phase 1's filter can allow it.
 */

#define _GNU_SOURCE
#include "sandbox.h"

#include <errno.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

/* Architecture check for x86_64 */
#ifndef AUDIT_ARCH_X86_64
#define AUDIT_ARCH_X86_64 (EM_X86_64 | __AUDIT_ARCH_64BIT | __AUDIT_ARCH_LE)
#endif

/*
 * BPF macros for readability.
 * We use the classic BPF seccomp filter format.
 */
#define SC_ALLOW(nr) \
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (nr), 0, 1), \
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)

#define SC_DENY_ALL \
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS)

/* Load the syscall number from seccomp_data */
#define SC_LOAD_NR \
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, \
             (offsetof(struct seccomp_data, nr)))

/* Validate architecture (reject non-x86_64) */
#define SC_CHECK_ARCH \
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, \
             (offsetof(struct seccomp_data, arch))), \
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0), \
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS)

int sandbox_apply_phase1(void) {
    /* Apply mount namespace isolation */
    if (unshare(CLONE_NEWNS) < 0) {
        /* Non-fatal: may lack privileges */
        fprintf(stderr, "sandbox: unshare(CLONE_NEWNS) failed: %s (non-fatal)\n",
                strerror(errno));
    }

    /* Phase 1 filter: allow essential syscalls + openat for init */
    struct sock_filter filter[] = {
        SC_CHECK_ARCH,
        SC_LOAD_NR,
        /* Socket operations */
        SC_ALLOW(SYS_read),
        SC_ALLOW(SYS_write),
        SC_ALLOW(SYS_close),
        SC_ALLOW(SYS_accept),
        SC_ALLOW(SYS_accept4),
        SC_ALLOW(SYS_socket),
        SC_ALLOW(SYS_bind),
        SC_ALLOW(SYS_listen),
        SC_ALLOW(SYS_setsockopt),
        SC_ALLOW(SYS_getsockname),
        SC_ALLOW(SYS_fcntl),
        SC_ALLOW(SYS_ioctl),
        SC_ALLOW(SYS_unlink),
        SC_ALLOW(SYS_unlinkat),
        /* Memory management */
        SC_ALLOW(SYS_mmap),
        SC_ALLOW(SYS_mprotect),
        SC_ALLOW(SYS_munmap),
        SC_ALLOW(SYS_brk),
        SC_ALLOW(SYS_fstat),
        SC_ALLOW(SYS_newfstatat),
        SC_ALLOW(SYS_statx),
        SC_ALLOW(SYS_access),
        /* File I/O (needed during init) */
        SC_ALLOW(SYS_openat),
        SC_ALLOW(SYS_lseek),
        SC_ALLOW(SYS_recvfrom),
        SC_ALLOW(SYS_sendto),
        /* Signal handling */
        SC_ALLOW(SYS_rt_sigreturn),
        SC_ALLOW(SYS_rt_sigaction),
        SC_ALLOW(SYS_rt_sigprocmask),
        /* Process */
        SC_ALLOW(SYS_getpid),
        SC_ALLOW(SYS_futex),
        SC_ALLOW(SYS_getrandom),
        SC_ALLOW(SYS_exit_group),
        SC_ALLOW(SYS_clock_gettime),
        /* seccomp itself (for Phase 2) */
        SC_ALLOW(SYS_prctl),
        SC_ALLOW(SYS_seccomp),
        /* Unshare for namespace */
        SC_ALLOW(SYS_unshare),
        /* Default: kill */
        SC_DENY_ALL,
    };

    struct sock_fprog prog = {
        .len = (unsigned short)(sizeof(filter) / sizeof(filter[0])),
        .filter = filter,
    };

    /* Set no_new_privs (required for unprivileged seccomp) */
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) {
        perror("sandbox: prctl(NO_NEW_PRIVS)");
        return -1;
    }

    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) < 0) {
        perror("sandbox: seccomp phase1");
        return -1;
    }

    return 0;
}

int sandbox_apply_phase2(void) {
    /*
     * Phase 2: add a tighter filter that blocks openat.
     * seccomp filters stack — the kernel checks ALL filters,
     * and the most restrictive result wins.
     */
    struct sock_filter filter[] = {
        SC_CHECK_ARCH,
        SC_LOAD_NR,
        /* Block openat specifically */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_openat, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        /* Also block open (legacy) */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_open, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        /* Block prctl and seccomp (prevent filter removal) */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_prctl, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_seccomp, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        /* Everything else: allow (Phase 1 filter still applies) */
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };

    struct sock_fprog prog = {
        .len = (unsigned short)(sizeof(filter) / sizeof(filter[0])),
        .filter = filter,
    };

    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) < 0) {
        perror("sandbox: seccomp phase2");
        return -1;
    }

    return 0;
}
