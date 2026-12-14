/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Sylirre */
/* Build and install the seccomp-BPF filter.
 *
 * Logic: if arch != AArch64 -> KILL; else if the syscall's instruction pointer
 * is inside our gate [__cng_gate_start, __cng_gate_end) -> ALLOW (this is how
 * the SIGSYS handler re-issues translated syscalls without re-trapping); else
 * if the syscall is one of the path-bearing set -> TRAP (SIGSYS); else ALLOW.
 */
#include "cng/broker.h"
#include "cng/l2s.h"
#include "cng/monitor.h"
#include "cng/procfs.h"
#include "cng/procreg.h"
#include "cng/ptrace.h"
#include "cng/rewrite.h"
#include "cng/rt.h"
#include "cng/seccomp.h"
#include "cng/syscall.h"
#include "cng/tty.h"
#include "cng/uapi.h"
#include "cng/usernotif.h"

/* Must match the set handled in dispatch.c. */
static const int path_syscalls[] = {
    __NR_openat,     __NR_openat2,  __NR_newfstatat, __NR_statx,
    __NR_faccessat,  __NR_faccessat2, __NR_readlinkat, __NR_mkdirat,
    __NR_mknodat,    __NR_unlinkat, __NR_fchownat,  __NR_fchmodat,
    __NR_utimensat,  __NR_symlinkat, __NR_linkat,   __NR_renameat,
    __NR_renameat2,  __NR_truncate, __NR_statfs,    __NR_chdir,
    __NR_fchdir,     __NR_getcwd,   __NR_chroot,
    /* signal control: keep SIGSYS unblocked / our handler in place */
    __NR_rt_sigprocmask, __NR_rt_sigaction,
    __NR_execve,     __NR_execveat, __NR_name_to_handle_at,
    /* Extended attributes. Eight path-bearing forms, all with the path in a0
     * and no dirfd; the f* variants act on an fd and need no translation. The
     * getters leak host state and answer existence questions about it; the
     * setters and removers *write* the host filesystem. */
    __NR_setxattr,    __NR_lsetxattr,    __NR_getxattr,    __NR_lgetxattr,
    __NR_listxattr,   __NR_llistxattr,   __NR_removexattr, __NR_lremovexattr,
    /* ...and the dirfd-relative forms (6.13), which fold the l- and f- prefixes
     * into an at_flags word: the same four questions, asked of (dirfd, path).
     * file_getattr/file_setattr (6.17) are the FS_IOC_FS[GS]ETXATTR ioctl pair
     * asked by path, with the same flags word. These six were the newest
     * path-bearing syscalls in the table and were in no table here at all:
     * the build's headers ended before them, and the guest reached the host
     * with the name it spelled. */
    __NR_setxattrat,  __NR_getxattrat,   __NR_listxattrat, __NR_removexattrat,
    __NR_file_getattr, __NR_file_setattr,
    /* inotify_add_watch: the last path-bearing syscall with no dirfd form, and
     * the only one whose a0 is not one. Left native it armed the watch on the
     * HOST's copy of the name while the rootfs's own answered ENOENT — the
     * whole containment inverted, for every file-watching runtime there is. */
    __NR_inotify_add_watch,
    /* AF_UNIX addresses. A pathname socket carries a filesystem path in
     * sun_path, so it needs the same containment as any other path: without
     * these a guest bind("/run/foo.sock") created the inode on the HOST and
     * connect() reached host daemons. The readback calls are here to strip the
     * rootfs prefix back off, so the guest never sees where its rootfs lives. */
    __NR_bind,        __NR_connect,      __NR_sendto,      __NR_sendmsg,
    __NR_getsockname, __NR_getpeername,  __NR_accept,      __NR_accept4,
    __NR_recvfrom,    __NR_recvmsg,
    /* The array forms carry one address per message. Left native, a pathname
     * sun_path passed through sendmmsg went untranslated and one returned by
     * recvmmsg went unstripped — the same hole, one loop further in. */
    __NR_sendmmsg,    __NR_recvmmsg,
    /* fchmodat2 (6.6+) is what glibc >= 2.39 reaches for first, and the only
     * way to chmod a symlink itself. Translated rather than refused, so the
     * guest keeps the capability. */
    __NR_fchmodat2,
    /* socket(): substitutes an emulated NETLINK_ROUTE socket where the host
     * denies app domains rtnetlink (netlink.c). Everything else runs native. */
    __NR_socket,
    /* The waits that install a signal mask of their own for their duration,
     * and the signalfd that reads from one: a guest sigset can name SIGSYS,
     * and a thread parked with it blocked is one an emulated execve's
     * de_thread could not reach. SIGSYS is taken out of the copy the kernel
     * is handed (dispatch.c; the SIGSYS tier runs the wait from guest context,
     * sigsys.c). These three always carry a set; ppoll, pselect6 and
     * epoll_pwait[2] may not, and are trapped below only when they do — a
     * plain poll() or epoll_wait() never pays for this. */
    __NR_rt_sigsuspend, __NR_rt_sigtimedwait, __NR_signalfd4,
    /* POSIX timers: not a path syscall, but one whose result the emulated
     * execve has to undo. A real exec deletes every timer with the address
     * space; ours keeps the address space, and nothing enumerates a process's
     * timers, so the id has to be caught as it is handed out (dispatch.c). */
    __NR_timer_create, __NR_timer_delete,
    /* rseq: likewise. A real exec drops the thread's registration; ours has to
     * unregister it, which takes the exact area, length and signature the
     * guest gave — recorded as it registers (dispatch.c), or the kernel goes
     * on writing cpu ids into a TCB the next program no longer has. */
    __NR_rseq,
    /* uname: the host's release describes the device, not the rootfs, and on
     * Android carries vendor suffixes that identify it. Faked to a fixed
     * identity that /proc/version repeats verbatim (procfs.c). */
    __NR_uname,
    /* ptrace: emulated in full (ptrace.c). It has to be trapped from the start
     * — PTRACE_TRACEME is the first ptrace call in a session and the tracer has
     * made none at all yet — but nothing else pays for it: no ordinary program
     * calls ptrace, and everything the emulation additionally needs (wait4,
     * kill, the tracee's whole syscall stream) is trapped by a second filter
     * stacked on demand, only on the tasks that trace or are traced. */
    __NR_ptrace,
    /* pidfd_getfd: a descriptor copied out of another process's table, which
     * may name a directory the guest has no name for — the one kind of
     * descriptor that must never be in its table (cng_fd_admit). Judged after
     * the import, in the dispatcher. */
    __NR_pidfd_getfd,
};

#define NPATH ((int)(sizeof(path_syscalls) / sizeof(path_syscalls[0])))

/* Credential syscalls: trapped only when --fake-id credential faking is active
 * (see cng_g_fake_id), so we don't slow down getuid/etc otherwise. Must match
 * the set emulated in cred.c / dispatch.c. */
static const int id_syscalls[] = {
    __NR_getuid,    __NR_geteuid,   __NR_getgid,    __NR_getegid,
    __NR_getresuid, __NR_getresgid, __NR_getgroups, __NR_setuid,
    __NR_setgid,    __NR_setresuid, __NR_setresgid, __NR_setreuid,
    __NR_setregid,  __NR_setgroups, __NR_setfsuid,  __NR_setfsgid,
    /* fchown/fchmod act on an fd, so there is no path to translate — they are
     * here for the fake-root fail-soft: the guest believes it is root, and a
     * real chown/chmod it is not allowed to perform must not surface as EPERM
     * (apk chowns every extracted file). */
    __NR_fchown,    __NR_fchmod,    __NR_capget,    __NR_capset,
    /* SO_PEERCRED reports the real invoking uid, and ps/tmux/polkit-style peer
     * checks compare it against getuid() — which under --fake-id is the fake id.
     * A guest daemon would reject its own client on the mismatch. SO_PEERGROUPS
     * reports the host's groups, likewise. */
    __NR_getsockopt,
};
#define NID ((int)(sizeof(id_syscalls) / sizeof(id_syscalls[0])))

/* System V IPC: always trapped, always emulated (shm.c, sysvipc.c). Android
 * denies the whole family, and trapping them everywhere keeps one guest
 * namespace whatever the host would have allowed — the same choice arm64chroot
 * makes, and the reason a guest cannot reach a host semaphore or have its
 * queues turn up in the host's `ipcs`. */
static const int ipc_syscalls[] = {
    __NR_shmget,      __NR_shmat,       __NR_shmdt,       __NR_shmctl,
    __NR_semget,      __NR_semop,       __NR_semctl,      __NR_semtimedop,
    __NR_msgget,      __NR_msgsnd,      __NR_msgrcv,      __NR_msgctl,
};
#define NIPC ((int)(sizeof(ipc_syscalls) / sizeof(ipc_syscalls[0])))

/* The designed-ENOSYS set — arm64chroot's `quiet_enosys`, and the one piece of
 * policy chroot-ng needs that is not translation. These are syscalls a guest
 * probes and falls back from, which we must refuse rather than let through:
 * every one of them reaches the filesystem by a route the path traps cannot see,
 * so allowing it would silently bypass the rootfs.
 *
 * io_uring is the whole reason this list exists. Its operations are submitted by
 * writing SQEs into a shared ring, not by a syscall per operation, so
 * IORING_OP_OPENAT / STATX / RENAMEAT / UNLINKAT / LINKAT / MKDIRAT never
 * execute an `svc` and can never be trapped or translated. A guest linked
 * against liburing would address the host filesystem directly. There is nothing
 * to intercept, so the ring must not be created at all; liburing and every
 * runtime that uses it (recent Node, Tokio, fio) has a documented non-ring
 * fallback for exactly this answer.
 *
 * Answered with SECCOMP_RET_ERRNO, so the kernel refuses them itself — no
 * signal, no handler, and it holds even where nested SIGSYS delivery does not.
 * cng_denied_syscall() covers the -R trampoline tier, which has no filter. */
static const int enosys_syscalls[] = {
    __NR_io_uring_setup,
    __NR_io_uring_enter,
    __NR_io_uring_register,
    /* clone3. Its flags live in a `struct clone_args` behind args[0], so BPF —
     * which can only read scalars out of seccomp_data — cannot tell a thread
     * from a vfork here, and the CLONE_VFORK conversion below is exactly what
     * keeps an emulated execve from loading the new program over its parent.
     * glibc >= 2.34 reaches clone3 first from posix_spawn and pthread_create and
     * falls back to clone on ENOSYS, which we do handle, so refusing it puts
     * every spawn back on the path that has the conversion. Cheaper and far more
     * predictable than reimplementing that delicate child-stack handling for a
     * second entry point; it is also what the oracle does.
     *
     * We never issue clone3 ourselves (sys_fork uses __NR_clone), so refusing it
     * ahead of the gate allowlist costs nothing. */
    __NR_clone3,
    /* The mount family. Each takes one or two paths, and none of them was
     * trapped or refused, so the guest's own untranslated spelling went to the
     * host kernel to be judged. In the target environment that judgement is
     * EPERM and nothing happens — but it is EPERM for the wrong reason, and on
     * a host where chroot-ng does hold the privilege (running as root, or an
     * identity rootfs) the path would have been acted on where it named.
     *
     * Refusing rather than translating, because a mount is not something this
     * design can carry out even in principle: the path layer would not know
     * about the new mount, and the synthesized /proc/self/mounts — which is
     * what the guest reads back — is built from the rootfs and its binds. A
     * mount that succeeded would be invisible to everything that had to see
     * it. ENOSYS says so; EPERM implies it might have worked with privilege.
     * `mount --bind` inside a guest is what -b exists for. */
    __NR_mount,
    __NR_umount2,
    __NR_pivot_root,
    __NR_mount_setattr,
    /* Process accounting names a file by path and is the same story — the last
     * path-bearing syscall in the table that was neither trapped nor refused.
     * It is also the one that cannot be translated even in principle: what it
     * turns on is a machine-wide kernel setting with one file behind it, not
     * something a rootfs can hold a private copy of, so re-rooting the name
     * would merely put the *host's* accounting records inside the guest. */
    __NR_acct,
    /* Quotas and swap name a block device by path and are the same story. */
    __NR_quotactl,
    __NR_quotactl_fd,
    __NR_swapon,
    __NR_swapoff,
    /* Path-bearing syscalls we do not model. Each takes a path or names a mount
     * and would otherwise reach the host filesystem untranslated; all are
     * privileged in practice, so an unprivileged guest saw EPERM rather than an
     * escape — but ENOSYS is the honest answer and the oracle's. */
    __NR_open_tree, /* unprivileged without OPEN_TREE_CLONE: a path->fd lookup */
    __NR_open_tree_attr, /* open_tree with a mount_attr applied (6.15) */
    __NR_move_mount,
    __NR_fsopen,
    __NR_fsconfig,
    __NR_fsmount,
    __NR_fspick,
    __NR_open_by_handle_at, /* name_to_handle_at is trapped; keep the pair even */
    __NR_fanotify_mark,
    /* statmount/listmount would hand the guest the HOST mount tree, defeating
     * the synthesized /proc/self/mounts entirely. */
    __NR_statmount,
    __NR_listmount,
    /* seccomp(2). A guest filter is layered on top of ours by the kernel and
     * applies to every thread it is installed on — including the syscalls the
     * SIGSYS handler re-issues through the gate, which the guest's filter knows
     * nothing about. A guest that refuses openat, or kills on an unlisted
     * syscall, would therefore take the monitor down with it. There is no way to
     * honor a second filter here, so the capability is refused rather than
     * half-granted; the prctl spelling is answered in the dispatcher (it shares
     * its syscall number with ops we must keep working). We never issue
     * seccomp(2) ourselves — the filter goes in via prctl — so refusing it ahead
     * of the gate allowlist costs nothing. */
    __NR_seccomp,
    /* POSIX message queues — the same escape as the System V family's, in the
     * one namespace the emulation cannot take over. An mq name is not a
     * filesystem path: it names an entry in the per-IPC-namespace mqueue mount,
     * which an unprivileged process cannot be given one of, so there is nothing
     * for the path traps to translate and nothing the rootfs prefix can scope.
     * Left native, a guest mq_open("/x") created the queue in the HOST's
     * namespace, where it is visible to every process on the machine (and to
     * `ls /dev/mqueue`) and charged against the host's RLIMIT_MSGQUEUE. Android
     * denies all six outright — they predate the app allow-list and Bionic never
     * issues them — so refusing is also what the guest already sees there, and it
     * is the oracle's answer (arm64chroot has no handler at all). The
     * descriptor-taking four are listed with the two name-taking ones: without a
     * queue there is nothing to send on, and a bare mq_getsetattr on some other
     * fd must not half-work. */
    __NR_mq_open,
    __NR_mq_unlink,
    __NR_mq_timedsend,
    __NR_mq_timedreceive,
    __NR_mq_notify,
    __NR_mq_getsetattr,
};
#define NENOSYS ((int)(sizeof(enosys_syscalls) / sizeof(enosys_syscalls[0])))

/* The same set as a bitset, for the -R tier: there every rewritten site calls
 * into the dispatcher and asks this before anything else, so a walk of the
 * list above was paid on every syscall of the process. Built from the list on
 * first use rather than at some init point, because the self-tests reach the
 * dispatcher without the monitor installed. Two threads may build it at once;
 * each stores the same complete words, then releases the flag, so a reader
 * that sees the flag sees every bit. */
#define DENIED_WORDS 8 /* 512 numbers: the table ends at 469 (cng/unistd.h) */
static u64 g_denied[DENIED_WORDS];
static int g_denied_built;

static void denied_build(void) {
    u64 set[DENIED_WORDS] = {0};
    for (int i = 0; i < NENOSYS; i++) {
        unsigned nr = (unsigned)enosys_syscalls[i];
        if (nr < DENIED_WORDS * 64)
            set[nr >> 6] |= 1ULL << (nr & 63);
    }
    for (int i = 0; i < DENIED_WORDS; i++)
        __atomic_store_n(&g_denied[i], set[i], __ATOMIC_RELAXED);
    __atomic_store_n(&g_denied_built, 1, __ATOMIC_RELEASE);
}

int cng_denied_syscall(long nr) {
    if ((unsigned long)nr >= DENIED_WORDS * 64) {
        /* Beyond the bitset (no number is today): the list itself is the
         * policy, so it is still the answer rather than a silent "allowed". */
        for (int i = 0; i < NENOSYS; i++)
            if (nr == enosys_syscalls[i])
                return 1;
        return 0;
    }
    if (!__atomic_load_n(&g_denied_built, __ATOMIC_ACQUIRE))
        denied_build();
    return (int)((__atomic_load_n(&g_denied[nr >> 6], __ATOMIC_RELAXED) >>
                  (nr & 63)) &
                 1);
}

/* The descriptor-keyed side of a :ro bind (dispatch.c, fd_ro). A read-only
 * mount refuses these as it refuses the path forms — mnt_want_write_file() is
 * the same test — and a descriptor on a file under a :ro bind is what its
 * read-only open hands out. Trapped only with a :ro bind in the view, since
 * that is the only thing the trap is for; the fd xattr setters were left
 * native on the grounds that they "need no translation", which is true and
 * was not the question. fchmod and fchown are also in the credential set,
 * and are listed once whichever applies. */
static const int ro_fd_syscalls[] = {
    __NR_fchmod, __NR_fchown, __NR_fsetxattr, __NR_fremovexattr,
};
#define NROFD ((int)(sizeof(ro_fd_syscalls) / sizeof(ro_fd_syscalls[0])))

/* ...and the ioctl requests that take write access on the mount without the
 * descriptor being open for writing: the generic flag, fsxattr, version,
 * encryption-policy and verity setters, and the ext4, btrfs and f2fs private
 * requests an owner may issue on a read-only descriptor (a snapshot into a
 * directory, a subvolume's flags, a pin, a migration). Each is one JEQ in
 * the ioctl block below; the SIOCxIF band test stays in front of them.
 * FIDEDUPERANGE is trapped with them and answered per destination. The
 * codes are in uapi.h, and the dispatcher's own list is this one. */
const unsigned cng_ioctl_mnt_write[] = {
    CNG_FS_IOC_SETFLAGS,
    CNG_FS_IOC_FSSETXATTR,
    CNG_FS_IOC_SETVERSION,
    CNG_FS_IOC_SET_ENCRYPTION_POLICY,
    CNG_FS_IOC_ENABLE_VERITY,
    CNG_EXT4_IOC_MIGRATE,
    CNG_EXT4_IOC_ALLOC_DA_BLKS,
    CNG_BTRFS_IOC_SNAP_CREATE,
    CNG_BTRFS_IOC_SNAP_CREATE_V2,
    CNG_BTRFS_IOC_SUBVOL_CREATE,
    CNG_BTRFS_IOC_SUBVOL_CREATE_V2,
    CNG_BTRFS_IOC_SNAP_DESTROY,
    CNG_BTRFS_IOC_SNAP_DESTROY_V2,
    CNG_BTRFS_IOC_DEFRAG,
    CNG_BTRFS_IOC_DEFRAG_RANGE,
    CNG_BTRFS_IOC_SUBVOL_SETFLAGS,
    CNG_BTRFS_IOC_SET_RECEIVED_SUBVOL,
    CNG_F2FS_IOC_SET_PIN_FILE,
    CNG_FIDEDUPERANGE,
};
const int cng_ioctl_mnt_write_n =
    (int)(sizeof cng_ioctl_mnt_write / sizeof cng_ioctl_mnt_write[0]);

/* Is any bind in the view read-only? Decided at build time, which is final:
 * binds are fixed at startup, and an emulated chroot only drops them. */
static int view_has_ro(void) {
    if (!cng_g_fs)
        return 0;
    for (int i = 0; i < cng_g_fs->nbinds; i++)
        if (cng_g_fs->binds[i].ro)
            return 1;
    return 0;
}

/* Action classes for the interval-coalesced NR binary decision tree.
 * Smaller values win on duplicate syscall numbers (ENOSYS > TRAP > ARG). */
enum {
    ACT_ENOSYS = 0,
    ACT_USER_NOTIF,
    ACT_TRAP,
    ACT_ARG_EPOLL_PWAIT,
    ACT_ARG_IOCTL,
    ACT_ARG_READ,
    ACT_ARG_PSELECT6,
    ACT_ARG_PPOLL,
    ACT_ARG_PRCTL,
    ACT_ARG_MREMAP,
    ACT_ARG_CLONE,
    ACT_ARG_MMAP,
    ACT_ARG_MPROTECT,
    ACT_ALLOW,
    ACT_TAIL_TRAP,
    ACT_COUNT
};

struct nr_range {
    uint32_t lo;
    uint32_t hi;
    uint8_t act;
};

struct bpf_fixup {
    int pc;
    uint8_t is_jt;
    uint8_t act;
};

#define MAX_NR_ENTRIES (NENOSYS + NPATH + NIPC + NID + NROFD + 32)
#define MAX_BPF_FIXUPS 512

static int g_force_trap;

static int collect_nr_ranges(struct nr_range *out, int cap, int has_ro) {
    struct nr_range raw[MAX_NR_ENTRIES];
    int m = 0;

    for (int i = 0; i < NENOSYS && m < MAX_NR_ENTRIES; i++) {
        uint32_t nr = (uint32_t)enosys_syscalls[i];
        raw[m++] = (struct nr_range){nr, nr, ACT_ENOSYS};
    }

    if (cng_g_user_notif && !g_force_trap) {
        static const int un_always[] = {
            __NR_uname, __NR_mkdirat, __NR_symlinkat, __NR_statfs,
        };
        for (unsigned i = 0;
             i < sizeof un_always / sizeof un_always[0] && m < MAX_NR_ENTRIES;
             i++) {
            uint32_t nr = (uint32_t)un_always[i];
            raw[m++] = (struct nr_range){nr, nr, ACT_USER_NOTIF};
        }
        if (!cng_g_l2s) {
            static const int un_nol2s[] = {
                __NR_openat,   __NR_newfstatat, __NR_statx,
                __NR_unlinkat, __NR_renameat,   __NR_renameat2,
            };
            for (unsigned i = 0;
                 i < sizeof un_nol2s / sizeof un_nol2s[0] && m < MAX_NR_ENTRIES;
                 i++) {
                uint32_t nr = (uint32_t)un_nol2s[i];
                raw[m++] = (struct nr_range){nr, nr, ACT_USER_NOTIF};
            }
        }
        if (!cng_g_fake_id) {
            static const int un_nofakeid[] = {
                __NR_faccessat, __NR_faccessat2,
            };
            for (unsigned i = 0; i < sizeof un_nofakeid / sizeof un_nofakeid[0] &&
                                 m < MAX_NR_ENTRIES;
                 i++) {
                uint32_t nr = (uint32_t)un_nofakeid[i];
                raw[m++] = (struct nr_range){nr, nr, ACT_USER_NOTIF};
            }
        }
    }

    int trap_nr[NPATH + NIPC + NID + NROFD + 16];
    int nt = 0;
    for (int i = 0; i < NPATH; i++)
        trap_nr[nt++] = path_syscalls[i];
    for (int i = 0; i < NIPC; i++)
        trap_nr[nt++] = ipc_syscalls[i];
    if (cng_g_fake_id) {
        for (int i = 0; i < NID; i++)
            trap_nr[nt++] = id_syscalls[i];
    } else if (cng_g_setid_deny) {
        for (int i = 0; i < cng_setid_deny_n; i++)
            trap_nr[nt++] = cng_setid_deny_nrs[i];
    }
    if (has_ro) {
        for (int i = 0; i < NROFD; i++)
            trap_nr[nt++] = ro_fd_syscalls[i];
    }
    /* fstat / fstatfs: see comments in original cng_build_seccomp. */
    if (cng_g_l2s || cng_g_fake_id || !cng_g_no_proc)
        trap_nr[nt++] = __NR_fstat;
    if (!cng_g_no_proc)
        trap_nr[nt++] = __NR_fstatfs;
    /* Hidden-process view by pid: process_vm_* and pidfd_open. */
    if (!cng_g_no_proc) {
        trap_nr[nt++] = __NR_process_vm_readv;
        trap_nr[nt++] = __NR_process_vm_writev;
        trap_nr[nt++] = __NR_pidfd_open;
    }
    /* Signal family by pid when a process registry is active. */
    if (!cng_g_no_proc && cng_g_procreg_backing != CNG_PROCREG_B_NONE) {
        trap_nr[nt++] = __NR_kill;
        trap_nr[nt++] = __NR_tkill;
        trap_nr[nt++] = __NR_tgkill;
        trap_nr[nt++] = __NR_rt_sigqueueinfo;
        trap_nr[nt++] = __NR_rt_tgsigqueueinfo;
    }
    /* getdents64: hides l2s, filters /proc, splices -b and /dev nodes. */
    if (cng_g_l2s || !cng_g_no_proc || !cng_g_no_dev ||
        (cng_g_fs && cng_g_fs->nbinds > 0))
        trap_nr[nt++] = __NR_getdents64;

    for (int i = 0; i < nt && m < MAX_NR_ENTRIES; i++) {
        uint32_t nr = (uint32_t)trap_nr[i];
        raw[m++] = (struct nr_range){nr, nr, ACT_TRAP};
    }

    static const struct {
        int nr;
        uint8_t act;
    } arg_entries[] = {
        {__NR_epoll_pwait, ACT_ARG_EPOLL_PWAIT},
        {__NR_epoll_pwait2, ACT_ARG_EPOLL_PWAIT},
        {__NR_ioctl, ACT_ARG_IOCTL},
        {__NR_pselect6, ACT_ARG_PSELECT6},
        {__NR_ppoll, ACT_ARG_PPOLL},
        {__NR_prctl, ACT_ARG_PRCTL},
        {__NR_mremap, ACT_ARG_MREMAP},
        {__NR_clone, ACT_ARG_CLONE},
        {__NR_mmap, ACT_ARG_MMAP},
        {__NR_mprotect, ACT_ARG_MPROTECT},
    };
    for (unsigned i = 0; i < sizeof arg_entries / sizeof arg_entries[0] &&
                         m < MAX_NR_ENTRIES;
         i++) {
        uint32_t nr = (uint32_t)arg_entries[i].nr;
        raw[m++] = (struct nr_range){nr, nr, arg_entries[i].act};
    }
    if (cng_g_synth_fd_base > 0) {
        static const int read_family[] = {
            __NR_read, __NR_pread64, __NR_readv, __NR_preadv, __NR_preadv2,
        };
        for (unsigned i = 0; i < sizeof read_family / sizeof read_family[0] &&
                             m < MAX_NR_ENTRIES;
             i++) {
            uint32_t nr = (uint32_t)read_family[i];
            raw[m++] = (struct nr_range){nr, nr, ACT_ARG_READ};
        }
    }

    /* Insertion sort by lo ascending, then act ascending (highest priority). */
    for (int i = 1; i < m; i++) {
        struct nr_range key = raw[i];
        int j = i - 1;
        while (j >= 0 &&
               (raw[j].lo > key.lo ||
                (raw[j].lo == key.lo && raw[j].act > key.act))) {
            raw[j + 1] = raw[j];
            j--;
        }
        raw[j + 1] = key;
    }

    /* Deduplicate and coalesce contiguous intervals with the same action. */
    int nranges = 0;
    for (int i = 0; i < m; i++) {
        if (nranges > 0 && raw[i].lo == out[nranges - 1].hi)
            continue; /* duplicate nr: earlier entry had higher priority */
        if (nranges > 0 && out[nranges - 1].hi + 1 == raw[i].lo &&
            out[nranges - 1].act == raw[i].act) {
            out[nranges - 1].hi = raw[i].hi;
            continue;
        }
        if (nranges >= cap)
            return -1;
        out[nranges++] = raw[i];
    }
    return nranges;
}

static int tree_size(const struct nr_range *r, int lo, int hi) {
    if (lo == hi)
        return r[lo].lo == r[lo].hi ? 1 : 2;
    int mid = lo + (hi - lo + 1) / 2;
    return 1 + tree_size(r, lo, mid - 1) + tree_size(r, mid, hi);
}

static int emit_tree(struct sock_filter *f, int *n, int cap,
                     const struct nr_range *r, int lo, int hi,
                     struct bpf_fixup *fix, int *nfix) {
    if (lo == hi) {
        if (r[lo].lo == r[lo].hi) {
            if (*n >= cap || *nfix + 2 > MAX_BPF_FIXUPS)
                return -1;
            int pc = (*n)++;
            f[pc] = (struct sock_filter)CNG_BPF_JUMP(
                CNG_BPF_JMP | CNG_BPF_JEQ | CNG_BPF_K, r[lo].lo, 0, 0);
            fix[(*nfix)++] = (struct bpf_fixup){pc, 1, r[lo].act};
            fix[(*nfix)++] = (struct bpf_fixup){pc, 0, ACT_ALLOW};
        } else {
            if (*n + 2 > cap || *nfix + 3 > MAX_BPF_FIXUPS)
                return -1;
            int pc0 = (*n)++;
            f[pc0] = (struct sock_filter)CNG_BPF_JUMP(
                CNG_BPF_JMP | CNG_BPF_JGE | CNG_BPF_K, r[lo].lo, 0, 0);
            fix[(*nfix)++] = (struct bpf_fixup){pc0, 0, ACT_ALLOW};
            int pc1 = (*n)++;
            f[pc1] = (struct sock_filter)CNG_BPF_JUMP(
                CNG_BPF_JMP | CNG_BPF_JGT | CNG_BPF_K, r[lo].hi, 0, 0);
            fix[(*nfix)++] = (struct bpf_fixup){pc1, 1, ACT_ALLOW};
            fix[(*nfix)++] = (struct bpf_fixup){pc1, 0, r[lo].act};
        }
        return 0;
    }

    int mid = lo + (hi - lo + 1) / 2;
    int lsz = tree_size(r, lo, mid - 1);
    if (*n >= cap || lsz < 0 || lsz > 255)
        return -1;
    f[(*n)++] = (struct sock_filter)CNG_BPF_JUMP(
        CNG_BPF_JMP | CNG_BPF_JGE | CNG_BPF_K, r[mid].lo, (uint8_t)lsz, 0);
    if (emit_tree(f, n, cap, r, lo, mid - 1, fix, nfix) < 0)
        return -1;
    return emit_tree(f, n, cap, r, mid, hi, fix, nfix);
}

static int emit_gate_ret(struct sock_filter *f, int *n, int cap,
                         uint32_t gate_hi, uint32_t gate_lo,
                         uint32_t gate_end_lo, uint32_t miss_action) {
    if (*n + 7 > cap)
        return -1;
    f[(*n)++] = (struct sock_filter)CNG_BPF_STMT(
        CNG_BPF_LD | CNG_BPF_W | CNG_BPF_ABS, CNG_SD_IP + 4);
    f[(*n)++] = (struct sock_filter)CNG_BPF_JUMP(
        CNG_BPF_JMP | CNG_BPF_JEQ | CNG_BPF_K, gate_hi, 0, 4);
    f[(*n)++] = (struct sock_filter)CNG_BPF_STMT(
        CNG_BPF_LD | CNG_BPF_W | CNG_BPF_ABS, CNG_SD_IP);
    f[(*n)++] = (struct sock_filter)CNG_BPF_JUMP(
        CNG_BPF_JMP | CNG_BPF_JGE | CNG_BPF_K, gate_lo, 0, 2);
    f[(*n)++] = (struct sock_filter)CNG_BPF_JUMP(
        CNG_BPF_JMP | CNG_BPF_JGE | CNG_BPF_K, gate_end_lo, 1, 0);
    f[(*n)++] = (struct sock_filter)CNG_BPF_STMT(CNG_BPF_RET | CNG_BPF_K,
                                                CNG_SECCOMP_RET_ALLOW);
    f[(*n)++] = (struct sock_filter)CNG_BPF_STMT(CNG_BPF_RET | CNG_BPF_K,
                                                miss_action);
    return 0;
}

static int add_fix(struct bpf_fixup *fix, int *nfix, int pc, uint8_t is_jt,
                   uint8_t act) {
    if (*nfix >= MAX_BPF_FIXUPS)
        return -1;
    fix[(*nfix)++] = (struct bpf_fixup){pc, is_jt, act};
    return 0;
}

int cng_build_seccomp(struct sock_filter *f, int cap) {
    if (cap < 16)
        return -1;
    unsigned long gs = (unsigned long)__cng_gate_start;
    unsigned long ge = (unsigned long)__cng_gate_end;
    uint32_t gate_hi = (uint32_t)(gs >> 32);
    uint32_t gate_lo = (uint32_t)gs;
    uint32_t gate_end_lo = (uint32_t)ge;
    int has_ro = view_has_ro();

    struct nr_range ranges[MAX_NR_ENTRIES];
    int nranges = collect_nr_ranges(ranges, MAX_NR_ENTRIES, has_ro);
    if (nranges <= 0)
        return -1;

    struct bpf_fixup fix[MAX_BPF_FIXUPS];
    int nfix = 0;
    int label_pos[ACT_COUNT];
    for (int i = 0; i < ACT_COUNT; i++)
        label_pos[i] = -1;

    int n = 0;

    /* Prologue: kill non-AArch64, then immediately load nr and run the
     * interval binary decision tree BEFORE touching CNG_SD_IP or CNG_SD_ARGS.
     * That keeps every non-trapped syscall free of IP/arg reads so Linux
     * 5.11+ SECCOMP_CACHE caches them in its O(1) per-filter bitmap. */
    f[n++] = (struct sock_filter)CNG_BPF_STMT(
        CNG_BPF_LD | CNG_BPF_W | CNG_BPF_ABS, CNG_SD_ARCH);
    f[n++] = (struct sock_filter)CNG_BPF_JUMP(
        CNG_BPF_JMP | CNG_BPF_JEQ | CNG_BPF_K, CNG_AUDIT_ARCH_AARCH64, 1, 0);
    f[n++] = (struct sock_filter)CNG_BPF_STMT(CNG_BPF_RET | CNG_BPF_K,
                                              CNG_SECCOMP_RET_KILL_THREAD);
    f[n++] = (struct sock_filter)CNG_BPF_STMT(
        CNG_BPF_LD | CNG_BPF_W | CNG_BPF_ABS, CNG_SD_NR);

    if (emit_tree(f, &n, cap, ranges, 0, nranges - 1, fix, &nfix) < 0)
        return -1;

    /* Terminal labels immediately following the tree (short jump offsets). */
    if (n + 2 > cap)
        return -1;
    label_pos[ACT_ALLOW] = n;
    f[n++] = (struct sock_filter)CNG_BPF_STMT(CNG_BPF_RET | CNG_BPF_K,
                                              CNG_SECCOMP_RET_ALLOW);
    label_pos[ACT_ENOSYS] = n;
    f[n++] = (struct sock_filter)CNG_BPF_STMT(
        CNG_BPF_RET | CNG_BPF_K,
        CNG_SECCOMP_RET_ERRNO | (ENOSYS & CNG_SECCOMP_RET_DATA));
    label_pos[ACT_TRAP] = n;
    if (emit_gate_ret(f, &n, cap, gate_hi, gate_lo, gate_end_lo,
                      CNG_SECCOMP_RET_TRAP) < 0)
        return -1;
    if (cng_g_user_notif && !g_force_trap) {
        label_pos[ACT_USER_NOTIF] = n;
        if (emit_gate_ret(f, &n, cap, gate_hi, gate_lo, gate_end_lo,
                          CNG_SECCOMP_RET_USER_NOTIF) < 0)
            return -1;
    }

    /* Arg-checking blocks ordered roughly by lowest nr first so tree jumps
     * stay compact; every block returns ALLOW directly on miss and jumps to
     * ACT_TAIL_TRAP (gate check -> ALLOW/TRAP) on match. */

    /* epoll_pwait / epoll_pwait2: trap only when sigmask != NULL (args[4]). */
    label_pos[ACT_ARG_EPOLL_PWAIT] = n;
    if (n + 5 > cap)
        return -1;
    f[n++] = (struct sock_filter)CNG_BPF_STMT(
        CNG_BPF_LD | CNG_BPF_W | CNG_BPF_ABS, CNG_SD_ARGS + 8 * 4);
    f[n] = (struct sock_filter)CNG_BPF_JUMP(CNG_BPF_JMP | CNG_BPF_JEQ | CNG_BPF_K,
                                            0, 0, 0);
    if (add_fix(fix, &nfix, n++, 0, ACT_TAIL_TRAP) < 0)
        return -1;
    f[n++] = (struct sock_filter)CNG_BPF_STMT(
        CNG_BPF_LD | CNG_BPF_W | CNG_BPF_ABS, CNG_SD_ARGS + 8 * 4 + 4);
    f[n] = (struct sock_filter)CNG_BPF_JUMP(CNG_BPF_JMP | CNG_BPF_JEQ | CNG_BPF_K,
                                            0, 0, 0);
    if (add_fix(fix, &nfix, n++, 0, ACT_TAIL_TRAP) < 0)
        return -1;
    f[n++] = (struct sock_filter)CNG_BPF_STMT(CNG_BPF_RET | CNG_BPF_K,
                                              CNG_SECCOMP_RET_ALLOW);

    /* ioctl: SIOCxIF band + tty requests + (:ro mount writers). */
    label_pos[ACT_ARG_IOCTL] = n;
    {
        int nt = cng_ioctl_tty_n;
        int nw = has_ro ? cng_ioctl_mnt_write_n : 0;
        int m = nt + nw;
        if (n + 4 + m > cap)
            return -1;
        f[n++] = (struct sock_filter)CNG_BPF_STMT(
            CNG_BPF_LD | CNG_BPF_W | CNG_BPF_ABS, CNG_SD_ARGS + 8);
        f[n++] = (struct sock_filter)CNG_BPF_JUMP(
            CNG_BPF_JMP | CNG_BPF_JGE | CNG_BPF_K, CNG_SIOC_BAND_LO, 0, 1);
        f[n] = (struct sock_filter)CNG_BPF_JUMP(
            CNG_BPF_JMP | CNG_BPF_JGT | CNG_BPF_K, CNG_SIOC_BAND_HI, 0, 0);
        if (add_fix(fix, &nfix, n++, 0, ACT_TAIL_TRAP) < 0)
            return -1;
        for (int k = 0; k < m; k++) {
            f[n] = (struct sock_filter)CNG_BPF_JUMP(
                CNG_BPF_JMP | CNG_BPF_JEQ | CNG_BPF_K,
                k < nt ? cng_ioctl_tty[k] : cng_ioctl_mnt_write[k - nt], 0, 0);
            if (add_fix(fix, &nfix, n++, 1, ACT_TAIL_TRAP) < 0)
                return -1;
        }
        f[n++] = (struct sock_filter)CNG_BPF_STMT(CNG_BPF_RET | CNG_BPF_K,
                                                  CNG_SECCOMP_RET_ALLOW);
    }

    /* read family: trap only when (uint32_t)fd >= cng_g_synth_fd_base. */
    if (cng_g_synth_fd_base > 0) {
        label_pos[ACT_ARG_READ] = n;
        if (n + 3 > cap)
            return -1;
        f[n++] = (struct sock_filter)CNG_BPF_STMT(
            CNG_BPF_LD | CNG_BPF_W | CNG_BPF_ABS, CNG_SD_ARGS);
        f[n] = (struct sock_filter)CNG_BPF_JUMP(
            CNG_BPF_JMP | CNG_BPF_JGE | CNG_BPF_K,
            (uint32_t)cng_g_synth_fd_base, 0, 0);
        if (add_fix(fix, &nfix, n++, 1, ACT_TAIL_TRAP) < 0)
            return -1;
        f[n++] = (struct sock_filter)CNG_BPF_STMT(CNG_BPF_RET | CNG_BPF_K,
                                                  CNG_SECCOMP_RET_ALLOW);
    }

    /* pselect6: trap only when sigmask pair pointer != NULL (args[5]). */
    label_pos[ACT_ARG_PSELECT6] = n;
    if (n + 5 > cap)
        return -1;
    f[n++] = (struct sock_filter)CNG_BPF_STMT(
        CNG_BPF_LD | CNG_BPF_W | CNG_BPF_ABS, CNG_SD_ARGS + 8 * 5);
    f[n] = (struct sock_filter)CNG_BPF_JUMP(CNG_BPF_JMP | CNG_BPF_JEQ | CNG_BPF_K,
                                            0, 0, 0);
    if (add_fix(fix, &nfix, n++, 0, ACT_TAIL_TRAP) < 0)
        return -1;
    f[n++] = (struct sock_filter)CNG_BPF_STMT(
        CNG_BPF_LD | CNG_BPF_W | CNG_BPF_ABS, CNG_SD_ARGS + 8 * 5 + 4);
    f[n] = (struct sock_filter)CNG_BPF_JUMP(CNG_BPF_JMP | CNG_BPF_JEQ | CNG_BPF_K,
                                            0, 0, 0);
    if (add_fix(fix, &nfix, n++, 0, ACT_TAIL_TRAP) < 0)
        return -1;
    f[n++] = (struct sock_filter)CNG_BPF_STMT(CNG_BPF_RET | CNG_BPF_K,
                                              CNG_SECCOMP_RET_ALLOW);

    /* ppoll: trap only when sigmask != NULL (args[3]). */
    label_pos[ACT_ARG_PPOLL] = n;
    if (n + 5 > cap)
        return -1;
    f[n++] = (struct sock_filter)CNG_BPF_STMT(
        CNG_BPF_LD | CNG_BPF_W | CNG_BPF_ABS, CNG_SD_ARGS + 8 * 3);
    f[n] = (struct sock_filter)CNG_BPF_JUMP(CNG_BPF_JMP | CNG_BPF_JEQ | CNG_BPF_K,
                                            0, 0, 0);
    if (add_fix(fix, &nfix, n++, 0, ACT_TAIL_TRAP) < 0)
        return -1;
    f[n++] = (struct sock_filter)CNG_BPF_STMT(
        CNG_BPF_LD | CNG_BPF_W | CNG_BPF_ABS, CNG_SD_ARGS + 8 * 3 + 4);
    f[n] = (struct sock_filter)CNG_BPF_JUMP(CNG_BPF_JMP | CNG_BPF_JEQ | CNG_BPF_K,
                                            0, 0, 0);
    if (add_fix(fix, &nfix, n++, 0, ACT_TAIL_TRAP) < 0)
        return -1;
    f[n++] = (struct sock_filter)CNG_BPF_STMT(CNG_BPF_RET | CNG_BPF_K,
                                              CNG_SECCOMP_RET_ALLOW);

    /* prctl: trap only the seccomp / no_new_privs ops in args[0]. */
    label_pos[ACT_ARG_PRCTL] = n;
    if (n + 6 > cap)
        return -1;
    f[n++] = (struct sock_filter)CNG_BPF_STMT(
        CNG_BPF_LD | CNG_BPF_W | CNG_BPF_ABS, CNG_SD_ARGS);
    {
        static const uint32_t prctl_ops[] = {
            CNG_PR_GET_SECCOMP,
            CNG_PR_SET_SECCOMP,
            CNG_PR_SET_NO_NEW_PRIVS,
            CNG_PR_GET_NO_NEW_PRIVS,
        };
        for (unsigned k = 0; k < sizeof prctl_ops / sizeof prctl_ops[0]; k++) {
            f[n] = (struct sock_filter)CNG_BPF_JUMP(
                CNG_BPF_JMP | CNG_BPF_JEQ | CNG_BPF_K, prctl_ops[k], 0, 0);
            if (add_fix(fix, &nfix, n++, 1, ACT_TAIL_TRAP) < 0)
                return -1;
        }
    }
    f[n++] = (struct sock_filter)CNG_BPF_STMT(CNG_BPF_RET | CNG_BPF_K,
                                              CNG_SECCOMP_RET_ALLOW);

    /* mremap: trap only MREMAP_DONTUNMAP in flags (args[3]). */
    label_pos[ACT_ARG_MREMAP] = n;
    if (n + 4 > cap)
        return -1;
    f[n++] = (struct sock_filter)CNG_BPF_STMT(
        CNG_BPF_LD | CNG_BPF_W | CNG_BPF_ABS, CNG_SD_ARGS + 24);
    f[n++] = (struct sock_filter)CNG_BPF_STMT(
        CNG_BPF_ALU | CNG_BPF_AND | CNG_BPF_K, CNG_MREMAP_DONTUNMAP);
    f[n] = (struct sock_filter)CNG_BPF_JUMP(CNG_BPF_JMP | CNG_BPF_JEQ | CNG_BPF_K,
                                            0, 0, 0);
    if (add_fix(fix, &nfix, n++, 0, ACT_TAIL_TRAP) < 0)
        return -1;
    f[n++] = (struct sock_filter)CNG_BPF_STMT(CNG_BPF_RET | CNG_BPF_K,
                                              CNG_SECCOMP_RET_ALLOW);

    /* clone: trap process creation (!CLONE_VM) or CLONE_VFORK; allow threads. */
    label_pos[ACT_ARG_CLONE] = n;
    if (n + 7 > cap)
        return -1;
    f[n++] = (struct sock_filter)CNG_BPF_STMT(
        CNG_BPF_LD | CNG_BPF_W | CNG_BPF_ABS, CNG_SD_ARGS);
    f[n++] = (struct sock_filter)CNG_BPF_STMT(
        CNG_BPF_ALU | CNG_BPF_AND | CNG_BPF_K, CNG_CLONE_VM);
    f[n] = (struct sock_filter)CNG_BPF_JUMP(CNG_BPF_JMP | CNG_BPF_JEQ | CNG_BPF_K,
                                            0, 0, 0);
    if (add_fix(fix, &nfix, n++, 1, ACT_TAIL_TRAP) < 0)
        return -1;
    f[n++] = (struct sock_filter)CNG_BPF_STMT(
        CNG_BPF_LD | CNG_BPF_W | CNG_BPF_ABS, CNG_SD_ARGS);
    f[n++] = (struct sock_filter)CNG_BPF_STMT(
        CNG_BPF_ALU | CNG_BPF_AND | CNG_BPF_K, CNG_CLONE_VFORK);
    f[n] = (struct sock_filter)CNG_BPF_JUMP(CNG_BPF_JMP | CNG_BPF_JEQ | CNG_BPF_K,
                                            0, 0, 0);
    if (add_fix(fix, &nfix, n++, 0, ACT_TAIL_TRAP) < 0)
        return -1;
    f[n++] = (struct sock_filter)CNG_BPF_STMT(CNG_BPF_RET | CNG_BPF_K,
                                              CNG_SECCOMP_RET_ALLOW);

    /* mmap: trap only PROT_EXEC && !MAP_ANONYMOUS. */
    label_pos[ACT_ARG_MMAP] = n;
    if (n + 7 > cap)
        return -1;
    f[n++] = (struct sock_filter)CNG_BPF_STMT(
        CNG_BPF_LD | CNG_BPF_W | CNG_BPF_ABS, CNG_SD_ARGS + 16);
    f[n++] = (struct sock_filter)CNG_BPF_STMT(
        CNG_BPF_ALU | CNG_BPF_AND | CNG_BPF_K, CNG_PROT_EXEC);
    f[n++] = (struct sock_filter)CNG_BPF_JUMP(
        CNG_BPF_JMP | CNG_BPF_JEQ | CNG_BPF_K, 0, 3, 0); /* no EXEC -> RET ALLOW */
    f[n++] = (struct sock_filter)CNG_BPF_STMT(
        CNG_BPF_LD | CNG_BPF_W | CNG_BPF_ABS, CNG_SD_ARGS + 24);
    f[n++] = (struct sock_filter)CNG_BPF_STMT(
        CNG_BPF_ALU | CNG_BPF_AND | CNG_BPF_K, CNG_MAP_ANONYMOUS);
    f[n] = (struct sock_filter)CNG_BPF_JUMP(CNG_BPF_JMP | CNG_BPF_JEQ | CNG_BPF_K,
                                            0, 0, 0);
    if (add_fix(fix, &nfix, n++, 1, ACT_TAIL_TRAP) < 0)
        return -1;
    f[n++] = (struct sock_filter)CNG_BPF_STMT(CNG_BPF_RET | CNG_BPF_K,
                                              CNG_SECCOMP_RET_ALLOW);

    /* mprotect: trap only PROT_EXEC (args[2]). */
    label_pos[ACT_ARG_MPROTECT] = n;
    if (n + 4 > cap)
        return -1;
    f[n++] = (struct sock_filter)CNG_BPF_STMT(
        CNG_BPF_LD | CNG_BPF_W | CNG_BPF_ABS, CNG_SD_ARGS + 16);
    f[n++] = (struct sock_filter)CNG_BPF_STMT(
        CNG_BPF_ALU | CNG_BPF_AND | CNG_BPF_K, CNG_PROT_EXEC);
    f[n] = (struct sock_filter)CNG_BPF_JUMP(CNG_BPF_JMP | CNG_BPF_JEQ | CNG_BPF_K,
                                            0, 0, 0);
    if (add_fix(fix, &nfix, n++, 0, ACT_TAIL_TRAP) < 0)
        return -1;
    f[n++] = (struct sock_filter)CNG_BPF_STMT(CNG_BPF_RET | CNG_BPF_K,
                                              CNG_SECCOMP_RET_ALLOW);

    /* Shared gate check tail for all Arg-Check matches. */
    label_pos[ACT_TAIL_TRAP] = n;
    if (emit_gate_ret(f, &n, cap, gate_hi, gate_lo, gate_end_lo,
                      CNG_SECCOMP_RET_TRAP) < 0)
        return -1;

    /* Resolve every forward branch and enforce the cBPF u8 offset limit. */
    for (int i = 0; i < nfix; i++) {
        int pc = fix[i].pc;
        int tgt = label_pos[fix[i].act];
        int off = tgt - (pc + 1);
        if (tgt < 0 || off < 0 || off > 255)
            return -1;
        if (fix[i].is_jt)
            f[pc].jt = (uint8_t)off;
        else
            f[pc].jf = (uint8_t)off;
    }

    return n;
}

/* The prologue every filter starts with: kill a non-AArch64 caller, allow
 * anything issued from inside our gate (that is our own re-issue, and it must
 * never trap again), and leave A holding the syscall number. Returns the
 * instruction count; `f` must hold at least 10. */
static int emit_prologue(struct sock_filter *f) {
    unsigned long gs = (unsigned long)__cng_gate_start;
    unsigned long ge = (unsigned long)__cng_gate_end;
    int n = 0;
    f[n++] = (struct sock_filter)CNG_BPF_STMT(
        CNG_BPF_LD | CNG_BPF_W | CNG_BPF_ABS, CNG_SD_ARCH);
    f[n++] = (struct sock_filter)CNG_BPF_JUMP(
        CNG_BPF_JMP | CNG_BPF_JEQ | CNG_BPF_K, CNG_AUDIT_ARCH_AARCH64, 1, 0);
    f[n++] = (struct sock_filter)CNG_BPF_STMT(CNG_BPF_RET | CNG_BPF_K,
                                              CNG_SECCOMP_RET_KILL_THREAD);
    f[n++] = (struct sock_filter)CNG_BPF_STMT(
        CNG_BPF_LD | CNG_BPF_W | CNG_BPF_ABS, CNG_SD_IP + 4);
    f[n++] = (struct sock_filter)CNG_BPF_JUMP(
        CNG_BPF_JMP | CNG_BPF_JEQ | CNG_BPF_K, (uint32_t)(gs >> 32), 0, 4);
    f[n++] = (struct sock_filter)CNG_BPF_STMT(
        CNG_BPF_LD | CNG_BPF_W | CNG_BPF_ABS, CNG_SD_IP);
    f[n++] = (struct sock_filter)CNG_BPF_JUMP(
        CNG_BPF_JMP | CNG_BPF_JGE | CNG_BPF_K, (uint32_t)gs, 0, 2);
    f[n++] = (struct sock_filter)CNG_BPF_JUMP(
        CNG_BPF_JMP | CNG_BPF_JGE | CNG_BPF_K, (uint32_t)ge, 1, 0);
    f[n++] = (struct sock_filter)CNG_BPF_STMT(CNG_BPF_RET | CNG_BPF_K,
                                              CNG_SECCOMP_RET_ALLOW);
    f[n++] = (struct sock_filter)CNG_BPF_STMT(
        CNG_BPF_LD | CNG_BPF_W | CNG_BPF_ABS, CNG_SD_NR);
    return n;
}

static int install_filter(const struct sock_filter *f, int n) {
    struct sock_fprog prog = {.len = (uint16_t)n, .filter = (struct sock_filter *)f};
    return (int)sys_prctl(CNG_PR_SET_SECCOMP, CNG_SECCOMP_MODE_FILTER,
                          (unsigned long)&prog, 0, 0);
}

/* The filter a task stacks when it becomes a ptrace tracee: trap *everything*,
 * because a tracee must stop on every syscall and the base filter only traps
 * the path-bearing set. Three exceptions, each mandatory rather than an
 * optimization:
 *
 *  - our gate (the prologue), or the handler's own re-issue would trap;
 *  - rt_sigreturn, which must execute with sp still pointing at the kernel's
 *    signal frame. We can only "execute" a trapped syscall by re-issuing it
 *    from the gate, where sp is the handler's — so trapping it would restore a
 *    garbage context. It carries nothing a tracer needs, and the -R rewriter
 *    skips its site for the same reason;
 *  - a thread-creating clone (CLONE_VM without CLONE_VFORK). A re-issued clone
 *    returns into the handler on the new thread's stack, with no frame to
 *    sigreturn through; the base filter lets threads run natively for exactly
 *    that reason. The cost is that a tracer does not see thread creation
 *    (process creation, which is what strace -f follows, traps normally).
 *
 * Stacked filters compose by most-restrictive-action-wins, so this also
 * converts the base filter's RET_ERRNO answers into traps; the dispatcher
 * turns those back into -ENOSYS (see cng_denied_syscall).
 *
 * Its trap carries a tag (CNG_TRAP_TAG_TRACEALL, see monitor.h), and so does
 * the tracer's below. */
int cng_build_seccomp_traceall(struct sock_filter *f, int cap) {
    if (cap < CNG_SECCOMP_TRACEALL_INSNS)
        return -1;
    int n = emit_prologue(f);
    f[n++] = (struct sock_filter)CNG_BPF_JUMP(
        CNG_BPF_JMP | CNG_BPF_JEQ | CNG_BPF_K, (uint32_t)__NR_rt_sigreturn, 7, 0);
    f[n++] = (struct sock_filter)CNG_BPF_JUMP(
        CNG_BPF_JMP | CNG_BPF_JEQ | CNG_BPF_K, (uint32_t)__NR_clone, 0, 7);
    f[n++] = (struct sock_filter)CNG_BPF_STMT(
        CNG_BPF_LD | CNG_BPF_W | CNG_BPF_ABS, CNG_SD_ARGS);
    f[n++] = (struct sock_filter)CNG_BPF_STMT(
        CNG_BPF_ALU | CNG_BPF_AND | CNG_BPF_K, CNG_CLONE_VM);
    f[n++] = (struct sock_filter)CNG_BPF_JUMP(
        CNG_BPF_JMP | CNG_BPF_JEQ | CNG_BPF_K, 0, 4, 0); /* no VM -> trap */
    f[n++] = (struct sock_filter)CNG_BPF_STMT(
        CNG_BPF_LD | CNG_BPF_W | CNG_BPF_ABS, CNG_SD_ARGS);
    f[n++] = (struct sock_filter)CNG_BPF_STMT(
        CNG_BPF_ALU | CNG_BPF_AND | CNG_BPF_K, CNG_CLONE_VFORK);
    f[n++] = (struct sock_filter)CNG_BPF_JUMP(
        CNG_BPF_JMP | CNG_BPF_JEQ | CNG_BPF_K, 0, 0, 1); /* thread -> allow */
    f[n++] = (struct sock_filter)CNG_BPF_STMT(CNG_BPF_RET | CNG_BPF_K,
                                              CNG_SECCOMP_RET_ALLOW);
    f[n++] = (struct sock_filter)CNG_BPF_STMT(
        CNG_BPF_RET | CNG_BPF_K, CNG_SECCOMP_RET_TRAP | CNG_TRAP_TAG_TRACEALL);
    return n;
}

int cng_install_seccomp_traceall(void) {
    struct sock_filter f[CNG_SECCOMP_TRACEALL_INSNS];
    int n = cng_build_seccomp_traceall(f, (int)(sizeof f / sizeof f[0]));
    return n < 0 ? -1 : install_filter(f, n);
}

/* The filter a task stacks when it becomes a ptrace tracer. Far narrower than
 * the tracee's: only the calls whose answer has to account for emulated stops.
 * wait4/waitid are the reason this is on-demand rather than in the base filter
 * — trapping them for every guest would put every shell's blocking wait inside
 * the SIGSYS handler, where all signals are masked. */
int cng_build_seccomp_tracer(struct sock_filter *f, int cap) {
    static const int nrs[] = {
        __NR_wait4, __NR_waitid,
        /* Stop signals aimed at a tracee become cooperative group-stops: a real
         * SIGSTOP would freeze it inside its service loop and deadlock the
         * tracer's next request (strace sends exactly that on ^C). */
        __NR_kill, __NR_tkill, __NR_tgkill,
        /* strace reads tracee memory with these first; served from the mailbox
         * when the peer is one of our stopped tracees, since the host may
         * refuse the real thing (Yama, SELinux) for a process it does not see
         * as ptrace-attached. */
        __NR_process_vm_readv, __NR_process_vm_writev,
    };
    const int k = (int)(sizeof nrs / sizeof nrs[0]);
    if (cap < CNG_SECCOMP_TRACER_INSNS)
        return -1;
    int n = emit_prologue(f);
    for (int i = 0; i < k; i++)
        f[n++] = (struct sock_filter)CNG_BPF_JUMP(
            CNG_BPF_JMP | CNG_BPF_JEQ | CNG_BPF_K, (uint32_t)nrs[i],
            (uint8_t)(k - i), 0);
    f[n++] = (struct sock_filter)CNG_BPF_STMT(CNG_BPF_RET | CNG_BPF_K,
                                              CNG_SECCOMP_RET_ALLOW);
    f[n++] = (struct sock_filter)CNG_BPF_STMT(
        CNG_BPF_RET | CNG_BPF_K, CNG_SECCOMP_RET_TRAP | CNG_TRAP_TAG_TRACER);
    return n;
}

int cng_install_seccomp_tracer(void) {
    struct sock_filter f[CNG_SECCOMP_TRACER_INSNS];
    int n = cng_build_seccomp_tracer(f, (int)(sizeof f / sizeof f[0]));
    return n < 0 ? -1 : install_filter(f, n);
}

/* 0, or -errno: cng_run prints the number when the install is what ends the
 * run, so a failure here has to carry the kernel's own answer rather than -1
 * (which would read as EPERM). */
/* The base filter as installed, kept for cng_seccomp_traps. Every guest task
 * carries it from here on, inherited across fork and kept across the emulated
 * execve, which is why one copy answers for all of them. */
static struct sock_filter g_base[CNG_SECCOMP_MAX_INSNS];
static int g_base_n;

int cng_install_seccomp(void) {
    struct sock_filter f[CNG_SECCOMP_MAX_INSNS];
    int n = cng_build_seccomp(f, (int)(sizeof f / sizeof f[0]));
    if (n < 0)
        return -EINVAL; /* the buffer cannot hold the filter: ours, not the host's */

    if (cng_g_user_notif) {
        int ur = cng_usernotif_install(f, n);
        if (ur == 0) {
            memcpy(g_base, f, (size_t)n * sizeof f[0]);
            g_base_n = n;
            return 0;
        }
        cng_dprintf(2,
                    "chroot-ng: warning: --user-notif unavailable (errno %d); "
                    "falling back to SIGSYS\n",
                    -ur);
        cng_g_user_notif = 0;
        n = cng_build_seccomp(f, (int)(sizeof f / sizeof f[0]));
        if (n < 0)
            return -EINVAL;
    }

    struct sock_fprog prog = {.len = (uint16_t)n, .filter = f};

    long r = sys_prctl(CNG_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    if (r < 0)
        return (int)r;
    /* prctl path is 3.5+ (the seccomp() syscall is only 3.17+). */
    r = sys_prctl(CNG_PR_SET_SECCOMP, CNG_SECCOMP_MODE_FILTER,
                  (unsigned long)&prog, 0, 0);
    if (r == 0) {
        memcpy(g_base, f, (size_t)n * sizeof f[0]);
        g_base_n = n;
    }
    return (int)r;
}

int cng_usernotif_trap_override(void) {
    if (!cng_g_user_notif_live)
        return 0;
    struct sock_filter f[CNG_SECCOMP_MAX_INSNS];
    g_force_trap = 1;
    int n = cng_build_seccomp(f, (int)(sizeof f / sizeof f[0]));
    g_force_trap = 0;
    if (n < 0)
        return -EINVAL;
    int r = install_filter(f, n);
    if (r == 0) {
        memcpy(g_base, f, (size_t)n * sizeof f[0]);
        g_base_n = n;
        cng_g_user_notif_live = 0;
    }
    return r;
}

struct cng_tramp_fast cng_g_tramp_fast;
static int g_fast_enabled;
static int g_fast_pt;

static void fast_set_nr(unsigned nr) {
    if (nr < CNG_FAST_WORDS * 64)
        cng_g_tramp_fast.slow_bits[nr >> 6] |= 1ULL << (nr & 63);
}

void cng_tramp_fast_init(void) {
    struct nr_range ranges[MAX_NR_ENTRIES];
    int nranges = collect_nr_ranges(ranges, MAX_NR_ENTRIES, view_has_ro());
    for (int i = 0; i < CNG_FAST_WORDS; i++)
        cng_g_tramp_fast.slow_bits[i] = 0;
    if (nranges > 0) {
        for (int i = 0; i < nranges; i++)
            for (uint32_t nr = ranges[i].lo; nr <= ranges[i].hi; nr++)
                fast_set_nr(nr);
    } else {
        /* Should never happen; conservatively mark all slow if collection fails. */
        for (int i = 0; i < CNG_FAST_WORDS; i++)
            cng_g_tramp_fast.slow_bits[i] = ~0ULL;
    }
    /* Ambient Android-blocked syscalls must reach dispatch so it emulates them
     * instead of letting a raw svc hit the host filter. */
    for (int nr = 0; nr < CNG_NR_MAX && nr < CNG_FAST_WORDS * 64; nr++)
        if (cng_blocked[nr])
            fast_set_nr((unsigned)nr);
    /* Thread/process exits release the per-thread scratch stack slot inside
     * tramp_body before executing the syscall. */
    fast_set_nr(__NR_exit);
    fast_set_nr(__NR_exit_group);
    /* On the -R tier, wait4/waitid must enter dispatch -> cng_pt_wait_native
     * (cng_wait_unless) so a child's PTRACE_TRACEME kick can wake a parent
     * already sleeping in wait. */
    if (!cng_g_no_ptrace) {
        fast_set_nr(__NR_wait4);
        fast_set_nr(__NR_waitid);
    }

    cng_g_tramp_fast.synth_fd_base =
        cng_g_synth_fd_base > 0 ? (uint32_t)cng_g_synth_fd_base : 0u;

    int en = cng_broker_env("CNG_NO_FASTPATH") ? 0 : 1;
    __atomic_store_n(&g_fast_enabled, en, __ATOMIC_RELEASE);
    uint32_t act =
        (en && !__atomic_load_n(&g_fast_pt, __ATOMIC_ACQUIRE)) ? 1u : 0u;
    __atomic_store_n(&cng_g_tramp_fast.active, act, __ATOMIC_RELEASE);
}

void cng_tramp_fast_pt(int on) {
    __atomic_store_n(&g_fast_pt, on ? 1 : 0, __ATOMIC_RELEASE);
    uint32_t act =
        (!on && __atomic_load_n(&g_fast_enabled, __ATOMIC_ACQUIRE)) ? 1u : 0u;
    __atomic_store_n(&cng_g_tramp_fast.active, act, __ATOMIC_RELEASE);
}

uint32_t cng_bpf_run_trace(const struct sock_filter *f, int n,
                           const uint32_t *data, int *bad, int *max_off,
                           int *steps) {
    uint32_t A = 0;
    int moff = -1, st = 0;
    for (int pc = 0; pc < n;) {
        const struct sock_filter *i = &f[pc];
        st++;
        switch (i->code) {
        case CNG_BPF_LD | CNG_BPF_W | CNG_BPF_ABS:
            if (i->k & 3 || i->k >= 64) { /* seccomp_data is 64 bytes */
                *bad = 1;
                if (max_off)
                    *max_off = moff;
                if (steps)
                    *steps = st;
                return 0;
            }
            if ((int)i->k > moff)
                moff = (int)i->k;
            A = data[i->k / 4];
            pc++;
            break;
        case CNG_BPF_ALU | CNG_BPF_AND | CNG_BPF_K:
            A &= i->k;
            pc++;
            break;
        case CNG_BPF_JMP | CNG_BPF_JEQ | CNG_BPF_K:
            pc += 1 + (A == i->k ? i->jt : i->jf);
            break;
        case CNG_BPF_JMP | CNG_BPF_JGE | CNG_BPF_K:
            pc += 1 + (A >= i->k ? i->jt : i->jf);
            break;
        case CNG_BPF_JMP | CNG_BPF_JGT | CNG_BPF_K:
            pc += 1 + (A > i->k ? i->jt : i->jf);
            break;
        case CNG_BPF_RET | CNG_BPF_K:
            if (max_off)
                *max_off = moff;
            if (steps)
                *steps = st;
            return i->k;
        default:
            *bad = 1; /* an opcode this interpreter does not model */
            if (max_off)
                *max_off = moff;
            if (steps)
                *steps = st;
            return 0;
        }
        if (pc < 0 || pc >= n) { /* fell off the end: the kernel rejects this */
            *bad = 1;
            if (max_off)
                *max_off = moff;
            if (steps)
                *steps = st;
            return 0;
        }
    }
    *bad = 1;
    if (max_off)
        *max_off = moff;
    if (steps)
        *steps = st;
    return 0;
}

uint32_t cng_bpf_run(const struct sock_filter *f, int n, const uint32_t *data,
                     int *bad) {
    return cng_bpf_run_trace(f, n, data, bad, 0, 0);
}

/* The kernel runs every filter stacked on a task and takes the most
 * restrictive action, and of what ours return only KILL ranks above TRAP. A
 * program the interpreter cannot run is taken to trap, which is the answer
 * the caller can recover from: it makes the call again. */
static int filter_traps(const struct sock_filter *f, int n, const uint32_t *d) {
    int bad = 0;
    uint32_t act = cng_bpf_run(f, n, d, &bad) & ~CNG_SECCOMP_RET_DATA;
    return bad || act == CNG_SECCOMP_RET_TRAP;
}

int cng_seccomp_traps(long nr, const uint64_t *a, unsigned long ip,
                      int traceall, int tracer) {
    if (!g_base_n || !cng_g_traps_live)
        return 0;
    uint32_t d[16];
    d[0] = (uint32_t)nr;
    d[1] = CNG_AUDIT_ARCH_AARCH64;
    d[2] = (uint32_t)ip;
    d[3] = (uint32_t)(ip >> 32);
    for (int i = 0; i < 6; i++) {
        d[4 + 2 * i] = (uint32_t)a[i];
        d[5 + 2 * i] = (uint32_t)(a[i] >> 32);
    }
    if (filter_traps(g_base, g_base_n, d))
        return 1;
    struct sock_filter f[CNG_SECCOMP_TRACEALL_INSNS > CNG_SECCOMP_TRACER_INSNS
                             ? CNG_SECCOMP_TRACEALL_INSNS
                             : CNG_SECCOMP_TRACER_INSNS];
    int n;
    if (traceall &&
        (n = cng_build_seccomp_traceall(f, (int)(sizeof f / sizeof f[0]))) > 0 &&
        filter_traps(f, n, d))
        return 1;
    if (tracer &&
        (n = cng_build_seccomp_tracer(f, (int)(sizeof f / sizeof f[0]))) > 0 &&
        filter_traps(f, n, d))
        return 1;
    return nr >= 0 && nr < CNG_NR_MAX && cng_blocked[nr];
}
