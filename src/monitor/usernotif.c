/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Sylirre */
/* Out-of-process seccomp user_notif supervisor (M10, Linux >= 5.0).
 *
 * When enabled (-N / --user-notif / CNG_USER_NOTIF=1), high-frequency path
 * and descriptor syscalls return SECCOMP_RET_USER_NOTIF instead of trapping
 * through SIGSYS.  A detached double-forked supervisor daemon ("cng-unotif")
 * pulls notifications over the listener fd, reads/writes guest memory via
 * process_vm_readv/writev with NOTIF_ID_VALID TOCTOU checks, resolves paths in
 * its copy of the guest filesystem view, injects opened fds atomically via
 * SECCOMP_IOCTL_NOTIF_ADDFD | SEND (using openat2 RESOLVE_IN_ROOT where
 * available), and answers stat/access/dir mutations cleanly.
 */
#include "cng/usernotif.h"
#include "cng/loader.h"
#include "cng/monitor.h"
#include "cng/path.h"
#include "cng/pin.h"
#include "cng/procfs.h"
#include "cng/rt.h"
#include "cng/seccomp.h"
#include "cng/syscall.h"
#include "cng/uapi.h"

_Static_assert(sizeof(struct cng_seccomp_data) == 64, "seccomp_data ABI size");
_Static_assert(sizeof(struct cng_seccomp_notif) == 80,
               "seccomp_notif ABI size");
_Static_assert(sizeof(struct cng_seccomp_notif_resp) == 24,
               "seccomp_notif_resp ABI size");
_Static_assert(sizeof(struct cng_seccomp_notif_addfd) == 24,
               "seccomp_notif_addfd ABI size");

struct un_statfs {
    u64 f_type;
    u64 f_bsize;
    u64 f_blocks;
    u64 f_bfree;
    u64 f_bavail;
    u64 f_files;
    u64 f_ffree;
    u32 f_fsid[2];
    u64 f_namelen;
    u64 f_frsize;
    u64 f_flags;
    u64 f_spare[4];
};
_Static_assert(sizeof(struct un_statfs) == 120, "statfs ABI size");

struct un_ksigaction {
    void *handler;
    unsigned long flags;
    void *restorer;
    cng_sigset_t mask;
};

int cng_g_user_notif = 0;
int cng_g_user_notif_live = 0;

/* --- SCM_RIGHTS helpers -------------------------------------------------- */

static int send_fd(int sock, int fd) {
    char dummy = 'F';
    struct cng_iovec iov = {.base = &dummy, .len = 1};
    unsigned long cbuf[4];
    memset(cbuf, 0, sizeof cbuf);
    struct cng_msghdr msg;
    memset(&msg, 0, sizeof msg);
    msg.iov = &iov;
    msg.iovlen = 1;
    msg.control = cbuf;
    msg.controllen = (sizeof(struct cng_cmsghdr) + sizeof(int) + 7) & ~7UL;
    struct cng_cmsghdr *cm = (struct cng_cmsghdr *)cbuf;
    cm->len = sizeof(struct cng_cmsghdr) + sizeof(int);
    cm->level = CNG_SOL_SOCKET;
    cm->type = CNG_SCM_RIGHTS;
    memcpy((char *)cm + sizeof(struct cng_cmsghdr), &fd, sizeof(int));
    long r = CNG_SYS(__NR_sendmsg, sock, &msg, CNG_MSG_NOSIGNAL, 0, 0, 0);
    return r == 1 ? 0 : (r < 0 ? (int)r : -EIO);
}

static int recv_fd(int sock) {
    char dummy = 0;
    struct cng_iovec iov = {.base = &dummy, .len = 1};
    unsigned long cbuf[4];
    memset(cbuf, 0, sizeof cbuf);
    struct cng_msghdr msg;
    memset(&msg, 0, sizeof msg);
    msg.iov = &iov;
    msg.iovlen = 1;
    msg.control = cbuf;
    msg.controllen = sizeof cbuf;
    long r = CNG_SYS(__NR_recvmsg, sock, &msg, 0x40000000 /*MSG_CMSG_CLOEXEC*/,
                     0, 0, 0);
    if (r != 1)
        return r < 0 ? (int)r : -EPIPE;
    struct cng_cmsghdr *cm = (struct cng_cmsghdr *)cbuf;
    if (msg.controllen < sizeof(struct cng_cmsghdr) + sizeof(int) ||
        cm->level != CNG_SOL_SOCKET || cm->type != CNG_SCM_RIGHTS ||
        cm->len < sizeof(struct cng_cmsghdr) + sizeof(int))
        return -EPROTO;
    int fd = -1;
    memcpy(&fd, (char *)cm + sizeof(struct cng_cmsghdr), sizeof(int));
    return fd;
}

/* --- notification & remote memory helpers -------------------------------- */

static int notif_id_valid(int lfd, unsigned long long id) {
    return sys_ioctl(lfd, CNG_SECCOMP_IOCTL_NOTIF_ID_VALID, &id) == 0;
}

static int notif_send(int lfd, unsigned long long id, long long val, int err) {
    struct cng_seccomp_notif_resp resp;
    memset(&resp, 0, sizeof resp);
    resp.id = id;
    resp.val = err ? 0 : val;
    resp.error = err;
    resp.flags = 0;
    long r = sys_ioctl(lfd, CNG_SECCOMP_IOCTL_NOTIF_SEND, &resp);
    if (r == -ENOENT)
        return 0; /* target was interrupted/killed */
    return r < 0 ? (int)r : 0;
}

static int notif_send_rc(int lfd, unsigned long long id, long rc) {
    if (cng_is_err(rc))
        return notif_send(lfd, id, 0, (int)rc);
    return notif_send(lfd, id, (long long)rc, 0);
}

static int notif_addfd_send(int lfd, unsigned long long id, int srcfd,
                            long gflags) {
    struct cng_seccomp_notif_addfd add;
    memset(&add, 0, sizeof add);
    add.id = id;
    add.flags = CNG_SECCOMP_ADDFD_FLAG_SEND;
    add.srcfd = (unsigned)srcfd;
    add.newfd_flags = (gflags & CNG_O_CLOEXEC) ? CNG_O_CLOEXEC : 0;
    long r = sys_ioctl(lfd, CNG_SECCOMP_IOCTL_NOTIF_ADDFD, &add);
    if (r < 0)
        return r == -ENOENT ? 0 : (int)r;
    return 0;
}

static int remote_write(unsigned pid, unsigned long addr, const void *src,
                        size_t len) {
    void *u = (void *)cng_untag(addr);
    if (!u || !len)
        return len ? -EFAULT : 0;
    struct cng_iovec liov = {.base = (void *)src, .len = len};
    struct cng_iovec riov = {.base = u, .len = len};
    long r = CNG_SYS(__NR_process_vm_writev, pid, &liov, 1, &riov, 1, 0);
    return r == (long)len ? 0 : -EFAULT;
}

/* Copy a NUL-terminated string from guest process `pid` without crossing into
 * unmapped pages past the terminating NUL. Returns length (>= 0) or -errno. */
static long remote_read_str(unsigned pid, unsigned long addr, char *out,
                            size_t cap) {
    unsigned long p = cng_untag(addr);
    if (!p)
        return -EFAULT;
    if (!cap)
        return -ENAMETOOLONG;
    size_t pgsz = cng_page_size ? cng_page_size : 4096;
    size_t off = 0;
    while (off < cap) {
        size_t page_rem = pgsz - ((p + off) & (pgsz - 1));
        size_t want = cap - off;
        if (want > page_rem)
            want = page_rem;
        if (want > 256)
            want = 256;
        struct cng_iovec liov = {.base = out + off, .len = want};
        struct cng_iovec riov = {.base = (void *)(p + off), .len = want};
        long r = CNG_SYS(__NR_process_vm_readv, pid, &liov, 1, &riov, 1, 0);
        if (r <= 0)
            return -EFAULT;
        for (long i = 0; i < r; i++) {
            if (out[off + (size_t)i] == '\0')
                return (long)(off + (size_t)i);
        }
        off += (size_t)r;
        if ((size_t)r < want)
            return -EFAULT;
    }
    return -ENAMETOOLONG;
}

/* --- guest context & path translation helpers ---------------------------- */

static void guest_cwd(unsigned pid, const struct cng_fs *base_fs, char *out,
                      size_t sz) {
    char linkp[64], raw[CNG_PATH_MAX];
    cng_snprintf(linkp, sizeof linkp, "/proc/%u/cwd", pid);
    long n = sys_readlinkat(CNG_AT_FDCWD, linkp, raw, sizeof raw - 1);
    if (n > 0) {
        raw[n] = '\0';
        if (cng_fs_untranslate(base_fs, raw, out, sz) == 0)
            return;
        if (!cng_g_no_proc &&
            (strcmp(raw, "/proc") == 0 || strncmp(raw, "/proc/", 6) == 0)) {
            if (cng_strlcpy(out, raw, sz) < sz)
                return;
        }
    }
    cng_strlcpy(out, "/", sz);
}

static long guest_dirfd_path(unsigned pid, int dirfd, char *out, size_t sz) {
    if (dirfd < 0)
        return -EBADF;
    char linkp[64];
    cng_snprintf(linkp, sizeof linkp, "/proc/%u/fd/%d", pid, dirfd);
    long n = sys_readlinkat(CNG_AT_FDCWD, linkp, out, sz - 1);
    if (n < 0)
        return (n == -ENOENT) ? -EBADF : n;
    out[n] = '\0';
    return 0;
}

static unsigned guest_umask(unsigned pid) {
    char spath[64], buf[2048];
    cng_snprintf(spath, sizeof spath, "/proc/%u/status", pid);
    int fd = (int)sys_openat(CNG_AT_FDCWD, spath,
                             CNG_O_RDONLY | CNG_O_CLOEXEC, 0);
    if (fd < 0)
        return 0022u;
    long n = sys_read(fd, buf, sizeof buf - 1);
    sys_close(fd);
    if (n <= 0)
        return 0022u;
    buf[n] = '\0';
    for (long i = 0; i < n; i++) {
        if ((i == 0 || buf[i - 1] == '\n') &&
            strncmp(buf + i, "Umask:", 6) == 0) {
            const char *p = buf + i + 6;
            while (*p == ' ' || *p == '\t')
                p++;
            unsigned um = 0;
            int saw = 0;
            while (*p >= '0' && *p <= '7') {
                um = (um << 3) | (unsigned)(*p - '0');
                saw = 1;
                p++;
            }
            return saw ? (um & 0777u) : 0022u;
        }
    }
    return 0022u;
}

/* Rewrite leading "/proc/self" or "/proc/thread-self" to "/proc/<pid>" when
 * the canonical path falls in the passthrough /proc zone, so the supervisor
 * opens the guest's entries rather than its own. */
static void rewrite_proc_self(unsigned pid, const char *in, char *out,
                              size_t sz) {
    if (strcmp(in, "/proc/self") == 0 ||
        strcmp(in, "/proc/thread-self") == 0) {
        cng_snprintf(out, sz, "/proc/%u", pid);
        return;
    }
    if (strncmp(in, "/proc/self/", 11) == 0) {
        cng_snprintf(out, sz, "/proc/%u/%s", pid, in + 11);
        return;
    }
    if (strncmp(in, "/proc/thread-self/", 18) == 0) {
        cng_snprintf(out, sz, "/proc/%u/%s", pid, in + 18);
        return;
    }
    cng_strlcpy(out, in, sz);
}

static int resolve_guest_at(struct cng_fs *base_fs, unsigned pid, int dirfd,
                            const char *gpath, int follow_last, char *host_out,
                            size_t hsz, char *canon_out, size_t csz) {
    if (!gpath || !gpath[0])
        return -ENOENT;
    struct cng_fs tmp = *base_fs;
    if (gpath[0] == '/') {
        cng_strlcpy(tmp.cwd, "/", sizeof tmp.cwd);
    } else if (dirfd == CNG_AT_FDCWD) {
        guest_cwd(pid, base_fs, tmp.cwd, sizeof tmp.cwd);
    } else {
        char hdir[CNG_PATH_MAX];
        long r = guest_dirfd_path(pid, dirfd, hdir, sizeof hdir);
        if (r < 0)
            return (int)r;
        if (hdir[0] != '/')
            return -ENOTDIR;
        if (cng_fs_untranslate(base_fs, hdir, tmp.cwd, sizeof tmp.cwd) != 0) {
            if (!cng_g_no_proc &&
                (strcmp(hdir, "/proc") == 0 ||
                 strncmp(hdir, "/proc/", 6) == 0)) {
                if (cng_strlcpy(tmp.cwd, hdir, sizeof tmp.cwd) >=
                    sizeof tmp.cwd)
                    return -ENAMETOOLONG;
            } else {
                return -ENOENT;
            }
        }
    }

    char abs_g[CNG_PATH_MAX];
    if (cng_fs_abscanon(&tmp, gpath, abs_g, sizeof abs_g) != 0)
        return -ENAMETOOLONG;
    if (canon_out && csz)
        cng_strlcpy(canon_out, abs_g, csz);

    char eff_buf[CNG_PATH_MAX];
    const char *eff = gpath;
    if (!cng_g_no_proc && cng_fs_mount_of(&tmp, abs_g) == CNG_MOUNT_PROC) {
        rewrite_proc_self(pid, abs_g, eff_buf, sizeof eff_buf);
        if (strcmp(eff_buf, abs_g) != 0)
            eff = eff_buf;
    }

    struct cng_fs *saved = cng_g_fs;
    cng_g_fs = &tmp;
    int rc = cng_resolve(eff, follow_last, host_out, hsz);
    cng_g_fs = saved;
    if (rc == 0 && cng_path_wants_dir(gpath)) {
        size_t hl = strlen(host_out);
        if (hl > 0 && host_out[hl - 1] != '/') {
            if (hl + 2 > hsz)
                return -ENAMETOOLONG;
            host_out[hl] = '/';
            host_out[hl + 1] = '\0';
        }
    }
    return rc;
}

static int host_under_bind(const struct cng_fs *fs, const char *canon) {
    return cng_fs_mount_of(fs, canon) != CNG_MOUNT_ROOTFS;
}

/* Stat buffer remapping for --fake-id (matches AArch64 layout in dispatch.c). */
static void remap_stat_buf(void *sb) {
    if (!cng_g_fake_id)
        return;
    unsigned mode = *(unsigned *)((char *)sb + 16);
    unsigned *u = (unsigned *)((char *)sb + 24);
    unsigned *g = (unsigned *)((char *)sb + 28);
    *u = cng_exec_vis_uid(*u, mode);
    *g = cng_exec_vis_gid(*g, mode);
}

static void remap_statx_buf(void *sx) {
    if (!cng_g_fake_id)
        return;
    unsigned mode = *(unsigned short *)((char *)sx + 28);
    unsigned *u = (unsigned *)((char *)sx + 20);
    unsigned *g = (unsigned *)((char *)sx + 24);
    *u = cng_exec_vis_uid(*u, mode);
    *g = cng_exec_vis_gid(*g, mode);
}

static void uts_copy(char *dst, const char *src) {
    memset(dst, 0, 65);
    cng_strlcpy(dst, src, 65);
}

/* --- per-syscall supervisor handlers ------------------------------------- */

static void handle_uname(int lfd, const struct cng_seccomp_notif *req) {
    char u[6 * 65];
    long r = sys_uname(u);
    if (r != 0) {
        notif_send_rc(lfd, req->id, r);
        return;
    }
    uts_copy(u + 0 * 65, "Linux");
    uts_copy(u + 2 * 65, CNG_KREL);
    uts_copy(u + 3 * 65, CNG_KVER);
    uts_copy(u + 4 * 65, "aarch64");
    if (!notif_id_valid(lfd, req->id))
        return;
    if (remote_write(req->pid, req->data.args[0], u, sizeof u) < 0)
        notif_send_rc(lfd, req->id, -EFAULT);
    else
        notif_send_rc(lfd, req->id, 0);
}

static long open_host_file(int root_dfd, const struct cng_fs *base_fs,
                           const char *canon, const char *host_path,
                           long gflags, unsigned mode) {
    long oflags = gflags | CNG_O_CLOEXEC;
    int excl_creat = (oflags & (CNG_O_CREAT | CNG_O_EXCL)) ==
                     (CNG_O_CREAT | CNG_O_EXCL);
    /* Fast kernel-contained openat2(RESOLVE_IN_ROOT | RESOLVE_NO_SYMLINKS) for
     * regular rootfs paths when host openat2 is allowed and no symlinks need
     * unguarded trailing handling. */
    if (root_dfd >= 0 && !cng_blocked[__NR_openat2] && base_fs->rlen > 0 &&
        !host_under_bind(base_fs, canon) && !(oflags & CNG_O_NOFOLLOW) &&
        !excl_creat && !cng_path_wants_dir(host_path) &&
        strncmp(host_path, base_fs->rootfs, base_fs->rlen) == 0 &&
        (host_path[base_fs->rlen] == '/' ||
         host_path[base_fs->rlen] == '\0')) {
        const char *rel = host_path + base_fs->rlen;
        while (*rel == '/')
            rel++;
        if (!*rel)
            rel = ".";
        struct cng_open_how how;
        memset(&how, 0, sizeof how);
        how.flags = (unsigned long)oflags;
        how.mode = (oflags & (CNG_O_CREAT | CNG___O_TMPFILE)) ? mode : 0;
        how.resolve = CNG_RESOLVE_IN_ROOT | CNG_RESOLVE_NO_SYMLINKS;
        long fd = CNG_SYS(__NR_openat2, root_dfd, rel, &how, sizeof how, 0, 0);
        if (fd >= 0)
            return fd;
        if (fd != -ENOSYS && fd != -EINVAL && fd != -EXDEV)
            return fd;
    }
    return cng_pin_open(host_path, oflags, mode);
}

static void handle_openat(int lfd, int root_dfd, struct cng_fs *base_fs,
                          const struct cng_seccomp_notif *req) {
    int dirfd = (int)req->data.args[0];
    unsigned long p_addr = req->data.args[1];
    long gflags = (long)req->data.args[2];
    unsigned gmode = (unsigned)req->data.args[3];

    char gpath[CNG_PATH_MAX];
    long prc = remote_read_str(req->pid, p_addr, gpath, sizeof gpath);
    if (prc < 0) {
        notif_send_rc(lfd, req->id, prc);
        return;
    }
    if (!notif_id_valid(lfd, req->id))
        return;
    if (!gpath[0]) {
        notif_send_rc(lfd, req->id, -ENOENT);
        return;
    }

    int excl_creat = (gflags & (CNG_O_CREAT | CNG_O_EXCL)) ==
                     (CNG_O_CREAT | CNG_O_EXCL);
    int follow_last = !(gflags & CNG_O_NOFOLLOW) && !excl_creat;
    char host_path[CNG_PATH_MAX], canon[CNG_PATH_MAX];
    int rr = resolve_guest_at(base_fs, req->pid, dirfd, gpath, follow_last,
                              host_path, sizeof host_path, canon, sizeof canon);
    if (rr < 0) {
        notif_send_rc(lfd, req->id, rr);
        return;
    }

    /* Serve synthesized /proc/version (matching uname's CNG_KREL/CNG_KVER). */
    if (!cng_g_no_proc && strcmp(canon, "/proc/version") == 0 &&
        cng_fs_mount_of(base_fs, canon) == CNG_MOUNT_PROC) {
        if ((gflags & CNG_O_ACCMODE) != CNG_O_RDONLY ||
            (gflags & (CNG_O_CREAT | CNG_O_TRUNC | CNG_O_APPEND))) {
            notif_send_rc(lfd, req->id, -EACCES);
            return;
        }
        if (!(gflags & (CNG_O_DIRECTORY | CNG_O_PATH))) {
            int mfd = (int)sys_memfd_create("cng-proc-ver", CNG_MFD_CLOEXEC);
            if (mfd >= 0) {
                char vbuf[160];
                int vn = cng_snprintf(vbuf, sizeof vbuf,
                                      "Linux version %s (%s)\n", CNG_KREL,
                                      CNG_KVER);
                if (vn > 0)
                    cng_write_all(mfd, vbuf, (size_t)vn);
                sys_lseek(mfd, 0, CNG_SEEK_SET);
                if (notif_addfd_send(lfd, req->id, mfd, gflags) < 0)
                    notif_send_rc(lfd, req->id, -EIO);
                sys_close(mfd);
                return;
            }
        }
    }

    /* Read-only bind check before opening/creating. */
    if (cng_fs_host_ro(base_fs, host_path) &&
        ((gflags & CNG_O_ACCMODE) != CNG_O_RDONLY ||
         (gflags & (CNG_O_CREAT | CNG_O_TRUNC | CNG_O_APPEND)))) {
        notif_send_rc(lfd, req->id, -EROFS);
        return;
    }

    unsigned mode = 0;
    if (gflags & (CNG_O_CREAT | CNG___O_TMPFILE))
        mode = (gmode & ~guest_umask(req->pid)) & 07777u;

    /* Blocking FIFO open: offload to a worker child so the main supervisor
     * loop keeps serving other threads/processes cleanly. */
    if (!(gflags & (CNG_O_NONBLOCK | CNG_O_PATH | CNG_O_DIRECTORY))) {
        char st[144];
        if (cng_pin_fstatat(host_path, st, CNG_AT_SYMLINK_NOFOLLOW) == 0) {
            unsigned ftype = *(unsigned *)(st + 16) & CNG_S_IFMT;
            if (ftype == 0010000u /* S_IFIFO */) {
                long wk = sys_fork_quiet();
                if (wk == 0) {
                    long fd = open_host_file(root_dfd, base_fs, canon,
                                             host_path, gflags, mode);
                    if (fd < 0) {
                        notif_send_rc(lfd, req->id, fd);
                    } else {
                        if (notif_addfd_send(lfd, req->id, (int)fd, gflags) < 0)
                            notif_send_rc(lfd, req->id, -EIO);
                        sys_close((int)fd);
                    }
                    sys_exit_group(0);
                }
                if (wk > 0)
                    return;
            }
        }
    }

    long fd = open_host_file(root_dfd, base_fs, canon, host_path, gflags, mode);
    if (fd < 0) {
        notif_send_rc(lfd, req->id, fd);
        return;
    }
    if (notif_addfd_send(lfd, req->id, (int)fd, gflags) < 0)
        notif_send_rc(lfd, req->id, -EIO);
    sys_close((int)fd);
}

static void handle_stat_family(int lfd, struct cng_fs *base_fs,
                               const struct cng_seccomp_notif *req) {
    int nr = req->data.nr;
    int dirfd = (int)req->data.args[0];
    unsigned long p_addr = req->data.args[1];
    unsigned long buf_addr =
        (nr == __NR_statx) ? req->data.args[4] : req->data.args[2];
    int atflags = (nr == __NR_statx) ? (int)req->data.args[2]
                                     : (int)req->data.args[3];
    unsigned mask = (nr == __NR_statx) ? (unsigned)req->data.args[3] : 0;

    char gpath[CNG_PATH_MAX];
    long prc = remote_read_str(req->pid, p_addr, gpath, sizeof gpath);
    if (prc < 0) {
        notif_send_rc(lfd, req->id, prc);
        return;
    }
    if (!notif_id_valid(lfd, req->id))
        return;

    char buf[256];
    size_t bsz = (nr == __NR_statx) ? 256u : 128u;
    memset(buf, 0, sizeof buf);
    long r;

    if ((atflags & CNG_AT_EMPTY_PATH) && gpath[0] == '\0') {
        int pfd = (int)CNG_SYS(__NR_pidfd_open, req->pid, 0, 0, 0, 0, 0);
        if (pfd < 0) {
            notif_send_rc(lfd, req->id, pfd);
            return;
        }
        int gfd = (int)CNG_SYS(__NR_pidfd_getfd, pfd, dirfd, 0, 0, 0, 0);
        sys_close(pfd);
        if (gfd < 0) {
            notif_send_rc(lfd, req->id, gfd == -EPERM ? -EBADF : gfd);
            return;
        }
        r = (nr == __NR_statx) ? sys_statx(gfd, "", atflags, mask, buf)
                               : sys_fstat(gfd, buf);
        sys_close(gfd);
    } else {
        int deref = !(atflags & CNG_AT_SYMLINK_NOFOLLOW);
        char host_path[CNG_PATH_MAX];
        int rr = resolve_guest_at(base_fs, req->pid, dirfd, gpath, deref,
                                  host_path, sizeof host_path, 0, 0);
        if (rr < 0) {
            notif_send_rc(lfd, req->id, rr);
            return;
        }
        r = (nr == __NR_statx)
                ? cng_pin_statx(host_path, atflags, mask, buf)
                : cng_pin_fstatat(host_path, buf, atflags);
    }

    if (r < 0) {
        notif_send_rc(lfd, req->id, r);
        return;
    }
    if (nr == __NR_statx)
        remap_statx_buf(buf);
    else
        remap_stat_buf(buf);

    if (!notif_id_valid(lfd, req->id))
        return;
    if (remote_write(req->pid, buf_addr, buf, bsz) < 0)
        notif_send_rc(lfd, req->id, -EFAULT);
    else
        notif_send_rc(lfd, req->id, 0);
}

static void handle_faccessat(int lfd, struct cng_fs *base_fs,
                             const struct cng_seccomp_notif *req) {
    int nr = req->data.nr;
    int dirfd = (int)req->data.args[0];
    unsigned long p_addr = req->data.args[1];
    int amode = (int)req->data.args[2];
    int atflags = (nr == __NR_faccessat2) ? (int)req->data.args[3] : 0;

    if (nr == __NR_faccessat2 && cng_blocked[__NR_faccessat2]) {
        notif_send_rc(lfd, req->id, -ENOSYS);
        return;
    }

    char gpath[CNG_PATH_MAX];
    long prc = remote_read_str(req->pid, p_addr, gpath, sizeof gpath);
    if (prc < 0) {
        notif_send_rc(lfd, req->id, prc);
        return;
    }
    if (!notif_id_valid(lfd, req->id))
        return;

    int deref = !(atflags & CNG_AT_SYMLINK_NOFOLLOW);
    char host_path[CNG_PATH_MAX];
    int rr = resolve_guest_at(base_fs, req->pid, dirfd, gpath, deref, host_path,
                              sizeof host_path, 0, 0);
    if (rr < 0) {
        notif_send_rc(lfd, req->id, rr);
        return;
    }
    if ((amode & 2 /* W_OK */) && cng_fs_host_ro(base_fs, host_path)) {
        notif_send_rc(lfd, req->id, -EROFS);
        return;
    }

    struct cng_pin pin;
    long r = cng_pin_at(CNG_AT_FDCWD, host_path, &pin);
    if (r == 0) {
        if (nr == __NR_faccessat2 && !cng_blocked[__NR_faccessat2] &&
            !pin.want_dir) {
            r = CNG_SYS(__NR_faccessat2, pin.dfd, pin.name, amode,
                        atflags | CNG_AT_SYMLINK_NOFOLLOW, 0, 0);
        } else {
            r = cng_pin_leaf(&pin, pin.want_dir);
            if (r == 0)
                r = (nr == __NR_faccessat2)
                        ? CNG_SYS(__NR_faccessat2, CNG_AT_FDCWD, pin.link,
                                  amode, atflags & ~CNG_AT_SYMLINK_NOFOLLOW, 0,
                                  0)
                        : CNG_SYS(__NR_faccessat, CNG_AT_FDCWD, pin.link, amode,
                                  0, 0, 0);
        }
    }
    cng_unpin(&pin);
    notif_send_rc(lfd, req->id, r);
}

static void handle_mkdirat(int lfd, struct cng_fs *base_fs,
                           const struct cng_seccomp_notif *req) {
    int dirfd = (int)req->data.args[0];
    unsigned long p_addr = req->data.args[1];
    unsigned gmode = (unsigned)req->data.args[2];

    char gpath[CNG_PATH_MAX];
    long prc = remote_read_str(req->pid, p_addr, gpath, sizeof gpath);
    if (prc < 0) {
        notif_send_rc(lfd, req->id, prc);
        return;
    }
    if (!notif_id_valid(lfd, req->id))
        return;

    char host_path[CNG_PATH_MAX];
    int rr = resolve_guest_at(base_fs, req->pid, dirfd, gpath, 0, host_path,
                              sizeof host_path, 0, 0);
    if (rr < 0) {
        notif_send_rc(lfd, req->id, rr);
        return;
    }
    if (cng_fs_host_ro(base_fs, host_path)) {
        notif_send_rc(lfd, req->id, -EROFS);
        return;
    }
    unsigned mode = (gmode & ~guest_umask(req->pid)) & 07777u;
    notif_send_rc(lfd, req->id, cng_pin_mkdir(host_path, (int)mode));
}

static void handle_unlinkat(int lfd, struct cng_fs *base_fs,
                            const struct cng_seccomp_notif *req) {
    int dirfd = (int)req->data.args[0];
    unsigned long p_addr = req->data.args[1];
    int flags = (int)req->data.args[2];

    char gpath[CNG_PATH_MAX];
    long prc = remote_read_str(req->pid, p_addr, gpath, sizeof gpath);
    if (prc < 0) {
        notif_send_rc(lfd, req->id, prc);
        return;
    }
    if (!notif_id_valid(lfd, req->id))
        return;

    char host_path[CNG_PATH_MAX];
    int rr = resolve_guest_at(base_fs, req->pid, dirfd, gpath, 0, host_path,
                              sizeof host_path, 0, 0);
    if (rr < 0) {
        notif_send_rc(lfd, req->id, rr);
        return;
    }
    if (cng_fs_host_ro(base_fs, host_path)) {
        notif_send_rc(lfd, req->id, -EROFS);
        return;
    }
    notif_send_rc(lfd, req->id, cng_pin_unlink(host_path, flags));
}

static void handle_symlinkat(int lfd, struct cng_fs *base_fs,
                             const struct cng_seccomp_notif *req) {
    unsigned long t_addr = req->data.args[0];
    int newdirfd = (int)req->data.args[1];
    unsigned long l_addr = req->data.args[2];

    char target[CNG_PATH_MAX], linkp[CNG_PATH_MAX];
    long trc = remote_read_str(req->pid, t_addr, target, sizeof target);
    if (trc < 0) {
        notif_send_rc(lfd, req->id, trc);
        return;
    }
    long lrc = remote_read_str(req->pid, l_addr, linkp, sizeof linkp);
    if (lrc < 0) {
        notif_send_rc(lfd, req->id, lrc);
        return;
    }
    if (!notif_id_valid(lfd, req->id))
        return;

    char host_path[CNG_PATH_MAX];
    int rr = resolve_guest_at(base_fs, req->pid, newdirfd, linkp, 0, host_path,
                              sizeof host_path, 0, 0);
    if (rr < 0) {
        notif_send_rc(lfd, req->id, rr);
        return;
    }
    if (cng_fs_host_ro(base_fs, host_path)) {
        notif_send_rc(lfd, req->id, -EROFS);
        return;
    }
    notif_send_rc(lfd, req->id, cng_pin_symlink(target, host_path));
}

static void handle_renameat(int lfd, struct cng_fs *base_fs,
                            const struct cng_seccomp_notif *req) {
    int olddfd = (int)req->data.args[0];
    unsigned long old_addr = req->data.args[1];
    int newdfd = (int)req->data.args[2];
    unsigned long new_addr = req->data.args[3];
    unsigned rflags =
        (req->data.nr == __NR_renameat2) ? (unsigned)req->data.args[4] : 0;

    char oldp[CNG_PATH_MAX], newp[CNG_PATH_MAX];
    long orc = remote_read_str(req->pid, old_addr, oldp, sizeof oldp);
    if (orc < 0) {
        notif_send_rc(lfd, req->id, orc);
        return;
    }
    long nrc = remote_read_str(req->pid, new_addr, newp, sizeof newp);
    if (nrc < 0) {
        notif_send_rc(lfd, req->id, nrc);
        return;
    }
    if (!notif_id_valid(lfd, req->id))
        return;

    char old_h[CNG_PATH_MAX], new_h[CNG_PATH_MAX];
    int rr1 = resolve_guest_at(base_fs, req->pid, olddfd, oldp, 0, old_h,
                               sizeof old_h, 0, 0);
    if (rr1 < 0) {
        notif_send_rc(lfd, req->id, rr1);
        return;
    }
    int rr2 = resolve_guest_at(base_fs, req->pid, newdfd, newp, 0, new_h,
                               sizeof new_h, 0, 0);
    if (rr2 < 0) {
        notif_send_rc(lfd, req->id, rr2);
        return;
    }
    if (cng_fs_host_ro(base_fs, old_h) || cng_fs_host_ro(base_fs, new_h)) {
        notif_send_rc(lfd, req->id, -EROFS);
        return;
    }
    notif_send_rc(lfd, req->id, cng_pin_rename(old_h, new_h, rflags));
}

static void handle_statfs(int lfd, struct cng_fs *base_fs,
                          const struct cng_seccomp_notif *req) {
    unsigned long p_addr = req->data.args[0];
    unsigned long buf_addr = req->data.args[1];

    char gpath[CNG_PATH_MAX];
    long prc = remote_read_str(req->pid, p_addr, gpath, sizeof gpath);
    if (prc < 0) {
        notif_send_rc(lfd, req->id, prc);
        return;
    }
    if (!notif_id_valid(lfd, req->id))
        return;

    char host_path[CNG_PATH_MAX];
    int rr = resolve_guest_at(base_fs, req->pid, CNG_AT_FDCWD, gpath, 1,
                              host_path, sizeof host_path, 0, 0);
    if (rr < 0) {
        notif_send_rc(lfd, req->id, rr);
        return;
    }

    struct un_statfs sf;
    memset(&sf, 0, sizeof sf);
    long r = sys_statfs(host_path, &sf);
    if (r < 0) {
        notif_send_rc(lfd, req->id, r);
        return;
    }
    if (cng_fs_host_ro(base_fs, host_path))
        sf.f_flags |= CNG_ST_RDONLY;
    if (!notif_id_valid(lfd, req->id))
        return;
    if (remote_write(req->pid, buf_addr, &sf, sizeof sf) < 0)
        notif_send_rc(lfd, req->id, -EFAULT);
    else
        notif_send_rc(lfd, req->id, 0);
}

static void supervisor_loop(int lfd, int root_dfd, struct cng_fs *base_fs) {
    CNG_SYS(__NR_umask, 0, 0, 0, 0, 0, 0);

    for (;;) {
        int wst = 0;
        while (sys_wait4(-1, &wst, 1 /*WNOHANG*/ | CNG_WALL, 0) > 0)
            ;

        struct cng_pollfd pfd = {.fd = lfd, .events = CNG_POLLIN, .revents = 0};
        long pr = CNG_SYS(__NR_ppoll, &pfd, 1, 0, 0, 8, 0);
        if (pr < 0) {
            if (pr == -EINTR)
                continue;
            break;
        }
        if ((pfd.revents & (CNG_POLLHUP | CNG_POLLNVAL)) &&
            !(pfd.revents & CNG_POLLIN))
            break;
        if (!(pfd.revents & CNG_POLLIN))
            continue;

        struct cng_seccomp_notif req;
        memset(&req, 0, sizeof req);
        long rr = sys_ioctl(lfd, CNG_SECCOMP_IOCTL_NOTIF_RECV, &req);
        if (rr < 0) {
            if (rr == -EINTR || rr == -ENOENT || rr == -EAGAIN)
                continue;
            break;
        }

        switch (req.data.nr) {
        case __NR_uname:
            handle_uname(lfd, &req);
            break;
        case __NR_openat:
            handle_openat(lfd, root_dfd, base_fs, &req);
            break;
        case __NR_newfstatat:
        case __NR_statx:
            handle_stat_family(lfd, base_fs, &req);
            break;
        case __NR_faccessat:
        case __NR_faccessat2:
            handle_faccessat(lfd, base_fs, &req);
            break;
        case __NR_mkdirat:
            handle_mkdirat(lfd, base_fs, &req);
            break;
        case __NR_unlinkat:
            handle_unlinkat(lfd, base_fs, &req);
            break;
        case __NR_symlinkat:
            handle_symlinkat(lfd, base_fs, &req);
            break;
        case __NR_renameat:
        case __NR_renameat2:
            handle_renameat(lfd, base_fs, &req);
            break;
        case __NR_statfs:
            handle_statfs(lfd, base_fs, &req);
            break;
        default: {
            struct cng_seccomp_notif_resp resp;
            memset(&resp, 0, sizeof resp);
            resp.id = req.id;
            resp.flags = CNG_SECCOMP_USER_NOTIF_FLAG_CONTINUE;
            sys_ioctl(lfd, CNG_SECCOMP_IOCTL_NOTIF_SEND, &resp);
            break;
        }
        }
    }

    int wst = 0;
    while (sys_wait4(-1, &wst, CNG_WALL, 0) > 0)
        ;
    if (root_dfd >= 0)
        sys_close(root_dfd);
    sys_close(lfd);
}

int cng_usernotif_install(struct sock_filter *f, int n) {
    struct cng_seccomp_notif_sizes sizes;
    memset(&sizes, 0, sizeof sizes);
    long sr = sys_seccomp(CNG_SECCOMP_GET_NOTIF_SIZES, 0, &sizes);
    if (sr < 0)
        return (int)sr;
    if (sizes.seccomp_notif != sizeof(struct cng_seccomp_notif) ||
        sizes.seccomp_notif_resp != sizeof(struct cng_seccomp_notif_resp) ||
        sizes.seccomp_data != sizeof(struct cng_seccomp_data))
        return -EINVAL;

    int sv[2];
    long spr = CNG_SYS(__NR_socketpair, CNG_AF_UNIX,
                       CNG_SOCK_SEQPACKET | CNG_SOCK_CLOEXEC, 0, sv, 0, 0);
    if (spr < 0)
        return (int)spr;

    struct cng_fs base_copy;
    if (cng_g_fs)
        base_copy = *cng_g_fs;
    else
        cng_fs_init(&base_copy, "/");

    long mid = sys_fork_quiet();
    if (mid < 0) {
        sys_close(sv[0]);
        sys_close(sv[1]);
        return (int)mid;
    }
    if (mid == 0) {
        sys_close(sv[0]);
        long sup = sys_fork_quiet();
        if (sup == 0) {
            sys_prctl(CNG_PR_SET_NAME, (unsigned long)"cng-unotif", 0, 0, 0);
            struct un_ksigaction ign;
            memset(&ign, 0, sizeof ign);
            ign.handler = (void *)1; /* SIG_IGN */
            CNG_SYS(__NR_rt_sigaction, 13 /*SIGPIPE*/, &ign, 0,
                    sizeof(cng_sigset_t), 0, 0);

            int root_dfd = -1;
            if (base_copy.rootfs[0])
                root_dfd = (int)sys_openat(CNG_AT_FDCWD, base_copy.rootfs,
                                           CNG_O_PATH | CNG_O_DIRECTORY |
                                               CNG_O_CLOEXEC,
                                           0);
            int lfd = recv_fd(sv[1]);
            if (lfd < 0) {
                if (root_dfd >= 0)
                    sys_close(root_dfd);
                sys_close(sv[1]);
                sys_exit_group(1);
            }
            char ack = 'R';
            cng_write_all(sv[1], &ack, 1);
            sys_close(sv[1]);
            supervisor_loop(lfd, root_dfd, &base_copy);
            sys_exit_group(0);
        }
        sys_close(sv[1]);
        sys_exit_group(sup < 0 ? 1 : 0);
    }

    sys_close(sv[1]);
    int st = 0;
    sys_wait4((int)mid, &st, CNG_WALL, 0);

    long pr = sys_prctl(CNG_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    if (pr < 0) {
        sys_close(sv[0]);
        return (int)pr;
    }
    struct sock_fprog prog = {.len = (uint16_t)n, .filter = f};
    long lfd = sys_seccomp(CNG_SECCOMP_SET_MODE_FILTER,
                           CNG_SECCOMP_FILTER_FLAG_NEW_LISTENER, &prog);
    if (lfd < 0) {
        sys_close(sv[0]);
        return (int)lfd;
    }

    int tr = send_fd(sv[0], (int)lfd);
    sys_close((int)lfd);
    if (tr < 0) {
        sys_close(sv[0]);
        return tr;
    }
    char ack = 0;
    long ar = sys_read(sv[0], &ack, 1);
    sys_close(sv[0]);
    if (ar != 1 || ack != 'R')
        return -EIO;
    cng_g_user_notif_live = 1;
    return 0;
}

int cng_usernotif_probe(struct cng_seccomp_notif_sizes *sizes,
                        int *openat2_in_root) {
    struct cng_seccomp_notif_sizes local;
    memset(&local, 0, sizeof local);
    long sr = sys_seccomp(CNG_SECCOMP_GET_NOTIF_SIZES, 0, &local);
    if (sizes)
        *sizes = local;
    if (openat2_in_root) {
        *openat2_in_root = 0;
        if (!cng_blocked[__NR_openat2]) {
            long o2c = sys_fork();
            if (o2c == 0) {
                struct cng_open_how how = {
                    .flags = CNG_O_RDONLY | CNG_O_DIRECTORY | CNG_O_CLOEXEC,
                    .mode = 0,
                    .resolve = CNG_RESOLVE_IN_ROOT,
                };
                long o2 = CNG_SYS(__NR_openat2, CNG_AT_FDCWD, ".", &how,
                                  sizeof how, 0, 0);
                if (o2 >= 0) {
                    sys_close((int)o2);
                    sys_exit_group(0);
                }
                sys_exit_group(1);
            }
            if (o2c > 0) {
                int o2st = 0;
                sys_wait4((int)o2c, &o2st, 0, 0);
                if ((o2st & 0x7f) == 0 && ((o2st >> 8) & 0xff) == 0)
                    *openat2_in_root = 1;
            }
        }
    }
    if (sr < 0)
        return (int)sr;
    if (local.seccomp_notif != sizeof(struct cng_seccomp_notif) ||
        local.seccomp_notif_resp != sizeof(struct cng_seccomp_notif_resp) ||
        local.seccomp_data != sizeof(struct cng_seccomp_data))
        return -EINVAL;

    int sv[2];
    long spr = CNG_SYS(__NR_socketpair, CNG_AF_UNIX,
                       CNG_SOCK_SEQPACKET | CNG_SOCK_CLOEXEC, 0, sv, 0, 0);
    if (spr < 0)
        return (int)spr;

    long child = sys_fork();
    if (child < 0) {
        sys_close(sv[0]);
        sys_close(sv[1]);
        return (int)child;
    }
    if (child == 0) {
        sys_close(sv[0]);
        if (sys_prctl(CNG_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0)
            sys_exit_group(10);
        /* 1-syscall filter on __NR_geteuid via NEW_LISTENER. */
        struct sock_filter flt[] = {
            CNG_BPF_STMT(CNG_BPF_LD | CNG_BPF_W | CNG_BPF_ABS, CNG_SD_ARCH),
            CNG_BPF_JUMP(CNG_BPF_JMP | CNG_BPF_JEQ | CNG_BPF_K,
                         CNG_AUDIT_ARCH_AARCH64, 1, 0),
            CNG_BPF_STMT(CNG_BPF_RET | CNG_BPF_K, CNG_SECCOMP_RET_KILL_THREAD),
            CNG_BPF_STMT(CNG_BPF_LD | CNG_BPF_W | CNG_BPF_ABS, CNG_SD_NR),
            CNG_BPF_JUMP(CNG_BPF_JMP | CNG_BPF_JEQ | CNG_BPF_K, __NR_geteuid, 0,
                         1),
            CNG_BPF_STMT(CNG_BPF_RET | CNG_BPF_K, CNG_SECCOMP_RET_USER_NOTIF),
            CNG_BPF_STMT(CNG_BPF_RET | CNG_BPF_K, CNG_SECCOMP_RET_ALLOW),
        };
        struct sock_fprog prog = {
            .len = (uint16_t)(sizeof flt / sizeof flt[0]),
            .filter = flt,
        };
        long lfd = sys_seccomp(CNG_SECCOMP_SET_MODE_FILTER,
                               CNG_SECCOMP_FILTER_FLAG_NEW_LISTENER, &prog);
        if (lfd < 0) {
            int ec = (int)(-lfd);
            sys_close(sv[1]);
            sys_exit_group(ec > 0 && ec < 200 ? ec : 11);
        }
        if (send_fd(sv[1], (int)lfd) < 0) {
            sys_close((int)lfd);
            sys_close(sv[1]);
            sys_exit_group(12);
        }
        sys_close((int)lfd);
        sys_close(sv[1]);
        long fd = sys_geteuid();
        if (fd < 0)
            sys_exit_group(13);
        char buf[4] = {0};
        sys_lseek((int)fd, 0, CNG_SEEK_SET);
        long rn = sys_read((int)fd, buf, 2);
        sys_close((int)fd);
        if (rn != 2 || buf[0] != 'O' || buf[1] != 'K')
            sys_exit_group(14);
        sys_exit_group(0);
    }

    sys_close(sv[1]);
    int lfd = recv_fd(sv[0]);
    sys_close(sv[0]);
    int res = 0;
    if (lfd >= 0) {
        struct cng_seccomp_notif req;
        memset(&req, 0, sizeof req);
        long rr = sys_ioctl(lfd, CNG_SECCOMP_IOCTL_NOTIF_RECV, &req);
        if (rr < 0) {
            res = (int)rr;
        } else if (!notif_id_valid(lfd, req.id)) {
            res = -EINVAL;
            notif_send_rc(lfd, req.id, -EINVAL);
        } else {
            int mfd = (int)sys_memfd_create("p3probe", CNG_MFD_CLOEXEC);
            if (mfd < 0) {
                res = mfd;
                notif_send_rc(lfd, req.id, mfd);
            } else {
                cng_write_all(mfd, "OK", 2);
                res = notif_addfd_send(lfd, req.id, mfd, 0);
                if (res < 0)
                    notif_send_rc(lfd, req.id, res);
                sys_close(mfd);
            }
        }
        sys_close(lfd);
    }
    int st = 0;
    sys_wait4((int)child, &st, 0, 0);
    if (res < 0)
        return res;
    if (lfd < 0) {
        int ec = (st & 0x7f) ? 0 : ((st >> 8) & 0xff);
        return ec > 0 ? -ec : -EIO;
    }
    if ((st & 0x7f) != 0)
        return -EFAULT;
    int ec = (st >> 8) & 0xff;
    return ec == 0 ? 0 : -EIO;
}
