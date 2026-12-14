# M29: SECCOMP_RET_USER_NOTIF + NOTIF_ADDFD supervisor tier (sourced by tests/run.sh).
echo "== M29: user_notif supervisor tier =="

h_out=$(run --help </dev/null 2>&1)
check_contains "--help lists --user-notif" "--user-notif" "$h_out"
check_contains "--help lists CNG_USER_NOTIF" "CNG_USER_NOTIF" "$h_out"

p_out=$(run --probe / 2>&1)
check_contains "--probe reports user_notif section" "user_notif" "$p_out"

ut_out=$(run -t unotiftest 2>&1); rc=$?
check "unotiftest overall" 0 "$rc"
check_contains "unotiftest reports 0 failures" "unotiftest: 0 failure(s)" "$ut_out"

case "$p_out" in
*"NEW_LISTENER/ADDFD  WORKS"*)
    if [ -n "${GUESTCC:-}" ]; then
        UR="$CNG_TMP/unotif_root"
        UB_RW="$CNG_TMP/unotif_rw"
        UB_RO="$CNG_TMP/unotif_ro"
        rm -rf "$UR" "$UB_RW" "$UB_RO"
        mkdir -p "$UR/bin" "$UR/etc" "$UR/sub" "$UR/proc" \
                 "$UR/mnt_rw" "$UR/mnt_ro" "$UR/cage" \
                 "$UB_RW" "$UB_RO"
        printf 'hello-unotif\n' > "$UR/etc/motd"
        printf 'rel-ok\n' > "$UR/sub/rel.txt"
        printf 'rw-init\n' > "$UB_RW/rw.txt"
        printf 'ro-init\n' > "$UB_RO/ro.txt"
        printf 'in-cage\n' > "$UR/cage/inside.txt"

        cat > "$CNG_TMP/unotif_guest.c" << 'EOF'
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef __NR_renameat2
#define __NR_renameat2 276
#endif
#ifndef __NR_statx
#define __NR_statx 291
#endif
#ifndef AT_EMPTY_PATH
#define AT_EMPTY_PATH 0x1000
#endif
#ifndef ST_RDONLY
#define ST_RDONLY 0x0001
#endif

static int fail(const char *msg, int detail) {
    fprintf(stderr, "FAIL %s (detail=%d errno=%d %s)\n",
            msg, detail, errno, strerror(errno));
    return 1;
}

static int run_chroot_case(void) {
    if (chroot("/cage") != 0)
        return fail("chroot(/cage)", -1);
    int fd = open("/inside.txt", O_RDONLY);
    if (fd < 0)
        return fail("open /inside.txt after chroot", -1);
    char b[32] = {0};
    ssize_t n = read(fd, b, sizeof b - 1);
    close(fd);
    if (n <= 0 || strncmp(b, "in-cage", 7) != 0)
        return fail("read /inside.txt", (int)n);
    errno = 0;
    if (open("/etc/motd", O_RDONLY) >= 0 || errno != ENOENT)
        return fail("/etc/motd visible after chroot", 0);
    struct utsname u;
    if (uname(&u) != 0 || strcmp(u.release, "6.1.0-chroot-ng") != 0)
        return fail("uname after chroot", -1);
    printf("UNOTIF_CHROOT_OK\n");
    return 0;
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "--chroot") == 0)
        return run_chroot_case();

    /* 1. uname */
    struct utsname u;
    if (uname(&u) != 0)
        return fail("uname", -1);
    if (strcmp(u.release, "6.1.0-chroot-ng") != 0)
        return fail("uname release", -1);

    /* 2. /proc/version */
    int vfd = open("/proc/version", O_RDONLY);
    if (vfd < 0)
        return fail("open /proc/version", -1);
    char vbuf[160] = {0};
    ssize_t vn = read(vfd, vbuf, sizeof vbuf - 1);
    close(vfd);
    if (vn <= 0 || !strstr(vbuf, "6.1.0-chroot-ng"))
        return fail("/proc/version content", (int)vn);

    /* 3. openat absolute, chdir+relative, explicit dirfd, O_CLOEXEC, umask */
    int mfd = openat(AT_FDCWD, "/etc/motd", O_RDONLY);
    if (mfd < 0)
        return fail("openat /etc/motd", -1);
    if ((fcntl(mfd, F_GETFD) & FD_CLOEXEC) != 0)
        return fail("unexpected FD_CLOEXEC on O_RDONLY", -1);
    char mbuf[32] = {0};
    if (read(mfd, mbuf, sizeof mbuf - 1) <= 0 ||
        strncmp(mbuf, "hello-unotif", 12) != 0)
        return fail("read /etc/motd", -1);
    close(mfd);

    int cfd = openat(AT_FDCWD, "/etc/motd", O_RDONLY | O_CLOEXEC);
    if (cfd < 0 || (fcntl(cfd, F_GETFD) & FD_CLOEXEC) == 0)
        return fail("O_CLOEXEC missing via ADDFD", -1);
    close(cfd);

    if (chdir("/sub") != 0)
        return fail("chdir /sub", -1);
    int rfd = openat(AT_FDCWD, "rel.txt", O_RDONLY);
    if (rfd < 0)
        return fail("openat relative rel.txt", -1);
    char rbuf[32] = {0};
    if (read(rfd, rbuf, sizeof rbuf - 1) <= 0 || strncmp(rbuf, "rel-ok", 6) != 0)
        return fail("read rel.txt", -1);
    close(rfd);

    int dfd = open("/sub", O_RDONLY | O_DIRECTORY);
    if (dfd < 0)
        return fail("open dirfd /sub", -1);
    int rfd2 = openat(dfd, "rel.txt", O_RDONLY);
    if (rfd2 < 0)
        return fail("openat(dirfd, rel.txt)", -1);
    close(rfd2);

    /* statx AT_EMPTY_PATH & newfstatat */
    char sx[256] = {0};
    if (syscall(__NR_statx, dfd, "", AT_EMPTY_PATH, 0x7ff, sx) != 0)
        return fail("statx AT_EMPTY_PATH", -1);
    close(dfd);

    mode_t old_um = umask(0077);
    int ufd = openat(AT_FDCWD, "/sub/umask.txt",
                     O_CREAT | O_WRONLY | O_TRUNC, 0666);
    umask(old_um);
    if (ufd < 0)
        return fail("openat O_CREAT umask", -1);
    struct stat st;
    if (fstatat(AT_FDCWD, "/sub/umask.txt", &st, 0) != 0)
        return fail("fstatat /sub/umask.txt", -1);
    close(ufd);
    if ((st.st_mode & 0777) != 0600)
        return fail("umask 0077 not honored", (int)(st.st_mode & 0777));

    /* 4. binds rw + :ro + statfs + access */
    int wfd = openat(AT_FDCWD, "/mnt_rw/created.txt",
                     O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (wfd < 0)
        return fail("create on rw bind", -1);
    write(wfd, "ok", 2);
    close(wfd);

    errno = 0;
    if (openat(AT_FDCWD, "/mnt_ro/ro.txt", O_WRONLY) >= 0 || errno != EROFS)
        return fail("write open on :ro bind", 0);
    errno = 0;
    if (faccessat(AT_FDCWD, "/mnt_ro/ro.txt", W_OK, 0) == 0 || errno != EROFS)
        return fail("faccessat W_OK on :ro bind", 0);
    struct statfs sf;
    if (statfs("/mnt_ro/ro.txt", &sf) != 0 || !(sf.f_flags & ST_RDONLY))
        return fail("statfs ST_RDONLY on :ro bind", (int)sf.f_flags);

    /* 5. mkdirat / symlinkat / renameat2 / unlinkat + :ro EROFS */
    if (mkdirat(AT_FDCWD, "/sub/d1", 0755) != 0)
        return fail("mkdirat", -1);
    if (symlinkat("/etc/motd", AT_FDCWD, "/sub/sym") != 0)
        return fail("symlinkat", -1);
    struct stat lst;
    if (fstatat(AT_FDCWD, "/sub/sym", &lst, AT_SYMLINK_NOFOLLOW) != 0 ||
        !S_ISLNK(lst.st_mode))
        return fail("fstatat lstat symlink", -1);
    if (syscall(__NR_renameat2, AT_FDCWD, "/sub/sym", AT_FDCWD, "/sub/sym2",
                0) != 0)
        return fail("renameat2", -1);
    if (unlinkat(AT_FDCWD, "/sub/sym2", 0) != 0)
        return fail("unlinkat file", -1);
    if (unlinkat(AT_FDCWD, "/sub/d1", AT_REMOVEDIR) != 0)
        return fail("unlinkat dir", -1);

    errno = 0;
    if (mkdirat(AT_FDCWD, "/mnt_ro/d", 0755) == 0 || errno != EROFS)
        return fail("mkdirat :ro", 0);

    /* 6. fork child inherits filter & listener */
    pid_t pid = fork();
    if (pid < 0)
        return fail("fork", -1);
    if (pid == 0) {
        struct utsname cu;
        if (uname(&cu) != 0 || strcmp(cu.release, "6.1.0-chroot-ng") != 0)
            _exit(2);
        int fd = open("/etc/motd", O_RDONLY);
        if (fd < 0)
            _exit(3);
        close(fd);
        _exit(0);
    }
    int wst = 0;
    if (waitpid(pid, &wst, 0) != pid || !WIFEXITED(wst) ||
        WEXITSTATUS(wst) != 0)
        return fail("fork child status", wst);

    printf("UNOTIF_ALL_OK\n");
    return 0;
}
EOF
        # shellcheck disable=SC2086
        if $GUESTCC $GUESTLD -O2 -o "$UR/bin/unotif_guest" "$CNG_TMP/unotif_guest.c" 2>"$CNG_TMP/unotif_cc.log"; then
            # shellcheck disable=SC2086
            out=$(run -N $GUEST_BINDS -b "$UB_RW:/mnt_rw" -b "$UB_RO:/mnt_ro:ro" \
                      "$UR" /bin/unotif_guest 2>&1); rc=$?
            check "guest under -N exits 0" 0 "$rc"
            check_contains "guest under -N passes all checks" "UNOTIF_ALL_OK" "$out"
            check_contains "rw bind host file created" "ok" "$(cat "$UB_RW/created.txt" 2>/dev/null || true)"

            # Clean supervisor teardown check
            stray=0
            for _t in 1 2 3 4 5; do
                stray=0
                for _p in /proc/[0-9]*/comm; do
                    [ -r "$_p" ] || continue
                    if [ "$(cat "$_p" 2>/dev/null)" = "cng-unotif" ]; then
                        stray=1
                    fi
                done
                [ "$stray" -eq 0 ] && break
                sleep 0.05 2>/dev/null || true
            done
            check "no stray cng-unotif supervisor remains" 0 "$stray"

            # Env activation CNG_USER_NOTIF=1
            # shellcheck disable=SC2086
            out=$(CNG_USER_NOTIF=1 run $GUEST_BINDS -b "$UB_RW:/mnt_rw" -b "$UB_RO:/mnt_ro:ro" \
                      "$UR" /bin/unotif_guest 2>&1); rc=$?
            check "guest under CNG_USER_NOTIF=1 exits 0" 0 "$rc"
            check_contains "guest under CNG_USER_NOTIF=1 passes" "UNOTIF_ALL_OK" "$out"

            # Nested chroot() under -N -u 0:0 switches to RET_TRAP
            # shellcheck disable=SC2086
            out=$(run -N -u 0:0 $GUEST_BINDS "$UR" /bin/unotif_guest --chroot 2>&1); rc=$?
            check "nested chroot under -N -u 0:0 exits 0" 0 "$rc"
            check_contains "nested chroot sees narrowed rootfs" "UNOTIF_CHROOT_OK" "$out"
        else
            fail=$((fail + 1))
            printf '  FAIL user_notif guest compile failed:\n'
            cat "$CNG_TMP/unotif_cc.log" || true
        fi
    else
        skip "user_notif live guest tests" "no guest C compiler"
    fi
    ;;
*)
    skip "user_notif live guest tests" "user_notif unsupported on this kernel/host"
    ;;
esac
