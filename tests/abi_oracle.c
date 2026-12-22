/* SPDX-License-Identifier: MIT */
/*
 * Real C ABI oracle compiled directly against Linux UAPI headers
 * (<linux/liveupdate.h> + <sys/socket.h> + <sys/un.h> + <poll.h> + <fcntl.h>)
 * to verify luo-rs's #[repr(C)] struct sizes, field offsets, constants, and
 * ioctl numbers match kernel & libc headers.
 *
 * Example:
 *   gcc -Wall -Wextra -Werror -I/path/to/linux-hdr/include tests/abi_oracle.c -o /tmp/abi_oracle && /tmp/abi_oracle
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/falloc.h>
#include <linux/memfd.h>
#include <poll.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <unistd.h>
#include <linux/liveupdate.h>

#define CHECK_EQ(expr, expect) do { \
    unsigned long long _got = (unsigned long long)(expr); \
    unsigned long long _exp = (unsigned long long)(expect); \
    if (_got != _exp) { \
        fprintf(stderr, "ABI MISMATCH: %s = %llu (0x%llx), expected %llu (0x%llx)\n", \
                #expr, _got, _got, _exp, _exp); \
        return 1; \
    } \
} while (0)

int main(void)
{
    /* Live Update UAPI ioctls */
    CHECK_EQ(LIVEUPDATE_IOCTL_CREATE_SESSION, 0xBA00);
    CHECK_EQ(LIVEUPDATE_IOCTL_RETRIEVE_SESSION, 0xBA01);
    CHECK_EQ(LIVEUPDATE_SESSION_PRESERVE_FD, 0xBA40);
    CHECK_EQ(LIVEUPDATE_SESSION_RETRIEVE_FD, 0xBA41);
    CHECK_EQ(LIVEUPDATE_SESSION_FINISH, 0xBA42);
    CHECK_EQ(LIVEUPDATE_SESSION_GET_NAME, 0xBA43);

    /* Live Update UAPI struct sizes & offsets */
    CHECK_EQ(sizeof(struct liveupdate_ioctl_create_session), 72);
    CHECK_EQ(offsetof(struct liveupdate_ioctl_create_session, size), 0);
    CHECK_EQ(offsetof(struct liveupdate_ioctl_create_session, fd), 4);
    CHECK_EQ(offsetof(struct liveupdate_ioctl_create_session, name), 8);

    CHECK_EQ(sizeof(struct liveupdate_ioctl_retrieve_session), 72);
    CHECK_EQ(offsetof(struct liveupdate_ioctl_retrieve_session, size), 0);
    CHECK_EQ(offsetof(struct liveupdate_ioctl_retrieve_session, fd), 4);
    CHECK_EQ(offsetof(struct liveupdate_ioctl_retrieve_session, name), 8);

    CHECK_EQ(sizeof(struct liveupdate_session_preserve_fd), 16);
    CHECK_EQ(offsetof(struct liveupdate_session_preserve_fd, size), 0);
    CHECK_EQ(offsetof(struct liveupdate_session_preserve_fd, fd), 4);
    CHECK_EQ(offsetof(struct liveupdate_session_preserve_fd, token), 8);

    CHECK_EQ(sizeof(struct liveupdate_session_retrieve_fd), 16);
    CHECK_EQ(offsetof(struct liveupdate_session_retrieve_fd, size), 0);
    CHECK_EQ(offsetof(struct liveupdate_session_retrieve_fd, fd), 4);
    CHECK_EQ(offsetof(struct liveupdate_session_retrieve_fd, token), 8);

    CHECK_EQ(sizeof(struct liveupdate_session_finish), 8);
    CHECK_EQ(offsetof(struct liveupdate_session_finish, size), 0);
    CHECK_EQ(offsetof(struct liveupdate_session_finish, reserved), 4);

    CHECK_EQ(sizeof(struct liveupdate_session_get_name), 72);
    CHECK_EQ(offsetof(struct liveupdate_session_get_name, size), 0);
    CHECK_EQ(offsetof(struct liveupdate_session_get_name, reserved), 4);
    CHECK_EQ(offsetof(struct liveupdate_session_get_name, name), 8);

    /* Socket / SCM_RIGHTS / poll / fcntl FFI layouts & constants on 64-bit LE Linux */
    CHECK_EQ(sizeof(struct sockaddr_un), 110);
    CHECK_EQ(offsetof(struct sockaddr_un, sun_family), 0);
    CHECK_EQ(offsetof(struct sockaddr_un, sun_path), 2);

    CHECK_EQ(sizeof(struct iovec), 16);
    CHECK_EQ(offsetof(struct iovec, iov_base), 0);
    CHECK_EQ(offsetof(struct iovec, iov_len), 8);

    CHECK_EQ(sizeof(struct msghdr), 56);
    CHECK_EQ(offsetof(struct msghdr, msg_name), 0);
    CHECK_EQ(offsetof(struct msghdr, msg_namelen), 8);
    CHECK_EQ(offsetof(struct msghdr, msg_iov), 16);
    CHECK_EQ(offsetof(struct msghdr, msg_iovlen), 24);
    CHECK_EQ(offsetof(struct msghdr, msg_control), 32);
    CHECK_EQ(offsetof(struct msghdr, msg_controllen), 40);
    CHECK_EQ(offsetof(struct msghdr, msg_flags), 48);

    CHECK_EQ(sizeof(struct cmsghdr), 16);
    CHECK_EQ(offsetof(struct cmsghdr, cmsg_len), 0);
    CHECK_EQ(offsetof(struct cmsghdr, cmsg_level), 8);
    CHECK_EQ(offsetof(struct cmsghdr, cmsg_type), 12);
    CHECK_EQ(CMSG_LEN(sizeof(int)), 20);
    CHECK_EQ(CMSG_SPACE(sizeof(int)), 24);

    CHECK_EQ(sizeof(struct pollfd), 8);
    CHECK_EQ(offsetof(struct pollfd, fd), 0);
    CHECK_EQ(offsetof(struct pollfd, events), 4);
    CHECK_EQ(offsetof(struct pollfd, revents), 6);

    CHECK_EQ(AF_UNIX, 1);
    CHECK_EQ(SOCK_DGRAM, 2);
    CHECK_EQ(SOCK_CLOEXEC, 02000000);
    CHECK_EQ(SOL_SOCKET, 1);
    CHECK_EQ(SCM_RIGHTS, 1);
    CHECK_EQ(MSG_NOSIGNAL, 0x4000);
    CHECK_EQ(F_GETFD, 1);
    CHECK_EQ(F_SETFD, 2);
    CHECK_EQ(FD_CLOEXEC, 1);
    CHECK_EQ(F_ADD_SEALS, 1033);
    CHECK_EQ(F_GET_SEALS, 1034);
    CHECK_EQ(F_SEAL_SEAL, 0x0001);
    CHECK_EQ(F_SEAL_SHRINK, 0x0002);
    CHECK_EQ(F_SEAL_GROW, 0x0004);
    CHECK_EQ(F_SEAL_WRITE, 0x0008);
    CHECK_EQ(F_SEAL_EXEC, 0x0020);
    CHECK_EQ(FALLOC_FL_KEEP_SIZE, 0x01);
    CHECK_EQ(FALLOC_FL_PUNCH_HOLE, 0x02);
    CHECK_EQ(PR_GET_DUMPABLE, 3);
    CHECK_EQ(PR_SET_DUMPABLE, 4);
    CHECK_EQ(sizeof(off_t), 8);
    CHECK_EQ(sizeof(mode_t), 4);
    CHECK_EQ(O_RDONLY, 0);
    CHECK_EQ(O_WRONLY, 1);
    CHECK_EQ(O_RDWR, 2);
    CHECK_EQ(O_CREAT, 0100);
    CHECK_EQ(O_EXCL, 0200);
    CHECK_EQ(O_NONBLOCK, 04000);
    CHECK_EQ(O_CLOEXEC, 02000000);
    CHECK_EQ(O_PATH, 010000000);
#if defined(__aarch64__)
    CHECK_EQ(O_DIRECTORY, 040000);
    CHECK_EQ(O_NOFOLLOW, 0100000);
#else
    CHECK_EQ(O_DIRECTORY, 0200000);
    CHECK_EQ(O_NOFOLLOW, 0400000);
#endif
    CHECK_EQ(ENOTDIR, 20);
    CHECK_EQ(MFD_CLOEXEC, 0x0001);
    CHECK_EQ(MFD_ALLOW_SEALING, 0x0002);
    CHECK_EQ(MFD_NOEXEC_SEAL, 0x0008);
    CHECK_EQ(PROT_READ, 0x1);
    CHECK_EQ(PROT_WRITE, 0x2);
    CHECK_EQ(MAP_SHARED, 0x01);
    CHECK_EQ(MAP_PRIVATE, 0x02);
    CHECK_EQ(MAP_ANONYMOUS, 0x20);
    CHECK_EQ(MADV_SEQUENTIAL, 2);
    CHECK_EQ(MADV_DONTDUMP, 16);
    CHECK_EQ(_SC_PAGESIZE, 30);
    CHECK_EQ(ELOOP, 40);
    CHECK_EQ(POLLIN, 0x0001);
    CHECK_EQ(POLLERR, 0x0008);
    CHECK_EQ(POLLHUP, 0x0010);
    CHECK_EQ(POLLNVAL, 0x0020);
    CHECK_EQ(EINTR, 4);
    CHECK_EQ(EBUSY, 16);
    CHECK_EQ(EEXIST, 17);
    CHECK_EQ(EINVAL, 22);
    CHECK_EQ(ENOENT, 2);
#if defined(__x86_64__)
    CHECK_EQ(__NR_getrandom, 318);
    CHECK_EQ(__NR_memfd_create, 319);
#elif defined(__aarch64__) || defined(__riscv)
    CHECK_EQ(__NR_getrandom, 278);
    CHECK_EQ(__NR_memfd_create, 279);
#endif

    printf("C ABI ORACLE PASS: all liveupdate.h + socket/poll/fcntl sizes, offsets, constants, and ioctls match\n");
    return 0;
}
