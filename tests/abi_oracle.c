/* SPDX-License-Identifier: MIT */
/*
 * Real C ABI oracle compiled directly against installed Linux UAPI headers
 * (<linux/liveupdate.h> + <sys/socket.h>) to verify luo-rs's #[repr(C)] struct
 * sizes, field offsets, and ioctl numbers never drift from kernel headers.
 */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/uio.h>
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

    /* Socket / SCM_RIGHTS FFI layout on 64-bit LE Linux */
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
    CHECK_EQ(MSG_NOSIGNAL, 0x4000);

    printf("C ABI ORACLE PASS: all liveupdate.h + msghdr/cmsghdr sizes, offsets, and ioctls match\n");
    return 0;
}
