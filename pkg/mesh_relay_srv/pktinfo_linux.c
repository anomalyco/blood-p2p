#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

typedef struct {
    uint32_t peer_ip_u32;
    uint16_t peer_port;
    uint16_t pad;
    uint32_t local_ip_u32;
} MrsPktMeta;

int32_t mrs_enable_pktinfo(int32_t fd) {
    int on = 1;
    return setsockopt(fd, IPPROTO_IP, IP_PKTINFO, &on, (socklen_t)sizeof(on)) == 0 ? 0 : -errno;
}

int64_t mrs_recvfrom_pktinfo(int32_t fd, uint8_t *buf, uint64_t cap, MrsPktMeta *meta) {
    if (buf == NULL || meta == NULL) {
        return -(int64_t)EINVAL;
    }
    memset(meta, 0, sizeof(*meta));
    struct sockaddr_in peer;
    memset(&peer, 0, sizeof(peer));
    struct iovec iov;
    iov.iov_base = buf;
    iov.iov_len = (size_t)cap;
    union {
        struct cmsghdr align;
        unsigned char buf[CMSG_SPACE(sizeof(struct in_pktinfo)) + 64];
    } cbuf;
    memset(&cbuf, 0, sizeof(cbuf));
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_name = &peer;
    msg.msg_namelen = sizeof(peer);
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.buf;
    msg.msg_controllen = sizeof(cbuf.buf);

    ssize_t n;
    do {
        n = recvmsg(fd, &msg, 0);
    } while (n < 0 && errno == EINTR);
    if (n < 0) {
        return -(int64_t)errno;
    }
    if (msg.msg_namelen < sizeof(struct sockaddr_in) || peer.sin_family != AF_INET) {
        return -(int64_t)EAFNOSUPPORT;
    }
    if ((msg.msg_flags & MSG_TRUNC) != 0) {
        return -(int64_t)EMSGSIZE;
    }
    meta->peer_ip_u32 = ntohl(peer.sin_addr.s_addr);
    meta->peer_port = ntohs(peer.sin_port);
    meta->local_ip_u32 = 0;

    for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg); cmsg != NULL; cmsg = CMSG_NXTHDR(&msg, cmsg)) {
        if (cmsg->cmsg_level == IPPROTO_IP && cmsg->cmsg_type == IP_PKTINFO &&
            cmsg->cmsg_len >= CMSG_LEN(sizeof(struct in_pktinfo))) {
            struct in_pktinfo pi;
            memcpy(&pi, CMSG_DATA(cmsg), sizeof(pi));
            meta->local_ip_u32 = ntohl(pi.ipi_addr.s_addr);
        }
    }
    return (int64_t)n;
}

int64_t mrs_sendto_pktinfo(int32_t fd, const uint8_t *buf, uint64_t len,
                           uint32_t peer_ip, uint16_t peer_port, uint32_t src_ip) {
    struct sockaddr_in peer;
    memset(&peer, 0, sizeof(peer));
    peer.sin_family = AF_INET;
    peer.sin_port = htons(peer_port);
    peer.sin_addr.s_addr = htonl(peer_ip);

    uint8_t dummy = 0;
    const uint8_t *send_buf = buf;
    if (len == 0) {
        send_buf = &dummy;
    }
    if (send_buf == NULL) {
        return -(int64_t)EINVAL;
    }

    struct iovec iov;
    iov.iov_base = (void *)send_buf;
    iov.iov_len = (size_t)len;

    union {
        struct cmsghdr align;
        unsigned char buf[CMSG_SPACE(sizeof(struct in_pktinfo)) + 64];
    } cbuf;

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_name = &peer;
    msg.msg_namelen = sizeof(peer);
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;

    if (src_ip != 0) {
        memset(&cbuf, 0, sizeof(cbuf));
        msg.msg_control = cbuf.buf;
        msg.msg_controllen = CMSG_SPACE(sizeof(struct in_pktinfo));
        struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
        cmsg->cmsg_level = IPPROTO_IP;
        cmsg->cmsg_type = IP_PKTINFO;
        cmsg->cmsg_len = CMSG_LEN(sizeof(struct in_pktinfo));
        struct in_pktinfo pi;
        memset(&pi, 0, sizeof(pi));
        pi.ipi_spec_dst.s_addr = htonl(src_ip);
        memcpy(CMSG_DATA(cmsg), &pi, sizeof(pi));
    }

    ssize_t n;
    do {
        n = sendmsg(fd, &msg, MSG_NOSIGNAL);
    } while (n < 0 && errno == EINTR);
    if (n < 0) {
        return -(int64_t)errno;
    }
    return (int64_t)n;
}
