#define _GNU_SOURCE
#include <errno.h>
#include <netinet/in.h>
#include <netinet/udp.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>

#ifndef SOL_UDP
#define SOL_UDP 17
#endif
#ifndef UDP_SEGMENT
#define UDP_SEGMENT 103
#endif
#ifndef UDP_GRO
#define UDP_GRO 104
#endif

#define MIO_TX_MMSG_MAX 64u
#define MIO_RX_MMSG_MAX 32u
#define MIO_GSO_MAX_SEGS 64u
#define MIO_GSO_MAX_SEG_SIZE 2048u
// Safely below both IPv4 (65507) and IPv6 (65487) max UDP payload lengths.
#define MIO_GSO_MAX_BYTES 60000u

#define MIO_RX_FLAG_SKIP 1u

typedef struct {
    uint32_t off;
    uint32_t len;
    uint16_t port;
    uint16_t gro_size;
    uint8_t family;
    uint8_t flags;
    uint16_t pad;
    uint8_t ip[16];
} MioPktMeta;

typedef struct {
    uint32_t sent;
    int32_t err;
    uint32_t gso_disabled;
    uint32_t pad;
} MioSendRes;

_Static_assert(sizeof(MioPktMeta) == 32, "MioPktMeta must be 32 bytes");
_Static_assert(sizeof(MioSendRes) == 16, "MioSendRes must be 16 bytes");

static int mio_same_dest(const MioPktMeta *a, const MioPktMeta *b) {
    if (a->family != b->family || a->port != b->port) {
        return 0;
    }
    size_t n = (a->family == 6) ? 16u : 4u;
    return memcmp(a->ip, b->ip, n) == 0;
}

static socklen_t mio_fill_sockaddr(const MioPktMeta *m, struct sockaddr_storage *ss) {
    memset(ss, 0, sizeof(*ss));
    if (m->family == 4) {
        struct sockaddr_in *s4 = (struct sockaddr_in *)ss;
        s4->sin_family = AF_INET;
        s4->sin_port = htons(m->port);
        memcpy(&s4->sin_addr.s_addr, m->ip, 4);
        return (socklen_t)sizeof(*s4);
    }
    if (m->family == 6) {
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)ss;
        s6->sin6_family = AF_INET6;
        s6->sin6_port = htons(m->port);
        memcpy(&s6->sin6_addr.s6_addr, m->ip, 16);
        return (socklen_t)sizeof(*s6);
    }
    return 0;
}

static int mio_is_gso_unsupported(int err) {
    return err == EIO || err == EINVAL || err == ENOPROTOOPT || err == EOPNOTSUPP;
}

static int mio_is_would_block(int err) {
    return err == EAGAIN || err == EWOULDBLOCK || err == ENOBUFS;
}

int32_t mio_udp_enable_gro(int32_t fd) {
    if (fd < 0) {
        return -EINVAL;
    }
    int on = 1;
    return setsockopt(fd, IPPROTO_UDP, UDP_GRO, &on, (socklen_t)sizeof(on)) == 0 ? 0 : -errno;
}

int32_t mio_udp_send_batch(
    int32_t fd,
    const uint8_t *buf,
    uint64_t buf_len,
    const MioPktMeta *metas,
    uint32_t count,
    uint32_t use_gso,
    MioSendRes *res
) {
    if (res == NULL) {
        return -EINVAL;
    }
    res->sent = 0;
    res->err = 0;
    res->gso_disabled = 0;
    res->pad = 0;
    if (count == 0) {
        return 0;
    }
    if (fd < 0 || metas == NULL || (buf == NULL && buf_len > 0)) {
        res->err = EINVAL;
        return -EINVAL;
    }

    uint8_t dummy = 0;
    const uint8_t *base = (buf != NULL) ? buf : &dummy;
    int gso_ok = (use_gso != 0);

    struct mmsghdr hdrs[MIO_TX_MMSG_MAX];
    struct iovec iovs[MIO_TX_MMSG_MAX];
    struct sockaddr_storage addrs[MIO_TX_MMSG_MAX];
    union {
        struct cmsghdr align;
        unsigned char buf[CMSG_SPACE(sizeof(uint16_t))];
    } cbufs[MIO_TX_MMSG_MAX];
    uint32_t run_pkts[MIO_TX_MMSG_MAX];

    uint32_t idx = 0;
    while (idx < count) {
        uint32_t nmsgs = 0;
        uint32_t cur = idx;
        while (cur < count && nmsgs < MIO_TX_MMSG_MAX) {
            const MioPktMeta *first = &metas[cur];
            if ((uint64_t)first->off > buf_len || (uint64_t)first->len > buf_len - (uint64_t)first->off) {
                res->sent = idx;
                res->err = EINVAL;
                return -EINVAL;
            }
            socklen_t slen = mio_fill_sockaddr(first, &addrs[nmsgs]);
            if (slen == 0) {
                res->sent = idx;
                res->err = EAFNOSUPPORT;
                return -EAFNOSUPPORT;
            }

            uint32_t seg_size = first->len;
            uint32_t total = seg_size;
            uint32_t run = 1;
            if (gso_ok && seg_size > 0 && seg_size <= MIO_GSO_MAX_SEG_SIZE) {
                while (cur + run < count && run < MIO_GSO_MAX_SEGS) {
                    const MioPktMeta *next = &metas[cur + run];
                    if ((uint64_t)next->off > buf_len || (uint64_t)next->len > buf_len - (uint64_t)next->off) {
                        break;
                    }
                    if (next->off != first->off + total) {
                        break;
                    }
                    if (next->len == 0 || next->len > seg_size) {
                        break;
                    }
                    if (total + next->len > MIO_GSO_MAX_BYTES) {
                        break;
                    }
                    if (!mio_same_dest(first, next)) {
                        break;
                    }
                    total += next->len;
                    run++;
                    if (next->len < seg_size) {
                        // Only the final segment in a UDP_SEGMENT burst may be shorter.
                        break;
                    }
                }
            }

            iovs[nmsgs].iov_base = (total == 0) ? (void *)&dummy : (void *)(base + first->off);
            iovs[nmsgs].iov_len = (size_t)total;

            memset(&hdrs[nmsgs], 0, sizeof(hdrs[nmsgs]));
            hdrs[nmsgs].msg_hdr.msg_name = &addrs[nmsgs];
            hdrs[nmsgs].msg_hdr.msg_namelen = slen;
            hdrs[nmsgs].msg_hdr.msg_iov = &iovs[nmsgs];
            hdrs[nmsgs].msg_hdr.msg_iovlen = 1;

            if (run > 1) {
                memset(&cbufs[nmsgs], 0, sizeof(cbufs[nmsgs]));
                hdrs[nmsgs].msg_hdr.msg_control = cbufs[nmsgs].buf;
                hdrs[nmsgs].msg_hdr.msg_controllen = CMSG_SPACE(sizeof(uint16_t));
                struct cmsghdr *cmsg = CMSG_FIRSTHDR(&hdrs[nmsgs].msg_hdr);
                cmsg->cmsg_level = SOL_UDP;
                cmsg->cmsg_type = UDP_SEGMENT;
                cmsg->cmsg_len = CMSG_LEN(sizeof(uint16_t));
                uint16_t gso_u16 = (uint16_t)seg_size;
                memcpy(CMSG_DATA(cmsg), &gso_u16, sizeof(gso_u16));
            }

            run_pkts[nmsgs] = run;
            cur += run;
            nmsgs++;
        }

        int n;
        do {
            n = sendmmsg(fd, hdrs, nmsgs, MSG_DONTWAIT | MSG_NOSIGNAL);
        } while (n < 0 && errno == EINTR);

        if (n < 0) {
            int err = errno;
            if (gso_ok && run_pkts[0] > 1 && mio_is_gso_unsupported(err)) {
                gso_ok = 0;
                res->gso_disabled = 1;
                continue;
            }
            res->sent = idx;
            res->err = mio_is_would_block(err) ? EAGAIN : err;
            return (int32_t)idx;
        }

        for (int k = 0; k < n; k++) {
            idx += run_pkts[k];
        }
        if ((uint32_t)n < nmsgs) {
            // sendmmsg stopped early (either EAGAIN or an error on hdrs[n]).
            // If hdrs[n] was a GSO run, retry starting at idx so we observe its
            // exact errno and can fall back to plain sendmmsg on EIO/EINVAL.
            if (n > 0 && gso_ok && run_pkts[n] > 1) {
                continue;
            }
            res->sent = idx;
            res->err = EAGAIN;
            return (int32_t)idx;
        }
    }

    res->sent = idx;
    res->err = 0;
    return (int32_t)idx;
}

int32_t mio_udp_recv_batch(
    int32_t fd,
    uint8_t *buf,
    uint64_t buf_len,
    uint32_t slot_stride,
    MioPktMeta *metas,
    uint32_t max_msgs
) {
    if (fd < 0 || buf == NULL || metas == NULL || slot_stride == 0) {
        return -EINVAL;
    }
    if (max_msgs == 0) {
        return 0;
    }
    if (max_msgs > MIO_RX_MMSG_MAX) {
        max_msgs = MIO_RX_MMSG_MAX;
    }
    if ((uint64_t)max_msgs * (uint64_t)slot_stride > buf_len) {
        return -EINVAL;
    }

    struct mmsghdr hdrs[MIO_RX_MMSG_MAX];
    struct iovec iovs[MIO_RX_MMSG_MAX];
    struct sockaddr_storage addrs[MIO_RX_MMSG_MAX];
    union {
        struct cmsghdr align;
        unsigned char buf[CMSG_SPACE(sizeof(uint32_t)) + 32];
    } cbufs[MIO_RX_MMSG_MAX];

    for (uint32_t i = 0; i < max_msgs; i++) {
        iovs[i].iov_base = buf + (uint64_t)i * (uint64_t)slot_stride;
        iovs[i].iov_len = (size_t)slot_stride;
        memset(&hdrs[i], 0, sizeof(hdrs[i]));
        hdrs[i].msg_hdr.msg_name = &addrs[i];
        hdrs[i].msg_hdr.msg_namelen = (socklen_t)sizeof(addrs[i]);
        hdrs[i].msg_hdr.msg_iov = &iovs[i];
        hdrs[i].msg_hdr.msg_iovlen = 1;
        hdrs[i].msg_hdr.msg_control = cbufs[i].buf;
        hdrs[i].msg_hdr.msg_controllen = sizeof(cbufs[i].buf);
    }

    int n;
    do {
        n = recvmmsg(fd, hdrs, max_msgs, MSG_DONTWAIT, NULL);
    } while (n < 0 && errno == EINTR);

    if (n < 0) {
        int err = errno;
        if (err == EAGAIN || err == EWOULDBLOCK) {
            return 0;
        }
        return -err;
    }

    for (int i = 0; i < n; i++) {
        MioPktMeta *m = &metas[i];
        memset(m, 0, sizeof(*m));
        m->off = (uint32_t)i * slot_stride;

        unsigned int mlen = hdrs[i].msg_len;
        if ((hdrs[i].msg_hdr.msg_flags & MSG_TRUNC) != 0 || mlen > slot_stride) {
            m->flags = MIO_RX_FLAG_SKIP;
            continue;
        }

        socklen_t alen = hdrs[i].msg_hdr.msg_namelen;
        if (addrs[i].ss_family == AF_INET && alen >= (socklen_t)sizeof(struct sockaddr_in)) {
            const struct sockaddr_in *s4 = (const struct sockaddr_in *)&addrs[i];
            m->family = 4;
            m->port = ntohs(s4->sin_port);
            memcpy(m->ip, &s4->sin_addr.s_addr, 4);
        } else if (addrs[i].ss_family == AF_INET6 && alen >= (socklen_t)sizeof(struct sockaddr_in6)) {
            const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)&addrs[i];
            m->family = 6;
            m->port = ntohs(s6->sin6_port);
            memcpy(m->ip, &s6->sin6_addr.s6_addr, 16);
        } else {
            m->flags = MIO_RX_FLAG_SKIP;
            continue;
        }

        m->len = (uint32_t)mlen;
        for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&hdrs[i].msg_hdr);
             cmsg != NULL;
             cmsg = CMSG_NXTHDR(&hdrs[i].msg_hdr, cmsg)) {
            if (cmsg->cmsg_level == SOL_UDP && cmsg->cmsg_type == UDP_GRO) {
                uint32_t gs = 0;
                if (cmsg->cmsg_len >= CMSG_LEN(sizeof(uint32_t))) {
                    memcpy(&gs, CMSG_DATA(cmsg), sizeof(uint32_t));
                } else if (cmsg->cmsg_len >= CMSG_LEN(sizeof(uint16_t))) {
                    uint16_t gs16 = 0;
                    memcpy(&gs16, CMSG_DATA(cmsg), sizeof(uint16_t));
                    gs = gs16;
                }
                if (gs > 0 && gs < mlen && gs <= 65535u) {
                    m->gro_size = (uint16_t)gs;
                }
            }
        }
    }

    return n;
}