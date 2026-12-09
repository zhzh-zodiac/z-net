// Use the target SDK's socket_fdinfo layout, including its protocol union.
#include <arpa/inet.h>
#include <errno.h>
#include <libproc.h>
#include <netinet/in.h>
#include <string.h>

int znet_proc_is_inet_socket(int pid, int fd) {
    struct socket_fdinfo info = {0};
    int size = proc_pidfdinfo(pid, fd, PROC_PIDFDSOCKETINFO, &info, sizeof(info));
    if (size != (int)sizeof(info))
        return 0;

    const struct socket_info *socket = &info.psi;
    return (socket->soi_family == AF_INET || socket->soi_family == AF_INET6) &&
           (socket->soi_kind == SOCKINFO_TCP || socket->soi_kind == SOCKINFO_IN);
}

int znet_proc_socket(int pid, int fd, int protocol, int family, uint8_t *local,
                     uint8_t *remote, uint16_t *ports) {
    struct socket_fdinfo info = {0};
    errno = 0;
    int size = proc_pidfdinfo(pid, fd, PROC_PIDFDSOCKETINFO, &info, sizeof(info));
    if (size <= 0)
        return -(errno != 0 ? errno : EIO);
    if (size != (int)sizeof(info))
        return -EIO;

    const struct socket_info *socket = &info.psi;
    if (socket->soi_protocol != protocol ||
        (socket->soi_family != AF_INET && socket->soi_family != AF_INET6))
        return 0;

    const struct in_sockinfo *inet;
    if (socket->soi_kind == SOCKINFO_TCP && protocol == IPPROTO_TCP)
        inet = &socket->soi_proto.pri_tcp.tcpsi_ini;
    else if (socket->soi_kind == SOCKINFO_IN && protocol == IPPROTO_UDP)
        inet = &socket->soi_proto.pri_in;
    else
        return 0;

    ports[0] = ntohs((uint16_t)inet->insi_lport);
    ports[1] = ntohs((uint16_t)inet->insi_fport);
    if ((inet->insi_vflag & INI_IPV4) &&
        (family == AF_INET || !(inet->insi_vflag & INI_IPV6))) {
        memcpy(local, &inet->insi_laddr.ina_46.i46a_addr4, 4);
        memcpy(remote, &inet->insi_faddr.ina_46.i46a_addr4, 4);
        return AF_INET;
    }
    if (inet->insi_vflag & INI_IPV6) {
        memcpy(local, &inet->insi_laddr.ina_6, 16);
        memcpy(remote, &inet->insi_faddr.ina_6, 16);
        return AF_INET6;
    }
    return 0;
}
