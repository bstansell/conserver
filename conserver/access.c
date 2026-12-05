/*
 *  Copyright conserver.com, 2000
 *
 *  Maintainer/Enhancer: Bryan Stansell (bryan@conserver.com)
 *
 *  Copyright GNAC, Inc., 1998
 */

/*
 * Copyright 1992 Purdue Research Foundation, West Lafayette, Indiana
 * 47907.  All rights reserved.
 *
 * Written by Kevin S Braunsdorf, ksb@cc.purdue.edu, purdue!ksb
 *
 * This software is not subject to any license of the American Telephone
 * and Telegraph Company or the Regents of the University of California.
 *
 * Permission is granted to anyone to use this software for any purpose on
 * any computer system, and to alter it and redistribute it freely, subject
 * to the following restrictions:
 *
 * 1. Neither the authors nor Purdue University are responsible for any
 *    consequences of the use of this software.
 *
 * 2. The origin of this software must not be misrepresented, either by
 *    explicit claim or by omission.  Credit to the authors and Purdue
 *    University must appear in documentation and sources.
 *
 * 3. Altered versions must be plainly marked as such, and must not be
 *    misrepresented as being the original software.
 *
 * 4. This notice may not be removed or altered.
 */

#include <compat.h>

#include <cutil.h>
#include <access.h>
#include <consent.h>
#include <client.h>
#include <group.h>
#include <readcfg.h>
#include <main.h>

#if USE_IPV6
#include <net/if.h>
#include <ifaddrs.h>
#include <sys/socket.h>
#include <netdb.h>
#endif

/* Compare an Internet address (IPv4 expected), with an address pattern
 * passed as a character string representing an address in the Internet
 * standard `.' notation, optionally followed by a slash and an integer
 * specifying the number of bits in the network portion of the address
 * (the netmask size). If not specified explicitly, the netmask size used
 * is that implied by the address class. If either the netmask is specified
 * explicitly, or the local network address part of the pattern is zero,
 * then only the network number parts of the addresses are compared;
 * otherwise the entire addresses are compared.
 *
 * Returns 0 if the addresses match, else returns 1.
 */
int AddrCmp(struct in_addr *addr, char *pattern) {
    in_addr_t hostaddr, pattern_addr, netmask;
    char *p, *slash_posn;
    static STRING *buf = (STRING *)0;
#if HAVE_INET_ATON
    struct in_addr inetaddr;
#endif

    if (buf == (STRING *)0)
        buf = AllocString();
    slash_posn = strchr(pattern, '/');
    if (slash_posn != NULL) {
        BuildString((char *)0, buf);
        BuildString(pattern, buf);
        buf->string[slash_posn - pattern] = '\0'; /* isolate the address */
        p = buf->string;
    } else
        p = pattern;

#if HAVE_INET_ATON
    if (inet_aton(p, &inetaddr) == 0)
        return 1;
    pattern_addr = inetaddr.s_addr;
#else
    pattern_addr = inet_addr(p);
    if (pattern_addr == (in_addr_t)(-1))
        return 1; /* malformed address */
#endif

    if (slash_posn) {
        /* convert explicit netmask */
        int mask_bits = atoi(slash_posn + 1);
        for (netmask = 0; mask_bits > 0; --mask_bits)
            netmask = 0x80000000 | (netmask >> 1);
    } else {
        /* netmask implied by address class */
        in_addr_t ia = ntohl(pattern_addr);
        if (IN_CLASSA(ia))
            netmask = IN_CLASSA_NET;
        else if (IN_CLASSB(ia))
            netmask = IN_CLASSB_NET;
        else if (IN_CLASSC(ia))
            netmask = IN_CLASSC_NET;
        else
            return 1; /* unsupported address class */
    }
    netmask = htonl(netmask);
    if (~netmask & pattern_addr)
        netmask = 0xffffffff; /* compare entire addresses */
    hostaddr = addr->s_addr;

    CONDDEBUG((1, "AddrCmp(): host=%lx(%lx/%lx) acl=%lx(%lx/%lx)",
               hostaddr & netmask, hostaddr, netmask, pattern_addr & netmask,
               pattern_addr, netmask));
    return (hostaddr & netmask) != (pattern_addr & netmask);
}

#if USE_IPV6
/* If ss holds an IPv4-mapped IPv6 address (::ffff:a.b.c.d, which a
 * dual-stack listener reports for IPv4 clients), rewrite it in place as a
 * plain IPv4 address, so it compares equal to IPv4 access list entries.
 */
static void UnmapAddr(struct sockaddr_storage *ss) {
    struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)ss;
    struct sockaddr_in sin;

    if (ss->ss_family != AF_INET6 || !IN6_IS_ADDR_V4MAPPED(&sin6->sin6_addr))
        return;
    memset(&sin, 0, sizeof(sin));
#if HAVE_SA_LEN
    sin.sin_len = sizeof(sin);
#endif
    sin.sin_family = AF_INET;
    sin.sin_port = sin6->sin6_port;
    memcpy(&sin.sin_addr, &sin6->sin6_addr.s6_addr[12], sizeof(sin.sin_addr));
    memset(ss, 0, sizeof(*ss));
    memcpy(ss, &sin, sizeof(sin));
}

/* the length of the sockaddr in ss, by address family */
static socklen_t AddrLen(struct sockaddr_storage *ss) {
    if (ss->ss_family == AF_INET)
        return sizeof(struct sockaddr_in);
    if (ss->ss_family == AF_INET6)
        return sizeof(struct sockaddr_in6);
    return sizeof(*ss);
}

/* Return 1 if a and b are the same host address.  An IPv6 scope
 * (fe80::1%eth0) only has to match when both addresses have one.
 */
static int SameAddr(struct sockaddr_storage *a, struct sockaddr_storage *b) {
    if (a->ss_family != b->ss_family)
        return 0;
    if (a->ss_family == AF_INET)
        return memcmp(&((struct sockaddr_in *)a)->sin_addr,
                      &((struct sockaddr_in *)b)->sin_addr,
                      sizeof(struct in_addr)) == 0;
    if (a->ss_family == AF_INET6) {
        struct sockaddr_in6 *a6 = (struct sockaddr_in6 *)a;
        struct sockaddr_in6 *b6 = (struct sockaddr_in6 *)b;
        if (memcmp(&a6->sin6_addr, &b6->sin6_addr, sizeof(struct in6_addr)) !=
            0)
            return 0;
        return a6->sin6_scope_id == 0 || b6->sin6_scope_id == 0 ||
               a6->sin6_scope_id == b6->sin6_scope_id;
    }
    return 0;
}

/* Return 1 if the access list entry who, a hostname or a numeric address,
 * resolves to addr.  Like the IPv4 code, names are looked up forward, so
 * the client's reverse DNS isn't trusted here.
 */
static int HostMatch(struct sockaddr_storage *addr, char *who) {
    struct addrinfo hints, *res, *rp;
    struct sockaddr_storage ss;
    int error, match = 0;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    error = getaddrinfo(who, NULL, &hints, &res);
    if (error) {
        Error("AccType(): getaddrinfo(%s): %s", who, gai_strerror(error));
        return 0;
    }
    for (rp = res; rp != NULL && !match; rp = rp->ai_next) {
        if (rp->ai_addrlen > sizeof(ss))
            continue;
        memset(&ss, 0, sizeof(ss));
        memcpy(&ss, rp->ai_addr, rp->ai_addrlen);
        UnmapAddr(&ss);
        match = SameAddr(addr, &ss);
    }
    freeaddrinfo(res);
    return match;
}

#if TRUST_REVERSE_DNS
/* Return 1 if who is name or one of its parent domains, so that
 *    allowed conserver.com;
 * matches host.conserver.com, as the IPv4 code does.
 */
static int DomainMatch(char *name, char *who) {
    while (name != (char *)0) {
        CONDDEBUG((1, "AccType(): name=%s", name));
        if (strcasecmp(name, who) == 0)
            return 1;
        name = strchr(name, '.');
        if (name != (char *)0)
            name++;
    }
    return 0;
}
#endif
#endif /* USE_IPV6 */

/* return the access type for a given host entry			(ksb)
 */
char AccType(INADDR_STYPE *addr, char **peername) {
    ACCESS *pACtmp;
    char ret;
#if USE_IPV6
    int error, named;
    char host[NI_MAXHOST];
    char ipaddr[NI_MAXHOST];
    struct sockaddr_storage peer;
#else
    socklen_t so;
    struct hostent *he = (struct hostent *)0;
    int a;
#if TRUST_REVERSE_DNS
    char **revNames = (char **)0;
#endif

    CONDDEBUG((1, "AccType(): ip=%s", inet_ntoa(*addr)));
#endif /* USE_IPV6 */

    ret = config->defaultaccess;

#if USE_IPV6
    /*
     * XXX IPv4 should use getnameinfo() et al as well
     * (if available, they are in IEEE Std 1003.1g-2000)
     */
    memcpy(&peer, addr, sizeof(peer));
    UnmapAddr(&peer);
    named = 0;
    error = getnameinfo((struct sockaddr *)&peer, AddrLen(&peer), ipaddr,
                        sizeof(ipaddr), NULL, 0, NI_NUMERICHOST);
    if (error) {
        Error("AccType(): getnameinfo failed: %s", gai_strerror(error));
        goto common_ret;
    }
    CONDDEBUG((1, "AccType(): ip=%s (%s)", ipaddr,
               peer.ss_family == AF_UNSPEC  ? "AF_UNSPEC"
               : peer.ss_family == AF_LOCAL ? "AF_LOCAL"
               : peer.ss_family == AF_INET  ? "AF_INET"
               : peer.ss_family == AF_INET6 ? "AF_INET6"
                                            : "IF_???"));

    named = getnameinfo((struct sockaddr *)&peer, AddrLen(&peer), host,
                        sizeof(host), NULL, 0, NI_NAMEREQD) == 0;
    if (named) {
        CONDDEBUG((1, "AccType(): host=%s", host));
    } else
        StrCpy(host, ipaddr, sizeof(host));

    for (pACtmp = pACList; pACtmp != (ACCESS *)0; pACtmp = pACtmp->pACnext) {
        CONDDEBUG(
            (1, "AccType(): who=%s, trust=%c", pACtmp->pcwho, pACtmp->ctrust));
        if (pACtmp->isCIDR != 0) {
            if (peer.ss_family == AF_INET &&
                AddrCmp(&(((struct sockaddr_in *)&peer)->sin_addr),
                        pACtmp->pcwho) == 0) {
                ret = pACtmp->ctrust;
                goto common_ret;
            }
            continue;
        }

        if (HostMatch(&peer, pACtmp->pcwho)) {
            CONDDEBUG((1, "AccType(): match for ip=%s", ipaddr));
            ret = pACtmp->ctrust;
            goto common_ret;
        }

#if TRUST_REVERSE_DNS
        if (named && DomainMatch(host, pACtmp->pcwho)) {
            CONDDEBUG((1, "AccType(): match for host=%s", host));
            ret = pACtmp->ctrust;
            goto common_ret;
        }
#endif
    }
common_ret:
    if (config->loghostnames == FLAGTRUE && !error)
        *peername = StrDup(host);
#else /* !USE_IPV6 */
    so = sizeof(*addr);
#if TRUST_REVERSE_DNS
    /* if we trust reverse dns, we get the names associated with
     * the address we're checking and then check each of those
     * against the access list entries (below).
     */
    if ((he = gethostbyaddr((char *)addr, so, AF_INET)) ==
        (struct hostent *)0) {
        Error("AccType(): gethostbyaddr(%s): %s", inet_ntoa(*addr),
              hstrerror(h_errno));
    } else {
        char *hname;
        if (he->h_name != (char *)0) {
            /* count up the number of names */
            for (a = 0, hname = he->h_aliases[a]; hname != (char *)0;
                 hname = he->h_aliases[++a])
                ;
            a += 2; /* h_name + (char *)0 */
            /* now duplicate them */
            if ((revNames = (char **)calloc(a, sizeof(char *))) != (char **)0) {
                for (hname = he->h_name, a = 0; hname != (char *)0;
                     hname = he->h_aliases[a++]) {
                    if ((revNames[a] = StrDup(hname)) == (char *)0)
                        break;
                    CONDDEBUG((1, "AccType(): revNames[%d]='%s'", a, hname));
                }
            }
        }
    }
#endif

    for (pACtmp = pACList; pACtmp != (ACCESS *)0; pACtmp = pACtmp->pACnext) {
        CONDDEBUG(
            (1, "AccType(): who=%s, trust=%c", pACtmp->pcwho, pACtmp->ctrust));
        if (pACtmp->isCIDR != 0) {
            if (AddrCmp(addr, pACtmp->pcwho) == 0) {
                ret = pACtmp->ctrust;
                goto common_ret;
            }
            continue;
        }

        if ((he = gethostbyname(pACtmp->pcwho)) == (struct hostent *)0) {
            Error("AccType(): gethostbyname(%s): %s", pACtmp->pcwho,
                  hstrerror(h_errno));
        } else if (4 != he->h_length || AF_INET != he->h_addrtype) {
            Error(
                "AccType(): gethostbyname(%s): wrong address size (4 != %d) or address family (%d != %d)",
                pACtmp->pcwho, he->h_length, AF_INET, he->h_addrtype);
        } else {
            for (a = 0; he->h_addr_list[a] != (char *)0; a++) {
                CONDDEBUG((1, "AccType(): addr=%s",
                           inet_ntoa(*(struct in_addr *)(he->h_addr_list[a]))));
                if (
#if HAVE_MEMCMP
                    memcmp(&(addr->s_addr), he->h_addr_list[a], he->h_length)
#else
                    bcmp(&(addr->s_addr), he->h_addr_list[a], he->h_length)
#endif
                    == 0) {
                    ret = pACtmp->ctrust;
                    goto common_ret;
                }
            }
        }
#if TRUST_REVERSE_DNS
        /* we chop bits off client names so that we can put domain
         * names in access lists or even top-level domains.
         *    allowed conserver.com, net;
         * this allows anything from conserver.com and anything in
         * the .net top-level.  without TRUST_REVERSE_DNS, those names
         * better map to ip addresses for them to take effect.
         */
        if (revNames != (char **)0) {
            char *pcName;
            int wlen;
            int len;
            wlen = strlen(pACtmp->pcwho);
            for (a = 0; revNames[a] != (char *)0; a++) {
                for (pcName = revNames[a], len = strlen(pcName); len >= wlen;
                     len = strlen(++pcName)) {
                    CONDDEBUG((1, "AccType(): name=%s", pcName));
                    if (strcasecmp(pcName, pACtmp->pcwho) == 0) {
                        if (peername != (char **)0)
                            *peername = StrDup(revNames[a]);
                        ret = pACtmp->ctrust;
                        goto common_ret2;
                    }
                    pcName = strchr(pcName, '.');
                    if (pcName == (char *)0)
                        break;
                }
            }
        }
#endif
    }

common_ret:
    if (config->loghostnames == FLAGTRUE && peername != (char **)0) {
#if TRUST_REVERSE_DNS
        if (revNames != (char **)0 && revNames[0] != (char *)0)
            *peername = StrDup(revNames[0]);
#else
        if ((he = gethostbyaddr((char *)addr, so, AF_INET)) !=
            (struct hostent *)0) {
            *peername = StrDup(he->h_name);
        }
#endif
    }
#if TRUST_REVERSE_DNS
common_ret2:
    if (revNames != (char **)0) {
        for (a = 0; revNames[a] != (char *)0; a++)
            free(revNames[a]);
        free(revNames);
    }
#endif
#endif /* USE_IPV6 */
    return ret;
}

void SetDefAccess(
#if USE_IPV6
    void
#else
    struct in_addr *pAddr, char *pHost
#endif
) {
    ACCESS *a;
#if USE_IPV6
    int error;
    char addr[NI_MAXHOST];
    struct ifaddrs *myAddrs, *ifa;
#endif /* USE_IPV6 */

    while (pACList != (ACCESS *)0) {
        a = pACList->pACnext;
        DestroyAccessList(pACList);
        pACList = a;
    }

#if USE_IPV6
    /* get list of all addresses on system */
    error = getifaddrs(&myAddrs);
    if (error) {
        Error("SetDefAccess(): getifaddrs: %s", strerror(errno));
        return;
    }

    for (ifa = myAddrs; ifa != NULL; ifa = ifa->ifa_next) {
        /* skip interfaces without address or in down state */
        if (ifa->ifa_addr == NULL || !(ifa->ifa_flags & IFF_UP))
            continue;

        error = getnameinfo(ifa->ifa_addr, sizeof(struct sockaddr_storage),
                            addr, sizeof(addr), NULL, 0, NI_NUMERICHOST);
        if (error)
            continue;

        if ((a = (ACCESS *)calloc(1, sizeof(ACCESS))) == (ACCESS *)0)
            OutOfMem();
        if ((a->pcwho = StrDup(addr)) == (char *)0)
            OutOfMem();

        a->ctrust = config->defaultaccess;
        a->pACnext = pACList;
        pACList = a;

        CONDDEBUG((1, "SetDefAccess(): trust=%c, who=%s", pACList->ctrust,
                   pACList->pcwho));
    }
    freeifaddrs(myAddrs);
#elif USE_UNIX_DOMAIN_SOCKETS
    if ((pACList = (ACCESS *)calloc(1, sizeof(ACCESS))) == (ACCESS *)0)
        OutOfMem();
    if ((pACList->pcwho = StrDup("127.0.0.1")) == (char *)0)
        OutOfMem();
    pACList->ctrust = config->defaultaccess;
    CONDDEBUG((1, "SetDefAccess(): trust=%c, who=%s", pACList->ctrust,
               pACList->pcwho));
#else
    while (pAddr->s_addr != (in_addr_t)0) {
        char *addr;

        addr = inet_ntoa(*pAddr);
        if ((a = (ACCESS *)calloc(1, sizeof(ACCESS))) == (ACCESS *)0)
            OutOfMem();
        if ((a->pcwho = StrDup(addr)) == (char *)0)
            OutOfMem();
        a->ctrust = config->defaultaccess;
        a->pACnext = pACList;
        pACList = a;

        CONDDEBUG((1, "SetDefAccess(): trust=%c, who=%s", pACList->ctrust,
                   pACList->pcwho));
        pAddr++;
    }
#endif
}

void DestroyAccessList(ACCESS *pACList) {
    if (pACList == (ACCESS *)0)
        return;
    if (pACList->pcwho != (char *)0)
        free(pACList->pcwho);
    free(pACList);
}
