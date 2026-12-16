/*
 *  Copyright conserver.com, 2000
 *
 *  Maintainer/Enhancer: Bryan Stansell (bryan@conserver.com)
 *
 *  Copyright GNAC, Inc., 1998
 */

/*
 * This is a fake library interface to ptyd			    (mtr&ksb)
 *
 * Mike Rowan (mtr@mace.cc.purdue.edu)
 */

#include <compat.h>

#include <cutil.h>

/*
 * get a pty for the user
 *
 * this has been revamped rather heavily for 8.0.0.  i've taken ideas
 * from the xemacs and openssh distributions to get code that *should*
 * work on systems i have no access to.  thanks to those reference
 * packages, i think things are ok...hopefully it's true!
 */
static int GetPseudoTTY(STRING *slave, int *slaveFD) {
#if HAVE_OPENPTY
    int fd = -1;
    int sfd = -1;
    int opty = 0;
    char *pcName;
    sigset_t oldmask, newmask;

    sigemptyset(&newmask);
    sigaddset(&newmask, SIGCHLD);
    if (sigprocmask(SIG_BLOCK, &newmask, &oldmask) < 0)
        Error("GetPseudoTTY(): sigprocmask(SIG_BLOCK): %s", strerror(errno));

    opty = openpty(&fd, &sfd, NULL, NULL, NULL);

    if (sigprocmask(SIG_SETMASK, &oldmask, NULL) < 0)
        Error("GetPseudoTTY(): sigprocmask(SIG_SETMASK): %s", strerror(errno));

    if (opty != 0) {
        if (fd >= 0)
            close(fd);
        if (sfd >= 0)
            close(sfd);
        return -1;
    }
    if ((char *)0 == (pcName = ttyname(sfd))) {
        close(fd);
        close(sfd);
        return -1;
    }
    BuildString((char *)0, slave);
    BuildString(pcName, slave);

    *slaveFD = sfd;
    return fd;
#else
    int fd = -1;
    int sfd = -1;
    char *pcName;
    sigset_t oldmask, newmask;
    int c;
    /* clone list and idea stolen from xemacs distribution */
    static char *clones[] = {"/dev/ptmx",      /* Various systems */
                             "/dev/ptm/clone", /* HPUX */
                             "/dev/ptc",       /* AIX */
                             (char *)0};

    /* try to find the pty allocator */
    for (c = 0; clones[c] != (char *)0; c++) {
        if ((fd = open(clones[c], O_RDWR, 0)) >= 0)
            break;
    }
    if (fd < 0)
        return -1;

    sigemptyset(&newmask);
    sigaddset(&newmask, SIGCHLD);
    if (sigprocmask(SIG_BLOCK, &newmask, &oldmask) < 0)
        Error("GetPseudoTTY(): sigprocmask(SIG_BLOCK): %s", strerror(errno));

    grantpt(fd); /* change permission of slave */

    if (sigprocmask(SIG_SETMASK, &oldmask, NULL) < 0)
        Error("GetPseudoTTY(): sigprocmask(SIG_SETMASK): %s", strerror(errno));

    unlockpt(fd); /* unlock slave */

#if defined(_AIX)
    if ((pcName = ttyname(fd)) == (char *)0) {
        close(fd);
        return -1;
    }
#else
    if ((pcName = ptsname(fd)) == (char *)0) {
        close(fd);
        return -1;
    }
#endif

    /* go ahead and open the slave */
    if ((sfd = open(pcName, O_RDWR, 0)) < 0) {
        Error("GetPseudoTTY(): open(%s): %s", pcName, strerror(errno));
        close(fd);
        return -1;
    }

    BuildString((char *)0, slave);
    BuildString(pcName, slave);

    *slaveFD = sfd;
    return fd;
#endif /* HAVE_OPENPTY */
}

/*
 * get a pty using the GetPseudoTTY code above
 */
int FallBack(char **slave, int *sfd) {
    int fd;
    static STRING *pcTSlave = (STRING *)0;

    if (pcTSlave == (STRING *)0)
        pcTSlave = AllocString();

    if ((fd = GetPseudoTTY(pcTSlave, sfd)) == -1) {
        return -1;
    }
    if ((*slave) != (char *)0)
        free(*slave);
    if (((*slave) = StrDup(pcTSlave->string)) == (char *)0)
        OutOfMem();
    return fd;
}
