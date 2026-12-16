#include <config.h>

/* things everything seems to need */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <errno.h>
#include <limits.h>
#include <time.h>
#include <sys/types.h>
#include <sys/param.h>
#include <sys/time.h>
#include <sys/select.h>
#include <sys/wait.h>
#include <sys/socket.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/un.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <ctype.h>
#include <signal.h>

/* If, when processing a logfile for replaying the last N lines,
 * we end up seeing more than MAXREPLAYLINELEN characters in a line,
 * abort processing and display the data.  Why?  There could be some
 * very large logfiles and very long lines and we'd chew up lots of
 * memory and send a LOT of data down to the client - all potentially
 * bad.  If there's a line over this in size, would you really want to
 * see the whole thing (and possibly others)?
 */
#if !defined(MAXREPLAYLINELEN)
#define MAXREPLAYLINELEN 10000
#endif

/* the default escape sequence used to give meta commands
 */
#if !defined(DEFATTN)
#define DEFATTN '\005'
#endif
#if !defined(DEFESC)
#define DEFESC 'c'
#endif

/* set the default length of the replay functions
 * DEFREPLAY for 'r'
 * DEFPLAYBACK for 'p'
 */
#if !defined(DEFREPLAY)
#define DEFREPLAY 20
#endif
#if !defined(PLAYBACK)
#define DEFPLAYBACK 60
#endif

/* For legacy compile-time setting of the port...
 */
#if !defined(DEFPORT)
#if defined(SERVICENAME)
#define DEFPORT SERVICENAME
#else
#if defined(PORTNUMBER)
#define DEFPORT PORTNUMBER
#else
#define DEFPORT "conserver"
#endif
#endif
#endif

#ifdef HAVE_SYS_IOCTL_H
#include <sys/ioctl.h>
#endif

#include <termios.h>

#ifdef HAVE_STROPTS_H
#include <stropts.h>
#endif

#if HAVE_SYSEXITS_H
#include <sysexits.h>
#else
#define EX_OK 0
#define EX_UNAVAILABLE 69
#define EX_TEMPFAIL 75
#endif

#if !HAVE_HSTRERROR
#define hstrerror(Me) "host lookup error"
#endif

#if HAVE_SHADOW_H
#include <shadow.h>
#endif

#ifdef HAVE_CRYPT_H
#include <crypt.h>
#endif

#ifdef HAVE_GETOPT_H
#include <getopt.h>
#endif

#ifdef HAVE_PTY_H
#include <pty.h>
#endif

#ifdef HAVE_LIBUTIL_H
#include <libutil.h>
#endif

#ifdef HAVE_UTIL_H
#include <util.h>
#endif

/*
 * IUCLC, OLCUC and XCASE were removed from IEEE Std 1003.1-200x
 *  as legacy definitions.
 */
#ifndef IUCLC
#define IUCLC 0
#endif
#ifndef OLCUC
#define OLCUC 0
#endif
#ifndef XCASE
#define XCASE 0
#endif
/* Some systems don't have OFILL or *DLY. */
#ifndef OFILL
#define OFILL 0
#endif
#ifndef NLDLY
#define NLDLY 0
#endif
#ifndef CRDLY
#define CRDLY 0
#endif
#ifndef TABDLY
#define TABDLY 0
#endif
#ifndef BSDLY
#define BSDLY 0
#endif
#ifndef ONOCR
#define ONOCR 0
#endif
#ifndef ONLRET
#define ONLRET 0
#endif

/* setup a conditional debugging line */
#ifndef CONDDEBUG
#define CONDDEBUG(line)                                                        \
    if (fDebug) {                                                              \
        debugFileName = __FILE__;                                              \
        debugLineNo = __LINE__;                                                \
        Debug line;                                                            \
    }
#endif

#if HAVE_DMALLOC
#include <dmalloc.h>
#endif

#if HAVE_FREEIPMI
#include <ipmiconsole.h>
#endif

#ifndef INADDR_STYPE
#if USE_IPV6
#define INADDR_STYPE struct sockaddr_storage
#else
#define INADDR_STYPE struct in_addr
#endif
#endif

#ifndef SOCKADDR_STYPE
#if USE_IPV6
#define SOCKADDR_STYPE struct sockaddr_storage
#else
#define SOCKADDR_STYPE struct sockaddr_in
#endif
#endif
