/*
 *  Copyright conserver.com, 2000
 *
 *  Maintainer/Enhancer: Bryan Stansell (bryan@conserver.com)
 *
 *  Copyright GNAC, Inc., 1998
 */

/*
 * Copyright (c) 1990 The Ohio State University.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms are permitted
 * provided that: (1) source distributions retain this entire copyright
 * notice and comment, and (2) distributions including binaries display
 * the following acknowledgement:  ``This product includes software
 * developed by The Ohio State University and its contributors''
 * in the documentation or other materials provided with the distribution
 * and in all advertising materials mentioning features or use of this
 * software. Neither the name of the University nor the names of its
 * contributors may be used to endorse or promote products derived
 * from this software without specific prior written permission.
 * THIS SOFTWARE IS PROVIDED ``AS IS'' AND WITHOUT ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, WITHOUT LIMITATION, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE.
 */

#include <compat.h>

#include <pwd.h>

#include <cutil.h>
#include <consent.h>
#include <client.h>
#include <group.h>
#include <access.h>
#include <master.h>
#include <readcfg.h>
#include <version.h>

#include <dirent.h>
#if HAVE_OPENSSL
#include <openssl/opensslv.h>
#endif
#if HAVE_GSSAPI
#include <gssapi/gssapi.h>
#endif

int fAll = 0, fNoinit = 0, fVersion = 0, fStrip = 0, fReopen = 0,
    fNoautoreup = 0, fSyntaxOnly = 0;

char *pcConfig = CONFIGFILE;
int cMaxMemb = MAXMEMB;
#if USE_IPV6
struct addrinfo *bindAddr = (struct addrinfo *)0;
struct addrinfo *bindBaseAddr = (struct addrinfo *)0;
#else
in_addr_t bindAddr = INADDR_ANY;
unsigned short bindPort;
unsigned short bindBasePort;
struct sockaddr_in in_port;
#endif
static STRING *startedMsg = (STRING *)0;
CONFIG *optConf = (CONFIG *)0;
CONFIG *config = (CONFIG *)0;
char *interface = (char *)0;
CONFIG defConfig = {(STRING *)0,
                    FLAGTRUE,
                    'r',
                    FLAGFALSE,
                    LOGFILEPATH,
                    PASSWDFILE,
                    DEFPORT,
                    FLAGTRUE,
                    FLAGTRUE,
                    0,
                    DEFBASEPORT,
                    (char *)0,
                    0,
                    0
#if HAVE_SETPROCTITLE
                    ,
                    FLAGFALSE
#endif
#if HAVE_OPENSSL
                    ,
                    (char *)0,
                    FLAGTRUE,
                    FLAGFALSE,
                    (char *)0
#endif
};

CONSFILE *unifiedlog = (CONSFILE *)0;

#if HAVE_DMALLOC && DMALLOC_MARK_MAIN
unsigned long dmallocMarkMain = 0;
#endif

#if HAVE_OPENSSL
SSL_CTX *ctx = (SSL_CTX *)0;

/* returns 1 if ok */
static int SetupDH(void) {
#ifdef SSL_CTX_set_dh_auto
    /* OpenSSL picks the parameters to match the cipher's strength */
    return SSL_CTX_set_dh_auto(ctx, 1);
#else
    /* before OpenSSL 1.1.0: always use the 3072-bit group from RFC 3526 */
    int ok = 0;
    DH *dh = DH_new();

    if (dh != (DH *)0) {
        dh->p = get_rfc3526_prime_3072((BIGNUM *)0);
        dh->g = BN_new();
        if (dh->p != (BIGNUM *)0 && dh->g != (BIGNUM *)0 &&
            BN_set_word(dh->g, 2) == 1)
            ok = SSL_CTX_set_tmp_dh(ctx, dh);
        DH_free(dh);
    }
    return ok;
#endif
}

void SetupSSL(void) {
    if (ctx == (SSL_CTX *)0) {
        char *ciphers;
        int verifymode;
#if OPENSSL_VERSION_NUMBER < 0x10100000L
        SSL_load_error_strings();
        if (!SSL_library_init()) {
            Error("SetupSSL(): SSL_library_init() failed");
            Bye(EX_SOFTWARE);
        }
#endif /* OPENSSL_VERSION_NUMBER < 0x10100000L */
        if ((ctx = SSL_CTX_new(TLS_method())) == (SSL_CTX *)0) {
            Error("SetupSSL(): SSL_CTX_new() failed");
            Bye(EX_SOFTWARE);
        }
        if (SSL_CTX_set_default_verify_paths(ctx) != 1) {
            Error(
                "SetupSSL(): could not load SSL default CA file and/or directory");
            Bye(EX_SOFTWARE);
        }
        if (config->sslcredentials != (char *)0) {
            if (SSL_CTX_use_certificate_chain_file(
                    ctx, config->sslcredentials) != 1) {
                Error("SetupSSL(): could not load SSL certificate from `%s'",
                      config->sslcredentials);
                Bye(EX_SOFTWARE);
            }
            if (SSL_CTX_use_PrivateKey_file(ctx, config->sslcredentials,
                                            SSL_FILETYPE_PEM) != 1) {
                Error("SetupSSL(): could not load SSL private key from `%s'",
                      config->sslcredentials);
                Bye(EX_SOFTWARE);
            }
            ciphers = "ALL:!LOW:!EXP:!MD5:!aNULL:@STRENGTH";
        } else {
            ciphers = "ALL:aNULL:!LOW:!EXP:!MD5:@STRENGTH" CIPHER_SEC0;
#ifdef SSL_OP_NO_TLSv1_3
            /* TLS 1.3 needs a certificate.  OpenSSL uses 1.2 without one,
             * but LibreSSL fails.
             */
            SSL_CTX_set_options(ctx, SSL_OP_NO_TLSv1_3);
#endif
        }
        if (config->sslcacertificatefile != (char *)0) {
            STACK_OF(X509_NAME) * cert_names;

            cert_names = SSL_load_client_CA_file(config->sslcacertificatefile);
            if (cert_names != NULL) {
                SSL_CTX_set_client_CA_list(ctx, cert_names);
                if (SSL_CTX_load_verify_locations(
                        ctx, config->sslcacertificatefile, NULL) != 1) {
                    Error("Could not setup CA certificate file to '%s'",
                          config->sslcacertificatefile);
                    Bye(EX_UNAVAILABLE);
                }
            } else {
                Error("SetupSSL(): could not load SSL client CA list from `%s'",
                      config->sslcacertificatefile);
                Bye(EX_SOFTWARE);
            }
        }

        verifymode = SSL_VERIFY_PEER;
        if (config->sslreqclientcert == FLAGTRUE)
            verifymode |= SSL_VERIFY_FAIL_IF_NO_PEER_CERT;
        SSL_CTX_set_verify(ctx, verifymode, SSLVerifyCallback);
        SSL_CTX_set_options(ctx, SSL_OP_ALL | SSL_OP_NO_SSLv2 |
                                     SSL_OP_SINGLE_DH_USE);
        SSL_CTX_set_mode(ctx, SSL_MODE_ENABLE_PARTIAL_WRITE |
                                  SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER |
                                  SSL_MODE_AUTO_RETRY);
        if (SetupDH() != 1) {
            Error("SetupSSL(): could not set up the DH parameters");
            Bye(EX_SOFTWARE);
        }
        if (SSL_CTX_set_cipher_list(ctx, ciphers) != 1) {
            Error("SetupSSL(): setting SSL cipher list failed");
            Bye(EX_SOFTWARE);
        }
        /* might want to turn this back on at some point, but i can't
         * see why right now.
         */
        SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    }
}
#endif

#if HAVE_GSSAPI
gss_name_t gss_myname = GSS_C_NO_NAME;
gss_cred_id_t gss_mycreds = GSS_C_NO_CREDENTIAL;

void SetupGSSAPI(void) {
    OM_uint32 stmaj, stmin;
    char namestr[128];
    gss_buffer_desc namebuf;

    snprintf(namestr, 128, "host@%s", myHostname);
    namebuf.value = namestr;
    namebuf.length = strlen(namestr) + 1;
    stmaj = gss_import_name(&stmin, &namebuf, GSS_C_NT_HOSTBASED_SERVICE,
                            &gss_myname);
    /* XXX: handle error */
    if (stmaj != GSS_S_COMPLETE) {
        Error("gss_import_name failed");
    }
    /* Get some initial credentials */
    stmaj = gss_acquire_cred(&stmin, gss_myname, 0, GSS_C_NULL_OID_SET,
                             GSS_C_ACCEPT, &gss_mycreds, NULL, NULL);
    if (stmaj != GSS_S_COMPLETE) {
        Error("Could not acquire GSS-API credentials");
    }
}
#endif

void ReopenLogfile(void) {
    static int tag = 1;
    /* redirect stdout and stderr to the logfile.
     *
     * first time through any problems will show up (stderr still there).
     * after that, all bets are off...probably not see the errors (well,
     * aside from the tail of the old logfile, if it was rolled).
     */
    if (config->daemonmode != FLAGTRUE)
        return;

    close(1);

    /* so, if we aren't in daemon mode, we just return before closing
     * anything.  if we are, there are two possibilities.  first, if
     * logfile is set, we close fd 1, open a file, etc.  all should be
     * well.  if logfile isn't set, we end up closing fd 1 and 2 and
     * returning (in case the logfile was set and then unset [config
     * file change]).
     */
    if (config->logfile == (char *)0) {
        close(2);
        return;
    }

    if (1 != open(config->logfile, O_WRONLY | O_CREAT | O_APPEND, 0644)) {
        tag = 0;
        Error("ReopenLogfile(): open(%s): %s", config->logfile,
              strerror(errno));
        Bye(EX_TEMPFAIL);
    }
    dup2(1, 2);
    if (isMaster && tag) {
        Msg("%s", MyVersion());
        Msg("%s", startedMsg->string);
    }
    tag = 0;
}

void ReopenUnifiedlog(void) {
    /* close any existing */
    if (unifiedlog != (CONSFILE *)0)
        FileClose(&unifiedlog);

    /* return if we aren't opening again */
    if (config->unifiedlog == (char *)0)
        return;

    /* open a new one */
    if ((unifiedlog = FileOpen(config->unifiedlog,
                               O_WRONLY | O_CREAT | O_APPEND, 0644)) ==
        (CONSFILE *)0) {
        Error("ReopenUnifiedlog(): open(%s): %s", config->unifiedlog,
              strerror(errno));
        return;
    }
}

/* become a daemon							(ksb)
 */
static void Daemonize(void) {
    int res;
#if !HAVE_SETSID
    int td;
#endif

    Msg("daemonizing");
    SimpleSignal(SIGQUIT, SIG_IGN);
    SimpleSignal(SIGINT, SIG_IGN);
#if defined(SIGTTOU)
    SimpleSignal(SIGTTOU, SIG_IGN);
#endif
#if defined(SIGTTIN)
    SimpleSignal(SIGTTIN, SIG_IGN);
#endif
#if defined(SIGTSTP)
    SimpleSignal(SIGTSTP, SIG_IGN);
#endif
#if defined(SIGXFSZ)
    SimpleSignal(SIGXFSZ, SIG_IGN);
#endif

    fflush(stdout);
    fflush(stderr);

    switch (res = fork()) {
    case -1:
        Error("Daemonize(): fork(): %s", strerror(errno));
        Bye(EX_TEMPFAIL);
    case 0:
        thepid = getpid();
        break;
    default:
        Bye(EX_OK);
    }

    ReopenLogfile();

    /* Further disassociate this process from the terminal
     * Maybe this will allow you to start a daemon from rsh,
     * i.e. with no controlling terminal.
     */
#if HAVE_SETSID
    setsid();
#else
    tcsetpgrp(0, getpid());

    /* lose our controlling terminal
     */
    if (-1 != (td = open("/dev/tty", O_RDWR, 0600))) {
        ioctl(td, TIOCNOTTY, (char *)0);
        close(td);
    }
#endif
}

/* output a long message to the user					(ksb)
 */
static void Usage(int wantfull) {
    static char u_terse[] =
        "[-7dDEFhinoRSTuvV] [-a type] [-m max] [-M master] [-p port] [-b port] [-c cred] [-C config] [-P passwd] [-L logfile] [-O min] [-U logfile]";
    static char *full[] = {
        "7          strip the high bit off all console data",
        "a type     set the default access type",
        "b port     base port for secondary channel (any by default)",
#if HAVE_OPENSSL
        "c cred     load an SSL certificate and key from the PEM encoded file",
#else
        "c cred     ignored - encryption not compiled into code",
#endif
        "C config   give a new config file to the server process",
        "d          become a daemon, redirecting stdout/stderr to logfile",
        "D          enable debug output, sent to stderr",
#if HAVE_OPENSSL
        "E          don't require encrypted client connections",
#else
        "E          ignored - encryption not compiled into code",
#endif
        "F          do not automatically reinitialize failed consoles",
        "h          output this message",
        "i          initialize console connections on demand",
        "L logfile  give a new logfile path to the server process",
        "m max      maximum consoles managed per process",
#if USE_UNIX_DOMAIN_SOCKETS
        "M master   directory that holds the Unix domain sockets",
#else
        "M master   address to listen on (all addresses by default)",
#endif
        "n          obsolete - see -u",
        "o          reopen downed console on client connect",
        "O min      reopen all downed consoles every <min> minutes",
#if USE_UNIX_DOMAIN_SOCKETS
        "p port     ignored - Unix domain sockets compiled into code",
#else
        "p port     port to listen on",
#endif
        "P passwd   give a new passwd file to the server process",
        "R          disable automatic client redirection",
        "S          syntax check of configuration file",
        "T          leave the time, program name and pid off log messages",
        "u          copy \"unloved\" console data to stdout",
        "U logfile  copy all console data to the \"unified\" logfile",
        "v          be verbose on startup",
        "V          output version info",
        (char *)0};
    fprintf(stderr, "usage: %s %s\n", progname, u_terse);
    if (wantfull) {
        int i;
        for (i = 0; full[i] != (char *)0; i++)
            fprintf(stderr, "\t%s\n", full[i]);
    }
}

/* show the user our version info					(ksb)
 */
static void Version(void) {
    static STRING *acA1 = (STRING *)0;
    static STRING *acA2 = (STRING *)0;
    int i;
    char *optionlist[] = {
#if HAVE_DMALLOC
        "dmalloc",
#endif
#if HAVE_FREEIPMI
        "freeipmi",
#endif
#if USE_LIBWRAP
        "libwrap",
#endif
#if HAVE_OPENSSL
        "openssl",
#endif
#if HAVE_PAM
        "pam",
#endif
#if TRUST_REVERSE_DNS
        "trustrevdns",
#endif
#if USE_UNIX_DOMAIN_SOCKETS
        "uds",
#endif
        (char *)0};

    if (acA1 == (STRING *)0)
        acA1 = AllocString();
    if (acA2 == (STRING *)0)
        acA2 = AllocString();

    isMultiProc = 0;

    Msg("%s", MyVersion());
    Msg("default access type `%c'", defConfig.defaultaccess);
    Msg("default escape sequence `%s%s'", FmtCtl(DEFATTN, acA1),
        FmtCtl(DEFESC, acA2));
    Msg("default configuration in `%s'", CONFIGFILE);
    Msg("default password in `%s'", defConfig.passwdfile);
    Msg("default logfile is `%s'", defConfig.logfile);
    Msg("default pidfile is `%s'", PIDFILE);
    Msg("default limit is %d member%s per group", MAXMEMB,
        MAXMEMB == 1 ? "" : "s");
#if USE_UNIX_DOMAIN_SOCKETS
    Msg("default socket directory `%s'", UDSDIR);
#else
    Msg("default primary port referenced as `%s'", defConfig.primaryport);
    Msg("default secondary base port referenced as `%s'",
        defConfig.secondaryport);
#endif

    BuildString((char *)0, acA1);
    if (optionlist[0] == (char *)0)
        BuildString("none", acA1);
    for (i = 0; optionlist[i] != (char *)0; i++) {
        if (i == 0)
            BuildString(optionlist[i], acA1);
        else {
            BuildString(", ", acA1);
            BuildString(optionlist[i], acA1);
        }
    }
    Msg("options: %s", acA1->string);
#if HAVE_DMALLOC
    BuildString((char *)0, acA1);
    BuildStringChar('0' + DMALLOC_VERSION_MAJOR, acA1);
    BuildStringChar('.', acA1);
    BuildStringChar('0' + DMALLOC_VERSION_MINOR, acA1);
    BuildStringChar('.', acA1);
    BuildStringChar('0' + DMALLOC_VERSION_PATCH, acA1);
#if defined(DMALLOC_VERSION_BETA)
    if (DMALLOC_VERSION_BETA != 0) {
        BuildString("-b", acA1);
        BuildStringChar('0' + DMALLOC_VERSION_BETA, acA1);
    }
#endif
    Msg("dmalloc version: %s", acA1->string);
#endif
#if HAVE_FREEIPMI
    BuildString((char *)0, acA1);
    BuildStringChar('0' + LIBIPMICONSOLE_VERSION_MAJOR, acA1);
    BuildStringChar('.', acA1);
    BuildStringChar('0' + LIBIPMICONSOLE_VERSION_MINOR, acA1);
    BuildStringChar('.', acA1);
    BuildStringChar('0' + LIBIPMICONSOLE_VERSION_PATCH, acA1);
    Msg("freeipmi version: %s", acA1->string);
#endif
#if HAVE_OPENSSL
    Msg("openssl version: %s", OPENSSL_VERSION_TEXT);
#endif
    Msg("built with `%s'", CONFIGINVOCATION);

    if (fVerbose)
        printf(COPYRIGHT);
    Bye(EX_OK);
}

void DestroyDataStructures(void) {
    GRPENT *pGE;
    REMOTE *pRC;
    ACCESS *pAC;

    while (pGroups != (GRPENT *)0) {
        pGE = pGroups->pGEnext;
        DestroyGroup(pGroups);
        pGroups = pGE;
    }

    while (pRCList != (REMOTE *)0) {
        pRC = pRCList->pRCnext;
        DestroyRemoteConsole(pRCList);
        pRCList = pRC;
    }

    while (pACList != (ACCESS *)0) {
        pAC = pACList->pACnext;
        DestroyAccessList(pACList);
        pACList = pAC;
    }
    DestroyConsentUsers(&pADList);
    DestroyConsentUsers(&pLUList);

    DestroyConfig(pConfig);
    DestroyConfig(optConf);
    DestroyConfig(config);

#if HAVE_OPENSSL
    if (ctx != (SSL_CTX *)0)
        SSL_CTX_free(ctx);
#endif

#if USE_IPV6
    /* clean up addrinfo stucts */
    if ((struct addrinfo *)0 != bindAddr)
        freeaddrinfo(bindAddr);
    if ((struct addrinfo *)0 != bindBaseAddr)
        freeaddrinfo(bindBaseAddr);
#else
    if (myAddrs != (struct in_addr *)0)
        free(myAddrs);
#endif

    DestroyBreakList();
    DestroyTaskList();
    DestroyStrings();
    DestroyUserList();
    if (substData != (SUBST *)0)
        free(substData);
}

void SummarizeDataStructures(void) {
    GRPENT *pGE;
    REMOTE *pRC;
    ACCESS *pAC;
    STRING *str;
    CONSENT *pCE;
    NAMES *usr;
    int count;
    long size;
    long total = 0;

    if (!fDebug)
        return;

    for (size = 0, count = 0, pGE = pGroups; pGE != (GRPENT *)0;
         pGE = pGE->pGEnext, count++) {
        size += sizeof(GRPENT);
    }
    CONDDEBUG((1, "Memory Usage (GRPENT objects): %ld (%d)", size, count));
    total += size;

    for (size = 0, count = 0, pGE = pGroups; pGE != (GRPENT *)0;
         pGE = pGE->pGEnext) {
        for (pCE = pGE->pCElist; pCE != (CONSENT *)0;
             pCE = pCE->pCEnext, count++) {
            size += strlen(pCE->server) + sizeof(CONSENT);
            if (pCE->host != (char *)0)
                size += strlen(pCE->server);
            if (pCE->device != (char *)0)
                size += strlen(pCE->device);
            if (pCE->exec != (char *)0)
                size += strlen(pCE->exec);
            if (pCE->master != (char *)0)
                size += strlen(pCE->master);
            if (pCE->logfile != (char *)0)
                size += strlen(pCE->logfile);
            if (pCE->initcmd != (char *)0)
                size += strlen(pCE->initcmd);
            if (pCE->execSlave != (char *)0)
                size += strlen(pCE->execSlave);
            if (pCE->motd != (char *)0)
                size += strlen(pCE->motd);
            if (pCE->idlestring != (char *)0)
                size += strlen(pCE->idlestring);
            if (pCE->replstring != (char *)0)
                size += strlen(pCE->replstring);
            if (pCE->tasklist != (char *)0)
                size += strlen(pCE->tasklist);
            if (pCE->breaklist != (char *)0)
                size += strlen(pCE->breaklist);
#if HAVE_FREEIPMI
            if (pCE->username != (char *)0)
                size += strlen(pCE->username);
            if (pCE->password != (char *)0)
                size += strlen(pCE->password);
#endif
            if (pCE->fdlog != (CONSFILE *)0)
                size += sizeof(CONSFILE);
            if (pCE->cofile != (CONSFILE *)0)
                size += sizeof(CONSFILE);
            if (pCE->initfile != (CONSFILE *)0)
                size += sizeof(CONSFILE);
            if (pCE->taskfile != (CONSFILE *)0)
                size += sizeof(CONSFILE);
            if (pCE->aliases != (NAMES *)0) {
                NAMES *n;
                for (n = pCE->aliases; n != (NAMES *)0; n = n->next) {
                    size += sizeof(NAMES) + strlen(n->name);
                }
            }
            if (pCE->ro) {
                CONSENTUSERS *u;
                for (u = pCE->ro; u != (CONSENTUSERS *)0; u = u->next) {
                    size += sizeof(CONSENTUSERS) + strlen(u->user->name);
                }
            }
            if (pCE->rw) {
                CONSENTUSERS *u;
                for (u = pCE->rw; u != (CONSENTUSERS *)0; u = u->next) {
                    size += sizeof(CONSENTUSERS) + strlen(u->user->name);
                }
            }
        }
    }
    CONDDEBUG((1, "Memory Usage (CONSENT objects): %ld (%d)", size, count));
    total += size;

    for (size = 0, count = 0, pRC = pRCList; pRC != (REMOTE *)0;
         pRC = pRC->pRCnext, count++) {
        size += strlen(pRC->rserver) + strlen(pRC->rhost) + sizeof(REMOTE);
        if (pRC->aliases != (NAMES *)0) {
            NAMES *n;
            for (n = pRC->aliases; n != (NAMES *)0; n = n->next) {
                size += sizeof(NAMES) + strlen(n->name);
            }
        }
    }
    CONDDEBUG((1, "Memory Usage (REMOTE objects): %ld (%d)", size, count));
    total += size;

    for (size = 0, count = 0, pAC = pACList; pAC != (ACCESS *)0;
         pAC = pAC->pACnext, count++) {
        size += strlen(pAC->pcwho) + sizeof(ACCESS);
    }
    CONDDEBUG((1, "Memory Usage (ACCESS objects): %ld (%d)", size, count));
    total += size;

    for (size = 0, count = 0, str = allStrings; str != (STRING *)0;
         str = str->next, count++) {
        size += str->allocated + sizeof(STRING);
    }
    CONDDEBUG((1, "Memory Usage (STRING objects): %ld (%d)", size, count));
    total += size;

    for (size = 0, count = 0, usr = userList; usr != (NAMES *)0;
         usr = usr->next, count++) {
        size += strlen(usr->name) + sizeof(NAMES);
    }
    CONDDEBUG((1, "Memory Usage (userList objects): %ld (%d)", size, count));
    total += size;

    CONDDEBUG((1, "Memory Usage (total): %ld", total));
}

void DumpDataStructures(void) {
    GRPENT *pGE;
    CONSENT *pCE;
    REMOTE *pRC;
    int i;
    TASKS *t;
#if HAVE_FREEIPMI
    static STRING *tmpString = (STRING *)0;
    if (tmpString == (STRING *)0)
        tmpString = AllocString();
#endif

#if HAVE_DMALLOC && DMALLOC_MARK_MAIN
    CONDDEBUG((1, "DumpDataStructures(): dmalloc / MarkMain"));
    dmalloc_log_changed(dmallocMarkMain, 1, 0, 1);
#endif
#define EMPTYSTR(x) x == (char *)0 ? "(null)" : x
#define FLAGSTR(x) x == FLAGTRUE ? "true" : (x == FLAGFALSE ? "false" : "unset")
    if (!fDebug)
        return;

    SummarizeDataStructures();

    for (pGE = pGroups; pGE != (GRPENT *)0; pGE = pGE->pGEnext) {
        CONDDEBUG((
            1,
            "DumpDataStructures(): group: id=%u port=%hu, pid=%lu, imembers=%d",
            pGE->id, pGE->port, (unsigned long)pGE->pid, pGE->imembers));

        for (pCE = pGE->pCElist; pCE != (CONSENT *)0; pCE = pCE->pCEnext) {
            switch (pCE->type) {
            case DEVICE:
                CONDDEBUG((1, "DumpDataStructures():  server=%s, type=DEVICE",
                           EMPTYSTR(pCE->server)));
                CONDDEBUG(
                    (1, "DumpDataStructures():  baud=%s, parity=%s, device=%s",
                     pCE->baud->acrate, pCE->parity->key,
                     EMPTYSTR(pCE->device)));
                break;
            case EXEC:
                CONDDEBUG((1, "DumpDataStructures():  server=%s, type=EXEC",
                           EMPTYSTR(pCE->server)));
                CONDDEBUG((
                    1, "DumpDataStructures():  execSlave=%s, exec=%s, ipid=%lu",
                    EMPTYSTR(pCE->execSlave), EMPTYSTR(pCE->exec),
                    (unsigned long)pCE->ipid));
                CONDDEBUG((1, "DumpDataStructures():  execuid=%d, execgid=%d",
                           pCE->execuid, pCE->execgid));

                break;
#if HAVE_FREEIPMI
            case IPMI:
                CONDDEBUG((1, "DumpDataStructures():  server=%s, type=IPMI",
                           EMPTYSTR(pCE->server)));
                CONDDEBUG((
                    1,
                    "DumpDataStructures():  host=%s, username=%s, password=%s, ipmiprivlevel=%d",
                    EMPTYSTR(pCE->host), EMPTYSTR(pCE->username),
                    EMPTYSTR(pCE->password), pCE->ipmiprivlevel));
                CONDDEBUG((
                    1,
                    "DumpDataStructures():  ipmiwrkset=%d, ipmiworkaround=%u, ipmiciphersuite=%d",
                    pCE->ipmiwrkset, pCE->ipmiworkaround,
                    pCE->ipmiciphersuite));
                FmtCtlStr(pCE->ipmikg->string, pCE->ipmikg->used - 1,
                          tmpString);
                CONDDEBUG((1, "DumpDataStructures():  ipmikg=%s",
                           EMPTYSTR(tmpString->string)));
                break;
#endif
            case HOST:
                CONDDEBUG((1, "DumpDataStructures():  server=%s, type=HOST",
                           EMPTYSTR(pCE->server)));
                CONDDEBUG((
                    1,
                    "DumpDataStructures():  host=%s, raw=%s, netport=%hu, port=%hu, telnetState=%d",
                    EMPTYSTR(pCE->host), FLAGSTR(pCE->raw), pCE->netport,
                    pCE->port, pCE->telnetState));
                break;
            case NOOP:
                CONDDEBUG((1, "DumpDataStructures():  server=%s, type=NOOP",
                           EMPTYSTR(pCE->server)));
                break;
            case UDS:
                CONDDEBUG((1, "DumpDataStructures():  server=%s, type=UDS",
                           EMPTYSTR(pCE->server)));
                CONDDEBUG(
                    (1, "DumpDataStructures():  uds=%s", EMPTYSTR(pCE->uds)));
                break;
            case UNKNOWNTYPE:
                CONDDEBUG((1,
                           "DumpDataStructures():  server=%s, type=UNKNOWNTYPE",
                           EMPTYSTR(pCE->server)));
                break;
            }
            if (pCE->aliases != (NAMES *)0) {
                NAMES *n;
                for (n = pCE->aliases; n != (NAMES *)0; n = n->next) {
                    CONDDEBUG((1, "DumpDataStructures():  alias=%s", n->name));
                }
            }
            CONDDEBUG((
                1,
                "DumpDataStructures():  fup=%d, fronly=%d, logfile=%s, breakNum=%d",
                pCE->fup, pCE->fronly, EMPTYSTR(pCE->logfile), pCE->breakNum));
            CONDDEBUG((
                1,
                "DumpDataStructures():  mark=%d, nextMark=%ld, autoReup=%hu, downHard=%s",
                pCE->mark, pCE->nextMark, pCE->autoReUp,
                FLAGSTR(pCE->downHard)));
            CONDDEBUG((
                1,
                "DumpDataStructures():  nolog=%d, cofile=%d, activitylog=%s, breaklog=%s",
                pCE->nolog, FileFDNum(pCE->cofile), FLAGSTR(pCE->activitylog),
                FLAGSTR(pCE->breaklog)));
            CONDDEBUG((
                1,
                "DumpDataStructures():  tasklog=%s, ixon=%s, ixany=%s, ixoff=%s",
                FLAGSTR(pCE->tasklog), FLAGSTR(pCE->ixon), FLAGSTR(pCE->ixany),
                FLAGSTR(pCE->ixoff)));
            CONDDEBUG((
                1,
                "DumpDataStructures():  autoreinit=%s, hupcl=%s, cstopb=%s, ondemand=%s",
                FLAGSTR(pCE->autoreinit), FLAGSTR(pCE->hupcl),
                FLAGSTR(pCE->cstopb), FLAGSTR(pCE->ondemand)));
#if defined(CRTSCTS)
            CONDDEBUG((1, "DumpDataStructures():  crtscts=%s",
                       FLAGSTR(pCE->crtscts)));
#endif
            CONDDEBUG((1, "DumpDataStructures():  reinitoncc=%s, striphigh=%s",
                       FLAGSTR(pCE->reinitoncc), FLAGSTR(pCE->striphigh)));
            CONDDEBUG((1, "DumpDataStructures():  unloved=%s, login=%s",
                       FLAGSTR(pCE->unloved), FLAGSTR(pCE->login)));
            CONDDEBUG(
                (1,
                 "DumpDataStructures():  initpid=%lu, initcmd=%s, initfile=%d",
                 (unsigned long)pCE->initpid, EMPTYSTR(pCE->initcmd),
                 FileFDNum(pCE->initfile)));
            CONDDEBUG((1, "DumpDataStructures():  inituid=%d, initgid=%d",
                       pCE->inituid, pCE->initgid));
            CONDDEBUG((
                1,
                "DumpDataStructures():  motd=%s, idletimeout=%ld, idlestring=%s, replstring=%s",
                EMPTYSTR(pCE->motd), (long)pCE->idletimeout,
                EMPTYSTR(pCE->idlestring), EMPTYSTR(pCE->replstring)));
            CONDDEBUG((
                1,
                "DumpDataStructures():  tasklist=%s, breaklist=%s, taskpid=%lu, taskfile=%d",
                EMPTYSTR(pCE->tasklist), EMPTYSTR(pCE->breaklist),
                (unsigned long)pCE->taskpid, FileFDNum(pCE->taskfile)));
            if (pCE->ro) {
                CONSENTUSERS *u;
                for (u = pCE->ro; u != (CONSENTUSERS *)0; u = u->next) {
                    CONDDEBUG((1, "DumpDataStructures():  ro=%s%s",
                               (u->not ? "!" : ""), u->user->name));
                }
            }
            if (pCE->rw) {
                CONSENTUSERS *u;
                for (u = pCE->rw; u != (CONSENTUSERS *)0; u = u->next) {
                    CONDDEBUG((1, "DumpDataStructures():  rw=%s%s",
                               (u->not ? "!" : ""), u->user->name));
                }
            }
            CONDDEBUG((1, "DumpDataStructures():  ------"));
        }
    }
    for (pRC = pRCList; (REMOTE *)0 != pRC; pRC = pRC->pRCnext) {
        CONDDEBUG((1, "DumpDataStructures(): remote: rserver=%s, rhost=%s",
                   EMPTYSTR(pRC->rserver), EMPTYSTR(pRC->rhost)));
        if (pRC->aliases != (NAMES *)0) {
            NAMES *n;
            for (n = pRC->aliases; n != (NAMES *)0; n = n->next) {
                CONDDEBUG((1, "DumpDataStructures():  alias=%s", n->name));
            }
        }
    }
    for (i = 0; i < BREAKLISTSIZE; i++) {
        CONDDEBUG((
            1,
            "DumpDataStructures(): break: #%c, string=%s, delay=%d, confirm=%s",
            '1' + i + (i > 8 ? BREAKALPHAOFFSET : 0),
            EMPTYSTR(breakList[i].seq->string), breakList[i].delay,
            FLAGSTR(breakList[i].confirm)));
    }
    for (t = taskList; t != (TASKS *)0; t = t->next) {
        CONDDEBUG((
            1,
            "DumpDataStructures(): task: id=%c, cmd=%s, descr=%s, uid=%d, gid=%d, subst=%s, confirm=%s",
            t->id, EMPTYSTR(t->cmd->string), EMPTYSTR(t->descr->string), t->uid,
            t->gid, EMPTYSTR(t->subst), FLAGSTR(t->confirm)));
    }
}

/* Set the permissions of a Unix domain socket, between bind() and listen()
 * so nobody can connect before they're in place.  Returns 0 for success,
 * -1 for error.
 */
#if USE_UNIX_DOMAIN_SOCKETS
int SetSocketMode(char *path) {
    int mode = config->socketmode;

#ifdef TRUST_UDS_CRED
    /* Allow everyone to connect, but we later auth them via SO_PEERCRED */
    if (mode == 0)
        mode = 0666;
#endif
    if (mode == 0) /* leave it to the umask */
        return 0;
    if (chmod(path, (mode_t)mode) == -1) {
        Error("chmod(%s): %s", path, strerror(errno));
        return -1;
    }
    return 0;
}
#endif

/* This makes sure a directory exists and tries to create it if it
 * doesn't.  returns 0 for success, -1 for error
 */
#if USE_UNIX_DOMAIN_SOCKETS
int VerifyEmptyDirectory(char *d) {
    struct stat dstat;
    DIR *dir;
    struct dirent *de;
#if 0 /* See below */
    STRING *path = (STRING *)0;
#endif
    int retval = 0;

    while (1) {
        if (stat(d, &dstat) == -1) {
            if (errno == ENOENT) {
                if (mkdir(d, 0755) == -1) {
                    Error("mkdir(%s): %s", d, strerror(errno));
                    return -1;
                }
                CONDDEBUG((1, "VerifyEmptyDirectory: created `%s'", d));
                continue;
            } else {
                Error("stat(%s): %s", d, strerror(errno));
                return -1;
            }
        }
        if (S_ISDIR(dstat.st_mode))
            break;
        return -1;
    }

    /* now make sure it's empty...erase anything you see, etc */
    if ((dir = opendir(d)) == (DIR *)0) {
        Error("opendir(%s): %s", d, strerror(errno));
        return -1;
    }

    while ((de = readdir(dir)) != (struct dirent *)0) {
        if ((strcmp(de->d_name, ".") == 0) || (strcmp(de->d_name, "..") == 0))
            continue;
        /* we're going to just let the user deal with non-empty directories */
        Error("non-empty directory `%s'", d);
        retval = -1;
        break;
/* this is probably too extreme.  if someone happens to point conserver
 * at /etc, for example, it could (if running as root) nuke the password
 * database, config files, etc.  too many important files could be
 * shredded with a small typo.
 */
#if 0
	if (path == (STRING *)0)
	    path = AllocString();
	BuildStringPrint(path, "%s/%s", d, de->d_name);
	if (stat(path->string, &dstat) == -1) {
	    Error("stat(%s): %s", path->string, strerror(errno));
	    retval = -1;
	    break;
	}
	if (S_ISDIR(dstat.st_mode)) {
	    if (rmdir(path->string) != 0) {
		Error("rmdir(%s): %s", path->string, strerror(errno));
		retval = -1;
		break;
	    }
	} else {
	    if (unlink(path->string) != 0) {
		Error("unlink(%s): %s", path->string, strerror(errno));
		retval = -1;
		break;
	    }
	}
#endif
    }

#if 0 /* See above */
    if (path != (STRING *)0)
	DestroyString(path);
#endif

    /* free dir data structure */
    closedir(dir);

    return retval;
}
#endif

/* find out where/who we are						(ksb)
 * parse optons
 * read in the config file, open the log file
 * spawn the kids to drive the console groups
 * become the master server
 * shutdown with grace
 * exit happy
 */
int main(int argc, char **argv) {
    int i;
    FILE *fpConfig = (FILE *)0;
    static char acOpts[] = "7a:b:c:C:dDEFhiL:m:M:noO:p:P:RSTuU:Vv";
    struct passwd *pwd;
    char *origuser = (char *)0;
    char *curuser = (char *)0;
    int curuid = 0;
    GRPENT *pGE = (GRPENT *)0;
#if !USE_UNIX_DOMAIN_SOCKETS
#if USE_IPV6
    int s;
    struct addrinfo hints;
#else
#if HAVE_INET_ATON
    struct in_addr inetaddr;
#endif
#endif
#endif

    isMultiProc = 1; /* make sure stuff has the pid */

    thepid = getpid();
    if ((char *)0 == (progname = strrchr(argv[0], '/'))) {
        progname = argv[0];
    } else {
        ++progname;
    }

    setpwent();

    /* if we read from stdin (by accident) we don't wanna block.
     * we just don't want any more input at this point.
     */
    close(0);
    if (0 != open("/dev/null", O_RDWR, 0644)) {
        Error("open(/dev/null): %s", strerror(errno));
        Bye(EX_OSFILE);
    }
#if HAVE_SETLINEBUF
    setlinebuf(stdout);
    setlinebuf(stderr);
#endif
#if HAVE_SETVBUF
    setvbuf(stdout, NULL, _IOLBF, BUFSIZ);
    setvbuf(stderr, NULL, _IOLBF, BUFSIZ);
#endif

    /* Initialize the break list */
    InitBreakList();

    /* prep the config options */
    if ((optConf = (CONFIG *)calloc(1, sizeof(CONFIG))) == (CONFIG *)0)
        OutOfMem();
    if ((config = (CONFIG *)calloc(1, sizeof(CONFIG))) == (CONFIG *)0)
        OutOfMem();

    while (EOF != (i = getopt(argc, argv, acOpts))) {
        switch (i) {
        case '7':
            fStrip = 1;
            break;
        case 'a':
            optConf->defaultaccess = *optarg;
            if (isupper((int)(optConf->defaultaccess)))
                optConf->defaultaccess = tolower(optConf->defaultaccess);
            switch (optConf->defaultaccess) {
            case 'r':
            case 'a':
            case 't':
                break;
            default:
                Error("unknown access type `%s'", optarg);
                Bye(EX_USAGE);
            }
            break;
        case 'b':
            if (optConf->secondaryport != (char *)0)
                free(optConf->secondaryport);
            if ((optConf->secondaryport = StrDup(optarg)) == (char *)0)
                OutOfMem();
            break;
        case 'c':
#if HAVE_OPENSSL
            if (optConf->sslcredentials != (char *)0)
                free(optConf->sslcredentials);
            if ((optConf->sslcredentials = StrDup(optarg)) == (char *)0)
                OutOfMem();
#endif
            break;
        case 'C':
            pcConfig = optarg;
            break;
        case 'd':
            optConf->daemonmode = FLAGTRUE;
            break;
        case 'D':
            fDebug++;
            break;
        case 'E':
#if HAVE_OPENSSL
            optConf->sslrequired = FLAGFALSE;
#endif
            break;
        case 'F':
            fNoautoreup = 1;
            break;
        case 'h':
            Usage(1);
            Bye(EX_OK);
        case 'i':
            fNoinit = 1;
            break;
        case 'L':
            if (optConf->logfile != (char *)0)
                free(optConf->logfile);
            if ((optConf->logfile = StrDup(optarg)) == (char *)0)
                OutOfMem();
            break;
        case 'm':
            cMaxMemb = atoi(optarg);
            if (cMaxMemb <= 0) {
                Error("ignoring invalid -m option (%d <= 0)", cMaxMemb);
                cMaxMemb = MAXMEMB;
            }
            break;
        case 'M':
            if (interface != (char *)0)
                free(interface);
            interface = StrDup(optarg);
            break;
        case 'n':
            /* noop now */
            break;
        case 'o':
            /* try reopening downed consoles on connect */
            fReopen = 1;
            break;
        case 'O':
            /* How often to try opening all down consoles, in minutes */
            optConf->reinitcheck = atoi(optarg) * 60;
            break;
        case 'p':
            if (optConf->primaryport != (char *)0)
                free(optConf->primaryport);
            if ((optConf->primaryport = StrDup(optarg)) == (char *)0)
                OutOfMem();
            break;
        case 'P':
            if (optConf->passwdfile != (char *)0)
                free(optConf->passwdfile);
            if ((optConf->passwdfile = StrDup(optarg)) == (char *)0)
                OutOfMem();
            break;
        case 'R':
            optConf->redirect = FLAGFALSE;
            break;
        case 'S':
            fSyntaxOnly++;
            break;
        case 'T':
            fNoLogPrefix = 1;
            break;
        case 'u':
            fAll = 1;
            break;
        case 'U':
            if (optConf->unifiedlog != (char *)0)
                free(optConf->unifiedlog);
            if ((optConf->unifiedlog = StrDup(optarg)) == (char *)0)
                OutOfMem();
            break;
        case 'V':
            fVersion = 1;
            break;
        case 'v':
            fVerbose = 1;
            break;
        case '\?':
            Usage(0);
            Bye(EX_USAGE);
        default:
            Error("option %c needs a parameter", optopt);
            Bye(EX_USAGE);
        }
    }

    if (fVersion) {
        Version();
        Bye(EX_OK);
    }

    Msg("%s", MyVersion());

#if HAVE_GETLOGIN
    origuser = getlogin();
#endif
    curuid = getuid();

    if ((struct passwd *)0 != (pwd = getpwuid(curuid)))
        curuser = pwd->pw_name;

    /* chuck any empty username */
    if (curuser != (char *)0 && curuser[0] == '\000')
        curuser = (char *)0;

    if (startedMsg == (STRING *)0)
        startedMsg = AllocString();
    if (curuser == (char *)0)
        if (origuser == (char *)0)
            BuildStringPrint(startedMsg, "started as uid %d by uid %d", curuid,
                             curuid);
        else
            BuildStringPrint(startedMsg, "started as uid %d by `%s'", curuid,
                             origuser);
    else
        BuildStringPrint(startedMsg, "started as `%s' by `%s'", curuser,
                         (origuser == (char *)0) ? curuser : origuser);
    endpwent();
    Msg("%s", startedMsg->string);

#if HAVE_GETSPNAM && !HAVE_PAM
    if (!fSyntaxOnly && (geteuid() != 0)) {
        Msg("warning: running as a non-root user - any shadow password usage will most likely fail!");
    }
#endif

    if (fSyntaxOnly)
        Msg("performing configuration file syntax check");

    /* must do all this so IsMe() works right */
    if (gethostname(myHostname, MAXHOSTNAME) != 0) {
        Error("gethostname(): %s", strerror(errno));
        Bye(EX_OSERR);
    }
#if !USE_IPV6
    ProbeInterfaces(bindAddr);
#endif
#if !HAVE_CLOSEFROM
    i = GetMaxFiles();
    CONDDEBUG((1, "main(): GetMaxFiles=%d", i));
#endif

    /* initialize the timers */
    for (i = 0; i < T_MAX; i++)
        timers[i] = (time_t)0;

    /* read the config file */
    if ((FILE *)0 == (fpConfig = fopen(pcConfig, "r"))) {
        Error("fopen(%s): %s", pcConfig, strerror(errno));
        Bye(EX_NOINPUT);
    }
    ReadCfg(pcConfig, fpConfig);
    fclose(fpConfig);

#if !USE_UNIX_DOMAIN_SOCKETS
    /* set up the port to bind to */
    if (optConf->primaryport != (char *)0)
        config->primaryport = StrDup(optConf->primaryport);
    else if (pConfig->primaryport != (char *)0)
        config->primaryport = StrDup(pConfig->primaryport);
    else
        config->primaryport = StrDup(defConfig.primaryport);
    if (config->primaryport == (char *)0)
        OutOfMem();

#if !USE_IPV6
    /* Look for non-numeric characters */
    for (i = 0; config->primaryport[i] != '\000'; i++)
        if (!isdigit((int)config->primaryport[i]))
            break;

    if (config->primaryport[i] == '\000') {
        /* numeric only */
        bindPort = atoi(config->primaryport);
    } else {
        /* non-numeric only */
        struct servent *pSE;
        if ((struct servent *)0 ==
            (pSE = getservbyname(config->primaryport, "tcp"))) {
            Error("getservbyname(%s) failed", config->primaryport);
            Bye(EX_OSERR);
        } else {
            bindPort = ntohs((unsigned short)pSE->s_port);
        }
    }
#endif

    /* set up the secondary port to bind to */
    if (optConf->secondaryport != (char *)0)
        config->secondaryport = StrDup(optConf->secondaryport);
    else if (pConfig->secondaryport != (char *)0)
        config->secondaryport = StrDup(pConfig->secondaryport);
    else
        config->secondaryport = StrDup(defConfig.secondaryport);
    if (config->secondaryport == (char *)0)
        OutOfMem();

#if !USE_IPV6
    /* Look for non-numeric characters */
    for (i = 0; config->secondaryport[i] != '\000'; i++)
        if (!isdigit((int)config->secondaryport[i]))
            break;

    if (config->secondaryport[i] == '\000') {
        /* numeric only */
        bindBasePort = atoi(config->secondaryport);
    } else {
        /* non-numeric only */
        struct servent *pSE;
        if ((struct servent *)0 ==
            (pSE = getservbyname(config->secondaryport, "tcp"))) {
            Error("getservbyname(%s) failed", config->secondaryport);
            Bye(EX_OSERR);
        } else {
            bindBasePort = ntohs((unsigned short)pSE->s_port);
        }
    }
#endif
#endif

#if USE_IPV6
    /* set up the address to bind to */
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags |= AI_PASSIVE;
    /* With no -M, listen on the IPv6 wildcard address, which takes IPv4
     * clients too (see DualStack()), if the system has IPv6: getaddrinfo()
     * may list 0.0.0.0 first (glibc does), and only the first address
     * that works is used.
     */
    if (interface == (char *)0) {
        int fd;
        if ((fd = socket(AF_INET6, SOCK_STREAM, 0)) >= 0) {
            close(fd);
            hints.ai_family = AF_INET6;
        }
    }

    /* create list or IPs suitable for primaryport */
    s = getaddrinfo(interface, config->primaryport, &hints, &bindAddr);
    if (s) {
        Error("getaddrinfo(%s): %s", interface, gai_strerror(s));
        Bye(EX_OSERR);
    }

    /* create list or IPs suitable for secondaryport */
    s = getaddrinfo(interface, config->secondaryport, &hints, &bindBaseAddr);
    if (s) {
        Error("getaddrinfo(%s): %s", interface, gai_strerror(s));
        Bye(EX_OSERR);
    }
#elif USE_UNIX_DOMAIN_SOCKETS
    /* Don't do any redirects if we're purely local
     * (but it allows them to see where remote consoles are)
     */
    optConf->redirect = FLAGFALSE;
    if (interface == (char *)0)
        interface = UDSDIR;
#else
    /* set up the address to bind to */
    if (interface == (char *)0 ||
        (interface[0] == '*' && interface[1] == '\000'))
        bindAddr = INADDR_ANY;
    else {
#if HAVE_INET_ATON
        if (inet_aton(interface, &inetaddr) == 0) {
            Error("inet_aton(%s): %s", interface, "invalid IP address");
            Bye(EX_OSERR);
        }
        bindAddr = inetaddr.s_addr;
#else
        bindAddr = inet_addr(interface);
        if (bindAddr == (in_addr_t)(-1)) {
            Error("inet_addr(%s): %s", interface, "invalid IP address");
            Bye(EX_OSERR);
        }
#endif
    }
    if (fDebug) {
        struct in_addr ba;
        ba.s_addr = bindAddr;
        CONDDEBUG((1, "main(): bind address set to `%s'", inet_ntoa(ba)));
    }
#endif

    if (optConf->passwdfile != (char *)0)
        config->passwdfile = StrDup(optConf->passwdfile);
    else if (pConfig->passwdfile != (char *)0)
        config->passwdfile = StrDup(pConfig->passwdfile);
    else
        config->passwdfile = StrDup(defConfig.passwdfile);
    if (config->passwdfile == (char *)0)
        OutOfMem();

    if (optConf->logfile != (char *)0)
        config->logfile = StrDup(optConf->logfile);
    else if (pConfig->logfile != (char *)0)
        config->logfile = StrDup(pConfig->logfile);
    else
        config->logfile = StrDup(defConfig.logfile);
    if (config->logfile == (char *)0)
        OutOfMem();

    if (optConf->reinitcheck != 0)
        config->reinitcheck = optConf->reinitcheck;
    else if (pConfig->reinitcheck != 0)
        config->reinitcheck = pConfig->reinitcheck;
    else
        config->reinitcheck = defConfig.reinitcheck;

    if (optConf->defaultaccess != '\000')
        config->defaultaccess = optConf->defaultaccess;
    else if (pConfig->defaultaccess != '\000')
        config->defaultaccess = pConfig->defaultaccess;
    else
        config->defaultaccess = defConfig.defaultaccess;

    if (optConf->daemonmode != FLAGUNKNOWN)
        config->daemonmode = optConf->daemonmode;
    else if (pConfig->daemonmode != FLAGUNKNOWN)
        config->daemonmode = pConfig->daemonmode;
    else
        config->daemonmode = defConfig.daemonmode;

    if (optConf->redirect != FLAGUNKNOWN)
        config->redirect = optConf->redirect;
    else if (pConfig->redirect != FLAGUNKNOWN)
        config->redirect = pConfig->redirect;
    else
        config->redirect = defConfig.redirect;

    if (optConf->autocomplete != FLAGUNKNOWN)
        config->autocomplete = optConf->autocomplete;
    else if (pConfig->autocomplete != FLAGUNKNOWN)
        config->autocomplete = pConfig->autocomplete;
    else
        config->autocomplete = defConfig.autocomplete;

    if (optConf->loghostnames != FLAGUNKNOWN)
        config->loghostnames = optConf->loghostnames;
    else if (pConfig->loghostnames != FLAGUNKNOWN)
        config->loghostnames = pConfig->loghostnames;
    else
        config->loghostnames = defConfig.loghostnames;

    if (optConf->unifiedlog != (char *)0) {
        config->unifiedlog = StrDup(optConf->unifiedlog);
        if (config->unifiedlog == (char *)0)
            OutOfMem();
    } else if (pConfig->unifiedlog != (char *)0) {
        config->unifiedlog = StrDup(pConfig->unifiedlog);
        if (config->unifiedlog == (char *)0)
            OutOfMem();
    } else if (defConfig.unifiedlog != (char *)0) {
        config->unifiedlog = StrDup(defConfig.unifiedlog);
        if (config->unifiedlog == (char *)0)
            OutOfMem();
    }

    if (optConf->initdelay != 0)
        config->initdelay = optConf->initdelay;
    else if (pConfig->initdelay != 0)
        config->initdelay = pConfig->initdelay;
    else
        config->initdelay = defConfig.initdelay;

    if (pConfig->socketmode != 0)
        config->socketmode = pConfig->socketmode;
    else
        config->socketmode = defConfig.socketmode;

#if HAVE_OPENSSL
    if (optConf->sslrequired != FLAGUNKNOWN)
        config->sslrequired = optConf->sslrequired;
    else if (pConfig->sslrequired != FLAGUNKNOWN)
        config->sslrequired = pConfig->sslrequired;
    else
        config->sslrequired = defConfig.sslrequired;

    if (optConf->sslreqclientcert != FLAGUNKNOWN)
        config->sslreqclientcert = optConf->sslreqclientcert;
    else if (pConfig->sslreqclientcert != FLAGUNKNOWN)
        config->sslreqclientcert = pConfig->sslreqclientcert;
    else
        config->sslreqclientcert = defConfig.sslreqclientcert;

    if (optConf->sslcredentials != (char *)0)
        config->sslcredentials = StrDup(optConf->sslcredentials);
    else if (pConfig->sslcredentials != (char *)0)
        config->sslcredentials = StrDup(pConfig->sslcredentials);
    else
        config->sslcredentials = StrDup(defConfig.sslcredentials);

    if (optConf->sslcacertificatefile != (char *)0)
        config->sslcacertificatefile = StrDup(optConf->sslcacertificatefile);
    else if (pConfig->sslcacertificatefile != (char *)0)
        config->sslcacertificatefile = StrDup(pConfig->sslcacertificatefile);
    else
        config->sslcacertificatefile = StrDup(defConfig.sslcacertificatefile);
#endif

#if HAVE_SETPROCTITLE
    if (optConf->setproctitle != FLAGUNKNOWN)
        config->setproctitle = optConf->setproctitle;
    else if (pConfig->setproctitle != FLAGUNKNOWN)
        config->setproctitle = pConfig->setproctitle;
    else
        config->setproctitle = defConfig.setproctitle;
#endif

#if HAVE_DMALLOC && DMALLOC_MARK_MAIN
    dmallocMarkMain = dmalloc_mark();
#endif

    if (pGroups == (GRPENT *)0 && pRCList == (REMOTE *)0) {
        Error("no consoles found in configuration file");
    } else if (fSyntaxOnly) {
        /* short-circuit */
#if USE_UNIX_DOMAIN_SOCKETS
    } else if (VerifyEmptyDirectory(interface) == -1) {
        Error("Master(): %s: unusable socket directory", interface);
#endif
    } else {
#if HAVE_OPENSSL
        /* Prep the SSL layer */
        SetupSSL();
#endif
#if HAVE_GSSAPI
        SetupGSSAPI();
#endif

        if (config->daemonmode == FLAGTRUE)
            Daemonize();

        ReopenUnifiedlog();

        /* spawn all the children, so fix kids has an initial pid
         */
        for (pGE = pGroups; pGE != (GRPENT *)0; pGE = pGE->pGEnext) {
            if (pGE->imembers == 0)
                continue;

            Spawn(pGE, -1);
            Verbose("group #%d pid %lu on port %hu", pGE->id,
                    (unsigned long)pGE->pid, pGE->port);
        }

#if HAVE_SETPROCTITLE
        if (config->setproctitle == FLAGTRUE) {
            REMOTE *pRC;
            GRPENT *pGE;
            int local = 0, remote = 0;
            for (pGE = pGroups; pGE != (GRPENT *)0; pGE = pGE->pGEnext)
                local += pGE->imembers;
            for (pRC = pRCList; (REMOTE *)0 != pRC; pRC = pRC->pRCnext)
                remote++;
            setproctitle("master: port %hu, %d local, %d remote",
#if USE_IPV6
                         (unsigned short)strtol(config->primaryport, NULL, 10),
#elif USE_UNIX_DOMAIN_SOCKETS
                         (unsigned short)0,
#else
                         bindPort,
#endif
                         local, remote);
        }
#endif

        if (fVerbose) {
            ACCESS *pACtmp;
            for (pACtmp = pACList; pACtmp != (ACCESS *)0;
                 pACtmp = pACtmp->pACnext) {
                Verbose("access type `%c' for `%s'", pACtmp->ctrust,
                        pACtmp->pcwho);
            }
        }

        pRCUniq = FindUniq(pRCList);

        /* output unique console server peers?
         */
        if (fVerbose) {
            REMOTE *pRC;
            for (pRC = pRCUniq; (REMOTE *)0 != pRC; pRC = pRC->pRCuniq) {
                Verbose("peer server on `%s'", pRC->rhost);
            }
        }

        fflush(stdout);
        fflush(stderr);
        Master();

        /* stop putting kids back, and shoot them
         */
        SimpleSignal(SIGCHLD, SIG_DFL);
        SignalKids(SIGTERM);
    }

    if (unifiedlog != (CONSFILE *)0)
        FileClose(&unifiedlog);

    DumpDataStructures();

    Msg("terminated");
    endpwent();
    if (fSyntaxOnly && fErrorPrinted)
        Bye(EX_DATAERR);
    else
        Bye(EX_OK);
    return EX_OK; /* never gets here clears the compiler warning */
}
