/*
 * tds_internal.h — internal types shared across the single-TU TDS
 * implementation. Not part of the public contract in tds.h.
 */
#ifndef WSUSBOF_TDS_INTERNAL_H
#define WSUSBOF_TDS_INTERNAL_H

#include <windows.h>
#ifndef SECURITY_WIN32
#define SECURITY_WIN32
#endif
#include <sspi.h>

#define TDS_MAX_COLS 16

/* growable byte buffer */
typedef struct {
    unsigned char *data;
    size_t len, cap;
} buf;

struct tds_conn {
    HANDLE hPipe;              /* local WID named pipe */
    unsigned char pid;         /* outbound packet id */
    CredHandle hcred;
    CtxtHandle hctx;
    int login_ok;              /* 1 once LOGINACK seen */
    char err[512];
};

/* column metadata for the (minimal) row parsing we support */
#define TDS_MAX_COLS 16

typedef struct {
    unsigned char type;        /* wire type token of the column */
    unsigned short size;       /* max size for size-prefixed types */
    unsigned char fixed;       /* fixed byte size for fixed types, 0 if var */
} tds_col;

typedef struct {
    unsigned int ncols;
    tds_col cols[TDS_MAX_COLS];
} tds_meta;

/* helpers exposed within the TU */
void *xmalloc(size_t n);
void  xfree(void *p);
void  xmemcpy(void *d, const void *s, size_t n);
void  xmemset(void *d, int c, size_t n);
unsigned int xstrlen(const char *s);
unsigned int xwcslen(const unsigned short *s);
int tds_handshake(struct tds_conn *c, const char *database);
int tds_prelogin(struct tds_conn *c, unsigned char *enc_out);
int tds_login(struct tds_conn *c, const char *database,
              const unsigned char *sspi1, size_t sspi1len);

#endif
