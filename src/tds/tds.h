/* Minimal TDS 7.4 client API for WSUS SUSDB operations. */
#ifndef WSUSBOF_TDS_H
#define WSUSBOF_TDS_H

#define TDS_BUFLEN_DEFAULT 4096

/* ---- packet types (TDS packet header, byte 0) ---- */
#define TDS_PKT_SQLBATCH  0x01
#define TDS_PKT_RPC       0x03
#define TDS_PKT_TABULAR   0x04   /* responses carrying token streams */
#define TDS_PKT_ATTENTION 0x06
#define TDS_PKT_LOGIN7    0x10
#define TDS_PKT_SSPI      0x11
#define TDS_PKT_PRELOGIN  0x12

/* ---- packet status flags (header, byte 1) ---- */
#define TDS_STAT_EOM      0x01

/* ---- TDS version 7.4 as sent in PRELOGIN/LOGIN7 ---- */
#define TDS_VERSION_7_4   0x74, 0x00, 0x00, 0x04

/* ---- PRELOGIN option tokens ---- */
#define TDS_PREOPT_VERSION        0x00
#define TDS_PREOPT_ENCRYPTION     0x01
#define TDS_PREOPT_INSTOPT        0x02
#define TDS_PREOPT_THREADID       0x03
#define TDS_PREOPT_MARS           0x04
#define TDS_PREOPT_TRACEID        0x05
#define TDS_PREOPT_FEDAUTHREQ     0x06
#define TDS_PREOPT_NONCEOPT       0x07
#define TDS_PREOPT_TERMINATOR     0xFF

/* ---- PRELOGIN encryption negotiation values ---- */
#define TDS_ENC_OFF       0x00
#define TDS_ENC_ON        0x01
#define TDS_ENC_NOT_SUP   0x02
#define TDS_ENC_REQ       0x03

/* ---- token stream types (result parsing — the subset we consume) ---- */
#define TDS_TOK_RETURNSTATUS 0x79
#define TDS_TOK_COLMETADATA  0x81
#define TDS_TOK_RETURNVALUE  0x88
#define TDS_TOK_ORDER        0xA9
#define TDS_TOK_ERROR        0xAA
#define TDS_TOK_INFO         0xAB
#define TDS_TOK_LOGINACK     0xAD
#define TDS_TOK_SSPI         0xED
#define TDS_TOK_ENVCHANGE    0xE3
#define TDS_TOK_ROW          0xD1
#define TDS_TOK_NBCROW       0xD2
#define TDS_TOK_DONE         0xFD
#define TDS_TOK_DONEPROC     0xFE
#define TDS_TOK_DONEINPROC   0xFF

/* ---- error codes from the tds_* API ---- */
#define TDS_OK              0
#define TDS_ERR_TRANSPORT  (-1)
#define TDS_ERR_PROTOCOL   (-2)
#define TDS_ERR_LOGIN       (-3)
#define TDS_ERR_SQLERROR   (-4)   /* server returned an ERROR token */
#define TDS_ERR_MEMORY      (-5)

typedef struct tds_conn tds_conn;

/* Result of a batch: we only surface errors/infos, DONE status, and
 * (later, for `check`) rows as raw text. */
typedef struct tds_msg {
    int   severity;      /* 0 = info, >0 = error class */
    int   state;
    long  msgno;
    unsigned short line;
    char *text;          /* UTF-8, heap-owned by the result */
    struct tds_msg *next;
} tds_msg;

typedef struct tds_result {
    tds_msg *errors;     /* ERROR tokens, severity > 0 */
    tds_msg *infos;      /* INFO tokens */
    unsigned int done_status;   /* DONE flags: 0x02 = error, 0x01 = more */
    unsigned long row_count;    /* from DONE(DONEPROC) if provided */
    char *cells[32];            /* last row's values as ANSI text; NULL if
                                 * a column is NULL or absent. 32 = widest
                                 * SUSDB result set (spGetComputerTargetByName) */
} tds_result;

/* Called once per parsed row (streaming). res->cells holds that row's
 * values; ownership stays with the result — print, don't free. */
typedef void (*tds_row_cb)(tds_result *res, unsigned int ncols);

/* ---- lifecycle ----
 * Transports: local WID named pipe (CreateFile, no winsock) or TCP
 * (winsock) for full SQL Server instances. SSPI (NTLM) via secur32 DFR.
 */
int  tds_connect_pipe(const char *pipename, const char *database, tds_conn **out);
int  tds_connect_tcp(const char *host, unsigned short port, const char *database, tds_conn **out);
void tds_close(tds_conn *c);
const char *tds_last_error(tds_conn *c);

/* ---- execute ---- */
/* sql is UTF-16LE (TDS wire encoding for batch text).
 * On SQL errors returns TDS_ERR_SQLERROR but still populates *out so the
 * caller can print the SQL error text — free *out whenever non-NULL.
 * row_cb (optional) streams each parsed row. */
int  tds_sqlbatch(tds_conn *c, const unsigned short *sql, tds_result **out, tds_row_cb row_cb);
void tds_result_free(tds_result *r);

#endif /* WSUSBOF_TDS_H */
