/*
 * tds.c — minimal TDS 7.4 client for wsusbof. No ODBC/OLEDB/.NET.
 * Named-pipe transport, PRELOGIN, LOGIN7 with SSPI, optional login-leg TLS,
 * SQL batches, and result-token parsing.
 */

#include <windows.h>
#ifndef SECURITY_WIN32
#define SECURITY_WIN32
#endif
#include <sspi.h>
#include <schannel.h>
#include "beacon.h"
#include "tds.h"

#define TDS_MAX_COLS 32

/* growable byte buffer */
typedef struct {
    unsigned char *data;
    size_t len, cap;
} buf;

struct tds_conn {
    HANDLE hPipe;
    unsigned char pid;
    CredHandle hcred;
    CtxtHandle hctx;
    int login_ok;
    int tls_mode;
    struct tds_tls *tls;
    char err[512];
};

typedef struct {
    unsigned char type;
    unsigned short size;
    unsigned char fixed;
    unsigned char plp;      /* (MAX) types: PLP chunked value encoding */
} tds_col;

typedef struct {
    unsigned int ncols;
    tds_col cols[TDS_MAX_COLS];
} tds_meta;

void *xmalloc(size_t n);
void  xfree(void *p);
void  xmemcpy(void *d, const void *s, size_t n);
void  xmemset(void *d, int c, size_t n);
unsigned int xstrlen(const char *s);
unsigned int xwcslen(const unsigned short *s);
int tds_handshake(struct tds_conn *c, const char *database);

/* ---------------- DFR ---------------- */
DECLSPEC_IMPORT HANDLE WINAPI KERNEL32$CreateFileA(LPCSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
DECLSPEC_IMPORT BOOL   WINAPI KERNEL32$ReadFile(HANDLE, LPVOID, DWORD, LPDWORD, LPOVERLAPPED);
DECLSPEC_IMPORT BOOL   WINAPI KERNEL32$WriteFile(HANDLE, LPCVOID, DWORD, LPDWORD, LPOVERLAPPED);
DECLSPEC_IMPORT BOOL   WINAPI KERNEL32$CloseHandle(HANDLE);
DECLSPEC_IMPORT HANDLE WINAPI KERNEL32$GetProcessHeap(void);
DECLSPEC_IMPORT LPVOID WINAPI KERNEL32$HeapAlloc(HANDLE, DWORD, SIZE_T);
DECLSPEC_IMPORT BOOL   WINAPI KERNEL32$HeapFree(HANDLE, DWORD, LPVOID);
DECLSPEC_IMPORT BOOL   WINAPI KERNEL32$PeekNamedPipe(HANDLE, LPVOID, DWORD, LPDWORD, LPDWORD, LPDWORD);
DECLSPEC_IMPORT VOID   WINAPI KERNEL32$Sleep(DWORD);
DECLSPEC_IMPORT DWORD  WINAPI KERNEL32$GetTickCount(void);

DECLSPEC_IMPORT SECURITY_STATUS WINAPI SECUR32$AcquireCredentialsHandleA(SEC_CHAR*, SEC_CHAR*, ULONG, void*, void*, SEC_GET_KEY_FN, void*, PCredHandle, PTimeStamp);
DECLSPEC_IMPORT SECURITY_STATUS WINAPI SECUR32$InitializeSecurityContextA(PCredHandle, PCtxtHandle, SEC_CHAR*, ULONG, ULONG, ULONG, PSecBufferDesc, ULONG, PCtxtHandle, PSecBufferDesc, ULONG*, PTimeStamp);
DECLSPEC_IMPORT SECURITY_STATUS WINAPI SECUR32$QueryContextAttributesA(PCtxtHandle, ULONG, void*);
DECLSPEC_IMPORT SECURITY_STATUS WINAPI SECUR32$EncryptMessage(PCtxtHandle, ULONG, PSecBufferDesc, ULONG);
DECLSPEC_IMPORT SECURITY_STATUS WINAPI SECUR32$FreeContextBuffer(void*);
DECLSPEC_IMPORT SECURITY_STATUS WINAPI SECUR32$FreeCredentialsHandle(PCredHandle);
DECLSPEC_IMPORT SECURITY_STATUS WINAPI SECUR32$DeleteSecurityContext(PCtxtHandle);

/* ---------------- tiny no-CRT helpers ---------------- */
void *xmalloc(size_t n) { return KERNEL32$HeapAlloc(KERNEL32$GetProcessHeap(), HEAP_ZERO_MEMORY, n); }
void  xfree(void *p)    { if (p) KERNEL32$HeapFree(KERNEL32$GetProcessHeap(), 0, p); }

void xmemcpy(void *d, const void *s, size_t n)
{
    unsigned char *dd = (unsigned char *)d; const unsigned char *ss = (const unsigned char *)s;
    while (n--) *dd++ = *ss++;
}

void xmemset(void *d, int c, size_t n)
{
    unsigned char *dd = (unsigned char *)d;
    while (n--) *dd++ = (unsigned char)c;
}

unsigned int xstrlen(const char *s) { unsigned int n = 0; if (s) while (s[n]) n++; return n; }
unsigned int xwcslen(const unsigned short *s) { unsigned int n = 0; if (s) while (s[n]) n++; return n; }

/* little/big-endian accessors */
static void put_be16(unsigned char *p, unsigned short v) { p[0] = (unsigned char)(v >> 8); p[1] = (unsigned char)v; }
static void put_le16(unsigned char *p, unsigned short v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); }
static void put_le32(unsigned char *p, unsigned long v)
{
    p[0] = (unsigned char)v;         p[1] = (unsigned char)(v >> 8);
    p[2] = (unsigned char)(v >> 16); p[3] = (unsigned char)(v >> 24);
}
static unsigned short get_le16(const unsigned char *p) { return (unsigned short)(p[0] | (p[1] << 8)); }
static unsigned long  get_le32(const unsigned char *p) { return p[0] | (p[1] << 8) | ((unsigned long)p[2] << 16) | ((unsigned long)p[3] << 24); }
static unsigned short get_be16(const unsigned char *p) { return (unsigned short)((p[0] << 8) | p[1]); }

/* ---------------- growable buffer ---------------- */
static int buf_reserve(buf *b, size_t extra)
{
    if (b->len + extra <= b->cap) return 1;
    size_t ncap = b->cap ? b->cap * 2 : 4096;
    while (ncap < b->len + extra) ncap *= 2;
    unsigned char *nd = (unsigned char *)xmalloc(ncap);
    if (!nd) return 0;
    if (b->data) { xmemcpy(nd, b->data, b->len); xfree(b->data); }
    b->data = nd; b->cap = ncap;
    return 1;
}

static int buf_put(buf *b, const void *d, size_t n)
{
    if (!buf_reserve(b, n)) return 0;
    xmemcpy(b->data + b->len, d, n);
    b->len += n;
    return 1;
}

static void buf_free(buf *b) { if (b->data) xfree(b->data); b->data = NULL; b->len = b->cap = 0; }

/* forward decls — the TLS section sits above the transport/packet layers */
static void tds_fail(tds_conn *c, const char *msg);
static int tp_send(tds_conn *c, const unsigned char *d, size_t n);
static int tds_send_packet(tds_conn *c, unsigned char type, const unsigned char *payload, size_t plen);
static int tds_recv_message(tds_conn *c, unsigned char *type_out, buf *msg);

/* ---------------- schannel TLS (login leg) ----------------
 * With ENCRYPT_OFF negotiation, SQL/WID requires the TLS handshake after
 * prelogin and the LOGIN7 packet inside a raw TLS record; the server then
 * drops TLS and everything after the login response is plaintext.
 * Handshake tokens are framed as ordinary TDS packets (type 0x12); the
 * LOGIN7 record itself goes on the wire bare (no TDS header around it).
 */
typedef struct tds_tls {
    CredHandle hcred;
    CtxtHandle hctx;
    int have_cred, have_ctxt;
    unsigned long cb_header, cb_trailer, cb_max_msg;
    buf net;        /* accumulated ciphertext from the handshake exchange */
} tds_tls;

#define WSUSBOF_TLS_ISC_FLAGS (ISC_REQ_REPLAY_DETECT | ISC_REQ_SEQUENCE_DETECT | \
                               ISC_REQ_CONFIDENTIALITY | ISC_REQ_ALLOCATE_MEMORY | \
                               ISC_REQ_STREAM | ISC_REQ_MANUAL_CRED_VALIDATION)

static void tls_free(tds_conn *c)
{
    if (!c || !c->tls) return;
    if (c->tls->have_ctxt) SECUR32$DeleteSecurityContext(&c->tls->hctx);
    if (c->tls->have_cred) SECUR32$FreeCredentialsHandle(&c->tls->hcred);
    buf_free(&c->tls->net);
    xfree(c->tls);
    c->tls = NULL;
    c->tls_mode = 0;
}

/* TLS handshake over the TDS pipe: tokens ride inside TDS packets. */
static int tls_handshake(tds_conn *c)
{
    SCHANNEL_CRED cred;
    SecBuffer outb;
    SecBufferDesc outd;
    SecBuffer inb[2];
    SecBufferDesc ind;
    SECURITY_STATUS ss;
    unsigned long flags_out = 0;

    c->tls = (tds_tls *)xmalloc(sizeof(tds_tls));
    if (!c->tls) return TDS_ERR_MEMORY;
    xmemset(c->tls, 0, sizeof(tds_tls));

    xmemset(&cred, 0, sizeof(cred));
    cred.dwVersion = SCHANNEL_CRED_VERSION;
    cred.grbitEnabledProtocols = SP_PROT_TLS1_2_CLIENT;
    cred.dwFlags = SCH_CRED_NO_DEFAULT_CREDS | SCH_CRED_MANUAL_CRED_VALIDATION;

    ss = SECUR32$AcquireCredentialsHandleA(NULL, UNISP_NAME_A, SECPKG_CRED_OUTBOUND,
                                           NULL, &cred, NULL, NULL, &c->tls->hcred, NULL);
    if (ss != SEC_E_OK) {
        tds_fail(c, "TLS: AcquireCredentialsHandle failed");
        tls_free(c);
        return TDS_ERR_LOGIN;
    }
    c->tls->have_cred = 1;

    outb.BufferType = SECBUFFER_TOKEN; outb.cbBuffer = 0; outb.pvBuffer = NULL;
    outd.ulVersion = SECBUFFER_VERSION; outd.cBuffers = 1; outd.pBuffers = &outb;

    ss = SECUR32$InitializeSecurityContextA(&c->tls->hcred, NULL, "localhost",
                                             WSUSBOF_TLS_ISC_FLAGS, 0, 0,
                                             NULL, 0, &c->tls->hctx, &outd, &flags_out, NULL);
    if (ss != SEC_I_CONTINUE_NEEDED && ss != SEC_E_OK) {
        tds_fail(c, "TLS: first InitializeSecurityContext failed");
        tls_free(c);
        return TDS_ERR_LOGIN;
    }
    c->tls->have_ctxt = 1;

    if (outb.cbBuffer && outb.pvBuffer) {
        int rc = tds_send_packet(c, TDS_PKT_PRELOGIN, (const unsigned char *)outb.pvBuffer, outb.cbBuffer);
        SECUR32$FreeContextBuffer(outb.pvBuffer);
        if (rc != TDS_OK) { tls_free(c); return rc; }
    }

    while (ss == SEC_I_CONTINUE_NEEDED) {
        buf msg = {0};
        unsigned char ptype = 0;
        int rc = tds_recv_message(c, &ptype, &msg);
        if (rc != TDS_OK) { buf_free(&msg); tls_free(c); return rc; }
        if (!buf_put(&c->tls->net, msg.data, msg.len)) { buf_free(&msg); tls_free(c); return TDS_ERR_MEMORY; }
        buf_free(&msg);

        inb[0].BufferType = SECBUFFER_TOKEN; inb[0].cbBuffer = (unsigned long)c->tls->net.len; inb[0].pvBuffer = c->tls->net.data;
        inb[1].BufferType = SECBUFFER_EMPTY; inb[1].cbBuffer = 0; inb[1].pvBuffer = NULL;
        ind.ulVersion = SECBUFFER_VERSION; ind.cBuffers = 2; ind.pBuffers = inb;

        outb.BufferType = SECBUFFER_TOKEN; outb.cbBuffer = 0; outb.pvBuffer = NULL;

        ss = SECUR32$InitializeSecurityContextA(&c->tls->hcred, &c->tls->hctx, "localhost",
                                                WSUSBOF_TLS_ISC_FLAGS, 0, 0,
                                                &ind, 0, NULL, &outd, &flags_out, NULL);

        if (ss == SEC_E_INCOMPLETE_MESSAGE)
            continue;               /* need another TDS packet of records */

        if (outb.cbBuffer && outb.pvBuffer) {
            rc = tds_send_packet(c, TDS_PKT_PRELOGIN, (const unsigned char *)outb.pvBuffer, outb.cbBuffer);
            SECUR32$FreeContextBuffer(outb.pvBuffer);
            if (rc != TDS_OK) { tls_free(c); return rc; }
        }

        if (ss == SEC_E_OK) {
            SecPkgContext_StreamSizes sizes;
            if (SECUR32$QueryContextAttributesA(&c->tls->hctx, SECPKG_ATTR_STREAM_SIZES, &sizes) != SEC_E_OK) {
                tds_fail(c, "TLS: QueryContextAttributes failed");
                tls_free(c);
                return TDS_ERR_LOGIN;
            }
            c->tls->cb_header = sizes.cbHeader;
            c->tls->cb_trailer = sizes.cbTrailer;
            c->tls->cb_max_msg = sizes.cbMaximumMessage;
            buf_free(&c->tls->net);
            return TDS_OK;
        }

        if (ss != SEC_I_CONTINUE_NEEDED) {
            tds_fail(c, "TLS: handshake failed mid-exchange");
            tls_free(c);
            return TDS_ERR_LOGIN;
        }

        /* consumed all buffered bytes for this leg; keep any EXTRA leftover */
        if (inb[1].BufferType == SECBUFFER_EXTRA && inb[1].cbBuffer > 0) {
            size_t keep = inb[1].cbBuffer;
            xmemcpy(c->tls->net.data, c->tls->net.data + (c->tls->net.len - keep), keep);
            c->tls->net.len = keep;
        } else {
            buf_free(&c->tls->net);
        }
    }
    return TDS_OK;
}

/* Wrap a TDS packet (full header+payload bytes) in one TLS record and send. */
static int tls_send_packet(tds_conn *c, const unsigned char *pkt, size_t plen)
{
    size_t chunk = plen;
    if (chunk > c->tls->cb_max_msg) chunk = c->tls->cb_max_msg;

    size_t bsize = c->tls->cb_header + chunk + c->tls->cb_trailer;
    unsigned char *rec = (unsigned char *)xmalloc(bsize);
    if (!rec) return TDS_ERR_MEMORY;
    xmemcpy(rec + c->tls->cb_header, pkt, chunk);

    SecBuffer bufs[4];
    SecBufferDesc desc;
    xmemset(bufs, 0, sizeof(bufs));
    bufs[0].BufferType = SECBUFFER_STREAM_HEADER; bufs[0].cbBuffer = c->tls->cb_header; bufs[0].pvBuffer = rec;
    bufs[1].BufferType = SECBUFFER_DATA;          bufs[1].cbBuffer = (unsigned long)chunk; bufs[1].pvBuffer = rec + c->tls->cb_header;
    bufs[2].BufferType = SECBUFFER_STREAM_TRAILER; bufs[2].cbBuffer = c->tls->cb_trailer; bufs[2].pvBuffer = rec + c->tls->cb_header + chunk;
    bufs[3].BufferType = SECBUFFER_EMPTY;         bufs[3].cbBuffer = 0; bufs[3].pvBuffer = NULL;
    desc.ulVersion = SECBUFFER_VERSION; desc.cBuffers = 4; desc.pBuffers = bufs;

    if (SECUR32$EncryptMessage(&c->tls->hctx, 0, &desc, 0) != SEC_E_OK) {
        xfree(rec);
        tds_fail(c, "TLS: EncryptMessage failed");
        return TDS_ERR_TRANSPORT;
    }
    size_t total = bufs[0].cbBuffer + bufs[1].cbBuffer + bufs[2].cbBuffer;
    int rc = tp_send(c, rec, total);
    xfree(rec);
    return rc;
}

/* ---------------- connection lifecycle ---------------- */
void tds_close(tds_conn *c)
{
    if (!c) return;
    if (c->hPipe && c->hPipe != INVALID_HANDLE_VALUE) KERNEL32$CloseHandle(c->hPipe);
    tls_free(c);
    SECUR32$DeleteSecurityContext(&c->hctx);
    SECUR32$FreeCredentialsHandle(&c->hcred);
    xfree(c);
}

const char *tds_last_error(tds_conn *c) { return c ? c->err : "no connection"; }

static void tds_fail(tds_conn *c, const char *msg)
{
    if (c && c->err[0] == 0) {
        unsigned int i = 0;
        while (msg && msg[i] && i < sizeof(c->err) - 1) { c->err[i] = msg[i]; i++; }
        c->err[i] = 0;
    }
}

static int tp_send(tds_conn *c, const unsigned char *d, size_t n)
{
    DWORD done = 0;
    while (n) {
        DWORD chunk = (n > 65536) ? 65536 : (DWORD)n;
        if (!KERNEL32$WriteFile(c->hPipe, d, chunk, &done, NULL) || done != chunk) {
            tds_fail(c, "pipe write failed");
            return TDS_ERR_TRANSPORT;
        }
        d += chunk; n -= chunk;
    }
    return TDS_OK;
}

/* Deadline-guarded read: a BOF may NEVER block the beacon's main thread
 * indefinitely — a silent server must turn into an error, not a frozen
 * session. Polls with PeekNamedPipe; reads only what is available. */
#define TDS_READ_TIMEOUT_MS 20000

static int tp_recv_exact(tds_conn *c, unsigned char *d, size_t n)
{
    DWORD start = KERNEL32$GetTickCount();
    while (n) {
        DWORD avail = 0;
        DWORD got = 0;
        if (!KERNEL32$PeekNamedPipe(c->hPipe, NULL, 0, NULL, &avail, NULL)) {
            tds_fail(c, "PeekNamedPipe failed (server closed?)");
            return TDS_ERR_TRANSPORT;
        }
        if (avail > 0) {
            DWORD chunk = ((DWORD)n < avail) ? (DWORD)n : avail;
            if (!KERNEL32$ReadFile(c->hPipe, d, chunk, &got, NULL) || got == 0) {
                tds_fail(c, "pipe read failed (server closed?)");
                return TDS_ERR_TRANSPORT;
            }
            d += got; n -= got;
        } else {
            if (KERNEL32$GetTickCount() - start > TDS_READ_TIMEOUT_MS) {
                tds_fail(c, "read timeout — server stopped responding");
                return TDS_ERR_TRANSPORT;
            }
            KERNEL32$Sleep(20);
        }
    }
    return TDS_OK;
}

/* Always sets *out (even on error) — the caller reads tds_last_error(*out)
 * and must tds_close(*out). Never fails without a live error string. */
int tds_connect_pipe(const char *pipename, const char *database, tds_conn **out)
{
    tds_conn *c = (tds_conn *)xmalloc(sizeof(tds_conn));
    if (!c) { *out = NULL; return TDS_ERR_MEMORY; }
    xmemset(c, 0, sizeof(tds_conn));
    c->hPipe = INVALID_HANDLE_VALUE;
    *out = c;

    if (!pipename || !*pipename) pipename = "\\\\.\\pipe\\MICROSOFT##WID\\tsql\\query";

    c->hPipe = KERNEL32$CreateFileA(pipename, GENERIC_READ | GENERIC_WRITE,
                                    0, NULL, OPEN_EXISTING, 0, NULL);
    if (c->hPipe == INVALID_HANDLE_VALUE) {
        tds_fail(c, "CreateFile on WID pipe failed (not a WSUS host / not admin / wrong pipe name)");
        return TDS_ERR_TRANSPORT;
    }

    int rc = tds_handshake(c, database ? database : "SUSDB");
    if (rc != TDS_OK) return rc;        /* caller reads c->err, then closes */
    return TDS_OK;
}

/* ---------------- TDS packet layer ----------------
 * Header (8): type, status, length BE (incl header), spid, packetid, window.
 * Payloads > ~4 KB split across packets; only the last carries EOM.
 */
#define TDS_PAYLOAD_MAX 4088

static int tds_send_packet(tds_conn *c, unsigned char type, const unsigned char *payload, size_t plen)
{
    unsigned char *pkt;
    size_t off = 0;

    do {
        size_t chunk = plen - off;
        if (chunk > TDS_PAYLOAD_MAX) chunk = TDS_PAYLOAD_MAX;
        unsigned char last = (off + chunk >= plen);

        c->pid = (unsigned char)(c->pid + 1);

        /* single write per packet: the WID named pipe is message-oriented —
         * a split header/payload write reads as two truncated packets and
         * the server resets the connection */
        pkt = (unsigned char *)xmalloc(chunk + 8);
        if (!pkt) return TDS_ERR_MEMORY;
        pkt[0] = type;
        pkt[1] = last ? TDS_STAT_EOM : 0x00;
        put_be16(pkt + 2, (unsigned short)(chunk + 8));
        put_be16(pkt + 4, 0);            /* spid */
        pkt[6] = c->pid;
        pkt[7] = 0;                      /* window */
        if (chunk) xmemcpy(pkt + 8, payload + off, chunk);

        int rc;
        if (c->tls_mode == 1 && c->tls)
            rc = tls_send_packet(c, pkt, chunk + 8);   /* LOGIN7 leg: TLS record */
        else
            rc = tp_send(c, pkt, chunk + 8);
        xfree(pkt);
        if (rc != TDS_OK) return rc;
        off += chunk;
    } while (off < plen);
    return TDS_OK;
}

static int tds_recv_message(tds_conn *c, unsigned char *type_out, buf *msg)
{
    unsigned char hdr[8];
    int rc = tp_recv_exact(c, hdr, 8);
    if (rc != TDS_OK) return rc;
    if (type_out) *type_out = hdr[0];

    for (;;) {
        unsigned short len = get_be16(hdr + 2);
        if (len < 8) { tds_fail(c, "bad TDS packet length"); return TDS_ERR_PROTOCOL; }
        size_t body = len - 8;
        if (!buf_reserve(msg, body)) return TDS_ERR_MEMORY;
        if (body) {
            rc = tp_recv_exact(c, msg->data + msg->len, body);
            if (rc != TDS_OK) return rc;
        }
        msg->len += body;
        if (hdr[1] & TDS_STAT_EOM) break;
        rc = tp_recv_exact(c, hdr, 8);
        if (rc != TDS_OK) return rc;
    }
    return TDS_OK;
}

/* ---------------- PRELOGIN ----------------
 * Option directory: token(1), offset(BE16), length(BE16); data; 0xFF.
 * We offer VERSION=7.4, ENCRYPTION=ENCRYPT_OFF, INSTOPT=0, THREADID=0.
 */
int tds_prelogin(tds_conn *c, unsigned char *enc_out)
{
    unsigned char full[64];
    /* 5 options: VERSION(6) ENCRYPTION(1) INSTOPT(1) THREADID(4) MARS(1) */
    unsigned int dir = 5 * 5 + 1;
    unsigned int off = 0;
    unsigned int total = dir + 13;

    full[off++] = TDS_PREOPT_VERSION;   put_be16(full + off, (unsigned short)dir);      off += 2; put_be16(full + off, 6); off += 2;
    full[off++] = TDS_PREOPT_ENCRYPTION; put_be16(full + off, (unsigned short)(dir + 6)); off += 2; put_be16(full + off, 1); off += 2;
    full[off++] = TDS_PREOPT_INSTOPT;   put_be16(full + off, (unsigned short)(dir + 7)); off += 2; put_be16(full + off, 1); off += 2;
    full[off++] = TDS_PREOPT_THREADID;  put_be16(full + off, (unsigned short)(dir + 8)); off += 2; put_be16(full + off, 4); off += 2;
    full[off++] = TDS_PREOPT_MARS;      put_be16(full + off, (unsigned short)(dir + 12)); off += 2; put_be16(full + off, 1); off += 2;
    full[off++] = TDS_PREOPT_TERMINATOR;

    unsigned char *data = full + dir;
    data[0] = 0x09; data[1] = 0x00; data[2] = 0x00; data[3] = 0x00; data[4] = 0x00; data[5] = 0x00; /* client version 9.0.0.0 */
    data[6] = TDS_ENC_OFF;
    data[7] = 0x00;            /* instance */
    xmemset(data + 8, 0, 4);   /* thread id */
    data[12] = 0x00;           /* MARS off */

    int rc = tds_send_packet(c, TDS_PKT_PRELOGIN, full, total);
    if (rc != TDS_OK) return rc;

    buf reply = {0};
    unsigned char ptype = 0;
    rc = tds_recv_message(c, &ptype, &reply);
    if (rc != TDS_OK) { buf_free(&reply); return rc; }

    /* Servers reply with type 0x12 (spec) OR 0x04 (observed from WID — the
     * payload is a normal prelogin option table either way). */
    if (ptype != TDS_PKT_PRELOGIN && ptype != TDS_PKT_TABULAR) {
        buf_free(&reply);
        tds_fail(c, "bad PRELOGIN reply type");
        return TDS_ERR_PROTOCOL;
    }

    unsigned char enc = 0xFF;
    size_t i = 0;
    while (i + 5 <= reply.len && reply.data[i] != TDS_PREOPT_TERMINATOR) {
        unsigned char tok = reply.data[i];
        unsigned short o = get_be16(reply.data + i + 1);
        unsigned short l = get_be16(reply.data + i + 3);
        if ((size_t)o + l > reply.len) { buf_free(&reply); tds_fail(c, "bad prelogin option bounds"); return TDS_ERR_PROTOCOL; }
        if (tok == TDS_PREOPT_ENCRYPTION) {
            if (l != 1) { buf_free(&reply); tds_fail(c, "bad ENCRYPTION option length"); return TDS_ERR_PROTOCOL; }
            enc = reply.data[o];
        }
        i += 5;
    }
    buf_free(&reply);

    if (enc == 0xFF) { tds_fail(c, "no ENCRYPTION option in PRELOGIN reply"); return TDS_ERR_PROTOCOL; }
    BeaconPrintf(CALLBACK_OUTPUT, "[*] prelogin: server negotiated encryption 0x%02x", enc);
    if (enc_out) *enc_out = enc;
    return TDS_OK;
}

/* ---------------- SSPI (Negotiate -> NTLM) ----------------
 * No target SPN: NTLM needs none and local WID accepts it. If the box
 * forces Kerberos-only this fails at the second leg; then we add an SPN arg.
 */
#define WSUSBOF_ISC_FLAGS (ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_CONNECTION)

static int sspi_first_blob(tds_conn *c, buf *blob)
{
    SecBuffer outb;
    SecBufferDesc outd;
    SECURITY_STATUS st;
    ULONG attrs = 0;

    st = SECUR32$AcquireCredentialsHandleA(NULL, "Negotiate", SECPKG_CRED_OUTBOUND,
                                           NULL, NULL, NULL, NULL, &c->hcred, NULL);
    if (st != SEC_E_OK) { tds_fail(c, "AcquireCredentialsHandle failed"); return TDS_ERR_LOGIN; }

    outb.BufferType = SECBUFFER_TOKEN; outb.cbBuffer = 0; outb.pvBuffer = NULL;
    outd.ulVersion = SECBUFFER_VERSION; outd.cBuffers = 1; outd.pBuffers = &outb;

    st = SECUR32$InitializeSecurityContextA(&c->hcred, NULL, NULL, WSUSBOF_ISC_FLAGS,
                                            0, SECURITY_NATIVE_DREP, NULL, 0,
                                            &c->hctx, &outd, &attrs, NULL);
    if (st != SEC_I_CONTINUE_NEEDED && st != SEC_E_OK) {
        tds_fail(c, "SSPI first leg failed");
        return TDS_ERR_LOGIN;
    }
    if (outb.cbBuffer && !buf_put(blob, outb.pvBuffer, outb.cbBuffer)) return TDS_ERR_MEMORY;
    if (outb.cbBuffer) SECUR32$FreeContextBuffer(outb.pvBuffer);
    return TDS_OK;
}

static int sspi_continue(tds_conn *c, const unsigned char *in, size_t inlen,
                         buf *out, int *complete)
{
    SecBuffer inb, outb;
    SecBufferDesc ind, outd;
    SECURITY_STATUS st;
    ULONG attrs = 0;

    inb.BufferType = SECBUFFER_TOKEN; inb.cbBuffer = (unsigned long)inlen; inb.pvBuffer = (void *)in;
    ind.ulVersion = SECBUFFER_VERSION; ind.cBuffers = 1; ind.pBuffers = &inb;
    outb.BufferType = SECBUFFER_TOKEN; outb.cbBuffer = 0; outb.pvBuffer = NULL;
    outd.ulVersion = SECBUFFER_VERSION; outd.cBuffers = 1; outd.pBuffers = &outb;

    st = SECUR32$InitializeSecurityContextA(&c->hcred, &c->hctx, NULL, WSUSBOF_ISC_FLAGS,
                                            0, SECURITY_NATIVE_DREP, &ind, 0,
                                            &c->hctx, &outd, &attrs, NULL);
    if (st != SEC_E_OK && st != SEC_I_CONTINUE_NEEDED) {
        tds_fail(c, "SSPI continuation rejected (token not valid for this DB?)");
        return TDS_ERR_LOGIN;
    }
    if (outb.cbBuffer && !buf_put(out, outb.pvBuffer, outb.cbBuffer)) return TDS_ERR_MEMORY;
    if (outb.cbBuffer) SECUR32$FreeContextBuffer(outb.pvBuffer);
    *complete = (st == SEC_E_OK);
    return TDS_OK;
}

/* ---------------- LOGIN7 ----------------
 * Wire layout:
 * Fixed 36 bytes: Length(4) TDSVersion(4)=0x74000004 PacketSize(4)
 *   ClientProgVer(4) ClientPID(4) ConnectionID(4) OptionFlags1(1)
 *   OptionFlags2(1) — bit 7 = fIntSecurity for SSPI — TypeFlags(1)
 *   OptionFlags3(1) ClientTimeZone(4) ClientLCID(4).
 * Table @36, 58 bytes total: 9 (offset,len) pairs — hostname, user,
 *   password, appname, servername, unused, cltintname, language, database —
 *   then 6 raw ClientID bytes, then SSPI, atchdbfile, changepassword pairs,
 *   then a 4-byte SSPI-long length (0 unless blob > 64K).
 * String lengths are in UTF-16 CHARS; the SSPI length is in BYTES.
 */
static void put_sso(unsigned char *p, unsigned short off, unsigned short len)
{
    put_le16(p, off); put_le16(p + 2, len);
}

/* append a NUL-terminated ucs2 string; out_chars receives the CHAR count */
static size_t ucs2_append(buf *b, const char *ascii, unsigned short *out_chars)
{
    size_t start = b->len;
    unsigned int n = xstrlen(ascii);
    unsigned int i;
    if (!buf_reserve(b, (size_t)(n + 1) * 2)) { *out_chars = 0; return (size_t)-1; }
    for (i = 0; i < n; i++) {
        b->data[b->len++] = (unsigned char)ascii[i];
        b->data[b->len++] = 0;
    }
    b->data[b->len++] = 0; b->data[b->len++] = 0;
    *out_chars = (unsigned short)n;
    return start;
}

int tds_login(tds_conn *c, const char *database, const unsigned char *sspi1, size_t sspi1len)
{
    buf var = {0};
    size_t off_host, off_user, off_pass, off_app, off_svr, off_unused;
    size_t off_clt, off_lang, off_db, off_sspi, off_atch, off_chgpw;
    unsigned short len_host, len_user, len_pass, len_app, len_svr;
    unsigned short len_clt, len_lang, len_db, len_atch, len_chgpw;
    const char *host = "wsusbof";
    const char *app  = "wsusbof";
    const char *db   = (database && *database) ? database : "";
    const size_t hdr = 36, tbl = 58;

    /* variable section, in table order */
    off_host  = ucs2_append(&var, host, &len_host);
    off_user  = ucs2_append(&var, "", &len_user);
    off_pass  = ucs2_append(&var, "", &len_pass);
    off_app   = ucs2_append(&var, app, &len_app);
    off_svr   = ucs2_append(&var, "", &len_svr);
    off_unused = var.len;                       /* zero-length, no data */
    off_clt   = ucs2_append(&var, app, &len_clt);   /* CltIntName */
    off_lang  = ucs2_append(&var, "", &len_lang);
    off_db    = ucs2_append(&var, db, &len_db);
    off_sspi  = var.len;
    if (!buf_put(&var, sspi1, sspi1len)) { buf_free(&var); return TDS_ERR_MEMORY; }
    off_atch  = ucs2_append(&var, "", &len_atch);
    off_chgpw = ucs2_append(&var, "", &len_chgpw);

    if (off_host == (size_t)-1 || off_app == (size_t)-1 || off_db == (size_t)-1 ||
        off_clt == (size_t)-1) {
        buf_free(&var);
        return TDS_ERR_MEMORY;
    }

    size_t total = hdr + tbl + var.len;
    if (total > 65535 || sspi1len > 65535) { buf_free(&var); return TDS_ERR_PROTOCOL; }
    unsigned char *lg = (unsigned char *)xmalloc(total);
    if (!lg) { buf_free(&var); return TDS_ERR_MEMORY; }
    xmemset(lg, 0, total);

    put_le32(lg + 0, (unsigned long)total);
    put_le32(lg + 4, 0x74000004);               /* TDS 7.4 */
    put_le32(lg + 8, 0x1000);                   /* requested packet size */
    put_le32(lg + 12, 0x07000000);               /* ClientProgVer */
    put_le32(lg + 16, 1234);                     /* ClientPID */
    put_le32(lg + 20, 0);                        /* ConnectionID */
    lg[24] = 0x00;                               /* OptionFlags1 */
    lg[25] = 0x80;                               /* OptionFlags2: fIntSecurity (SSPI) */
    lg[26] = 0x00;                               /* TypeFlags */
    lg[27] = 0x00;                               /* OptionFlags3 */
    put_le32(lg + 28, 0);                        /* ClientTimeZone */
    put_le32(lg + 32, 0x00000409);               /* ClientLCID en-US */

#define LOGIN_OFF(v) ((unsigned short)(hdr + tbl + (v)))
    unsigned char *t = lg + hdr;
    put_sso(t +  0, LOGIN_OFF(off_host),  len_host);
    put_sso(t +  4, LOGIN_OFF(off_user),  len_user);
    put_sso(t +  8, LOGIN_OFF(off_pass),  len_pass);
    put_sso(t + 12, LOGIN_OFF(off_app),   len_app);
    put_sso(t + 16, LOGIN_OFF(off_svr),   len_svr);
    put_sso(t + 20, LOGIN_OFF(off_unused), 0);
    put_sso(t + 24, LOGIN_OFF(off_clt),    len_clt);
    put_sso(t + 28, LOGIN_OFF(off_lang),   len_lang);
    put_sso(t + 32, LOGIN_OFF(off_db),     len_db);
    t[36] = 0x00; t[37] = 0x50; t[38] = 0x56;
    t[39] = 0x00; t[40] = 0x00; t[41] = 0x01;
    put_sso(t + 42, LOGIN_OFF(off_sspi), (unsigned short)sspi1len);
    put_sso(t + 46, LOGIN_OFF(off_atch),   len_atch);
    put_sso(t + 50, LOGIN_OFF(off_chgpw), len_chgpw);
    put_le32(t + 54, 0);
#undef LOGIN_OFF

    xmemcpy(lg + hdr + tbl, var.data, var.len);
    buf_free(&var);

    int rc = tds_send_packet(c, TDS_PKT_LOGIN7, lg, total);
    xfree(lg);
    return rc;
}

/* ---------------- token stream ---------------- */
static void free_msgs(tds_msg *m)
{
    while (m) { tds_msg *n = m->next; xfree(m->text); xfree(m); m = n; }
}

void tds_result_free(tds_result *r)
{
    unsigned int i;
    if (!r) return;
    free_msgs(r->errors);
    free_msgs(r->infos);
    for (i = 0; i < TDS_MAX_COLS; i++) if (r->cells[i]) xfree(r->cells[i]);
    xfree(r);
}

static tds_msg *parse_msg_token(const unsigned char *p, size_t len)
{
    tds_msg *m;
    unsigned int ml, i, j = 0;
    if (len < 8) return NULL;
    ml = get_le16(p + 6);
    if ((size_t)ml * 2 > len - 8) return NULL;
    m = (tds_msg *)xmalloc(sizeof(tds_msg));
    if (!m) return NULL;
    m->text = (char *)xmalloc((size_t)ml + 1);
    if (!m->text) { xfree(m); return NULL; }
    m->msgno = (long)get_le32(p);
    m->state = p[4];
    m->severity = p[5];
    for (i = 0; i < ml; i++) {
        unsigned short ch = get_le16(p + 8 + 2 * i);
        if (ch >= 32 && ch < 127) m->text[j++] = (char)ch;
        else if (j && m->text[j - 1] != ' ') m->text[j++] = ' ';
    }
    m->text[j] = 0;
    return m;
}

/* COLMETADATA: Count(2, 0xFFFF = none), per column: UserType(4) Flags(2)
 * TypeInfo(token(1) + params). Supported parameter shapes:
 *   0xA7/0xE7/0xAF/0xEF (var/char families): maxlen(2) + collation(5)
 *   0xAD/0xA5 (big binary/varbinary): maxlen(2)
 *   0x26 INTN / 0x68 BITN / 0x6D FLOATN / 0x6E MONEYN / 0x6F DATETIMEN: size(1)
 *   0x6A DECIMALN / 0x6C NUMERICN: size(1) + precision(1) + scale(1)
 *   0x24 GUID / 0x7F INT8 / 0x38 INT4 / 0x34 INT2 / 0x30 INT1 / 0x3B BIT /
 *   0x3D DATETIME / 0x3A DATETIME4: fixed sizes, no parameter bytes
 */
static int parse_colmetadata(const unsigned char *p, size_t avail, tds_meta *meta, size_t *consumed)
{
    size_t i = 0;
    unsigned int ci;
    if (avail < 2) return TDS_ERR_PROTOCOL;
    unsigned int ncols = get_le16(p); p += 2; i = 2;
    if (ncols == 0xFFFF) { meta->ncols = 0; *consumed = 2; return TDS_OK; }
    if (ncols > TDS_MAX_COLS) return TDS_ERR_PROTOCOL;
    meta->ncols = ncols;

    for (ci = 0; ci < ncols; ci++) {
        if (i + 7 > avail) return TDS_ERR_PROTOCOL;
        p += 6; i += 6;                        /* UserType(4) + Flags(2) */
        unsigned char ty = *p++; i++;
        meta->cols[ci].type = ty;
        meta->cols[ci].size = 0;
        meta->cols[ci].fixed = 0;
        switch (ty) {
        case 0xA7: case 0xE7: case 0xAF: case 0xEF:   /* char families: maxlen(2) + collation(5) */
            if (i + 7 > avail) return TDS_ERR_PROTOCOL;
            meta->cols[ci].size = get_le16(p);
            if (meta->cols[ci].size == 0xFFFF)        /* (MAX): PLP chunked values */
                meta->cols[ci].plp = 1;
            p += 7; i += 7;
            break;
        case 0xAD: case 0xA5:                        /* BIGBINARY/BIGVARBINARY: maxlen(2), no collation */
            if (i + 2 > avail) return TDS_ERR_PROTOCOL;
            meta->cols[ci].size = get_le16(p);
            if (meta->cols[ci].size == 0xFFFF)        /* varbinary(max): PLP chunked values */
                meta->cols[ci].plp = 1;
            p += 2; i += 2;
            break;
        case 0x26: case 0x68:                     /* INTN/BITN: size(1) */
        case 0x6D: case 0x6E: case 0x6F:         /* FLOATN/MONEYN/DATETIMEN: size(1) */
        case 0x24:                                /* GUID: BYTELEN_TYPE — size(1), always 16 */
        case 0x28: case 0x29:                    /* DATEN/TIMEN: scale(1) */
        case 0x2A: case 0x2B:                    /* DATETIME2N/DATETIMEOFFSN: scale(1) */
        case 0x2F: case 0x27: case 0x2D: case 0x25: /* legacy char/varchar/binary: size(1) */
            if (i + 1 > avail) return TDS_ERR_PROTOCOL;
            meta->cols[ci].fixed = *p++;
            i++;
            break;
        case 0x6A: case 0x6C:                    /* DECIMALN/NUMERICN: size+prec+scale */
            if (i + 3 > avail) return TDS_ERR_PROTOCOL;
            meta->cols[ci].fixed = *p;
            p += 3; i += 3;
            break;
        case 0x7F: meta->cols[ci].fixed = 8; break; /* INT8 */
        case 0x32: meta->cols[ci].fixed = 1; break;  /* BIT */
        case 0x3B: meta->cols[ci].fixed = 4; break;  /* FLT4 */
        case 0x3E: meta->cols[ci].fixed = 8; break;  /* FLT8 */
        case 0x3C: meta->cols[ci].fixed = 8; break;  /* MONEY */
        case 0x7A: meta->cols[ci].fixed = 4; break;  /* MONEY4 */
        case 0x3D: meta->cols[ci].fixed = 8;  break;  /* DATETIME */
        case 0x3A: meta->cols[ci].fixed = 4;  break;  /* DATETIM4 */
        case 0x38: meta->cols[ci].fixed = 4; break;
        case 0x34: meta->cols[ci].fixed = 2; break;
        case 0x30: meta->cols[ci].fixed = 1; break;
        default:
            return TDS_ERR_PROTOCOL;
        }
        if (i + 1 > avail) return TDS_ERR_PROTOCOL;
        unsigned int name_chars = *p++; i++;
        if ((size_t)name_chars * 2 > avail - i) return TDS_ERR_PROTOCOL;
        p += name_chars * 2;
        i += name_chars * 2;
    }
    *consumed = i;
    return TDS_OK;
}

/* render raw bytes as 0x-hex (truncated) into a heap string */
static char *hex_alloc(const unsigned char *d, unsigned int n)
{
    unsigned int i, shown = (n > 16) ? 16 : n;
    char *txt = (char *)xmalloc(2 + 2 * shown + (n > 16 ? 3 : 0) + 1);
    if (!txt) return NULL;
    unsigned int w = 0;
    txt[w++] = '0'; txt[w++] = 'x';
    for (i = 0; i < shown; i++) {
        static const char hx[] = "0123456789abcdef";
        txt[w++] = hx[d[i] >> 4];
        txt[w++] = hx[d[i] & 0xf];
    }
    if (n > 16) { txt[w++] = '.'; txt[w++] = '.'; txt[w++] = '.'; }
    txt[w] = 0;
    return txt;
}

static void set_cell(tds_result *res, unsigned int ci, char *txt)
{
    if (res->cells[ci]) xfree(res->cells[ci]);
    res->cells[ci] = txt;
}

/* uniqueidentifier wire bytes -> canonical dashed string (heap-owned) */
static char *guid_alloc(const unsigned char *d)
{
    static const char hx[] = "0123456789abcdef";
    char *txt = (char *)xmalloc(37);
    unsigned int v;
    int i, j = 0;
    if (!txt) return NULL;

    v = get_le32(d);
    for (i = 28; i >= 0; i -= 4) txt[j++] = hx[(v >> i) & 0xF];
    txt[j++] = '-';
    v = get_le16(d + 4);
    for (i = 12; i >= 0; i -= 4) txt[j++] = hx[(v >> i) & 0xF];
    txt[j++] = '-';
    v = get_le16(d + 6);
    for (i = 12; i >= 0; i -= 4) txt[j++] = hx[(v >> i) & 0xF];
    txt[j++] = '-';
    for (i = 8; i < 10; i++) { txt[j++] = hx[d[i] >> 4]; txt[j++] = hx[d[i] & 0xF]; }
    txt[j++] = '-';
    for (i = 10; i < 16; i++) { txt[j++] = hx[d[i] >> 4]; txt[j++] = hx[d[i] & 0xF]; }
    txt[j] = 0;
    return txt;
}

/* unsigned int -> heap decimal string */
static char *udec_alloc(unsigned long long v)
{
    char tmp[24];
    char *txt;
    unsigned int tn = 0, w = 0;
    if (v == 0) tmp[tn++] = '0';
    else while (v && tn < 23) { tmp[tn++] = (char)('0' + (v % 10)); v /= 10; }
    txt = (char *)xmalloc(tn + 1);
    if (!txt) return NULL;
    while (tn) txt[w++] = tmp[--tn];
    txt[w] = 0;
    return txt;
}

/* PLP value ((MAX) types): 8-byte total length (0 = NULL), then chunks of
 * 4-byte length + data, terminated by a 0-length chunk. Text is bounded
 * (128 KB) to keep the heap profile sane inside the beacon. */
static int parse_plp_value(const unsigned char *p, size_t avail, const tds_col *col,
                           char **out, size_t *consumed)
{
    const size_t text_cap = 128 * 1024;
    size_t i = 0, w = 0;
    unsigned int k;
    unsigned long long total = 0;
    char *txt;

    if (avail < 8) return TDS_ERR_PROTOCOL;
    for (k = 0; k < 8; k++) total |= ((unsigned long long)p[k]) << (8 * k);
    i = 8;
    if (total == 0) { *out = NULL; *consumed = i; return TDS_OK; }   /* NULL */

    /* walk the chunks; render only what fits the text cap */
    txt = (char *)xmalloc(text_cap + 1);
    if (!txt) return TDS_ERR_MEMORY;

    for (;;) {
        unsigned long cl;
        if (i + 4 > avail) { xfree(txt); return TDS_ERR_PROTOCOL; }
        cl = get_le32(p + i); i += 4;
        if (cl == 0) break;                    /* terminator */
        if (i + cl > avail) { xfree(txt); return TDS_ERR_PROTOCOL; }
        if (col->type == 0xE7 || col->type == 0xEF) {          /* nvarchar(max): UTF-16 */
            unsigned int n = cl / 2, c;
            for (c = 0; c < n; c++) {
                unsigned short ch = get_le16(p + i + 2 * c);
                if (w >= text_cap) break;
                if (ch >= 32 && ch < 127) txt[w++] = (char)ch;
                else if (w && txt[w - 1] != ' ') txt[w++] = ' ';
            }
        } else if (col->type == 0xA7 || col->type == 0xAF) {   /* varchar(max): raw */
            unsigned int c;
            for (c = 0; c < cl; c++) {
                if (w >= text_cap) break;
                txt[w++] = (char)p[i + c];
            }
        } else if (w == 0) {                                   /* binary(max): hex head only */
            unsigned int head = (cl > 16) ? 16 : (unsigned int)cl;
            char *hex = hex_alloc(p + i, head);
            if (!hex) { xfree(txt); return TDS_ERR_MEMORY; }
            xmemcpy(txt, hex, xstrlen(hex));
            w = xstrlen(hex);
            xfree(hex);
        }
        i += cl;
    }
    txt[w] = 0;
    *out = txt;
    *consumed = i;
    return TDS_OK;
}

/* ROW (0xD1): per column —
 *   - 2-byte length-prefixed families (var/char/binary): 0xFFFF = NULL
 *   - 1-byte length-prefixed "N" types (INTN/BITN/FLOATN/MONEYN/DATETIMEN/
 *     DECIMALN/NUMERICN/GUID): 0 = NULL
 *   - fixed types (INT8/INT4/INT2/INT1/BIT/DATETIME/DATETIME4): raw bytes
 * NBCROW (0xD2) callers pass a null bitmap: 1 bit per column, 1 = NULL
 * (LSB-first); those columns carry no value bytes at all.
 * The row callback (if set) fires per parsed row; cells hold the LAST row
 * after the batch completes. */
static int parse_row(const unsigned char *p, size_t avail, const tds_meta *meta,
                     tds_result *res, tds_row_cb row_cb, size_t *consumed,
                     const unsigned char *nullbits)
{
    size_t i = 0;
    unsigned int ci;
    for (ci = 0; ci < meta->ncols; ci++) {
        unsigned char ty = meta->cols[ci].type;
        if (nullbits && ((nullbits[ci >> 3] >> (ci & 7)) & 1)) {
            set_cell(res, ci, NULL);
            continue;
        }
        if (ty == 0xA7 || ty == 0xE7 || ty == 0xAF || ty == 0xEF ||
            ty == 0xAD || ty == 0xA5) {                    /* 2-byte len-prefixed families */
            char *txt = NULL;
            if (meta->cols[ci].plp) {
                /* (MAX) type: PLP chunked value instead of the 2-byte length */
                size_t used = 0;
                int rc = parse_plp_value(p + i, avail - i, &meta->cols[ci], &txt, &used);
                if (rc != TDS_OK) return rc;
                set_cell(res, ci, txt);
                i += used;
                continue;
            }
            if (i + 2 > avail) return TDS_ERR_PROTOCOL;
            unsigned short dl = get_le16(p + i); i += 2;
            if (dl == 0xFFFF) {                            /* NULL */
                set_cell(res, ci, NULL);
                continue;
            }
            if (i + dl > avail) return TDS_ERR_PROTOCOL;
            if (ty == 0xA7 || ty == 0xAF || ty == 0xAD || ty == 0xA5) {
                if (ty == 0xAD || ty == 0xA5) txt = hex_alloc(p + i, dl);
                else {
                    txt = (char *)xmalloc((size_t)dl + 1);
                    if (txt) { xmemcpy(txt, p + i, dl); txt[dl] = 0; }
                }
            } else {
                unsigned int n = dl / 2, k;
                txt = (char *)xmalloc((size_t)n + 1);
                if (txt) { for (k = 0; k < n; k++) txt[k] = (char)get_le16(p + i + 2 * k); txt[n] = 0; }
            }
            if (!txt) return TDS_ERR_MEMORY;
            set_cell(res, ci, txt);
            i += dl;
        } else if (ty == 0x26 || ty == 0x68 || ty == 0x6D ||
                   ty == 0x6E || ty == 0x6F || ty == 0x6A || ty == 0x6C ||
                   ty == 0x28 || ty == 0x29 || ty == 0x2A || ty == 0x2B ||
                   ty == 0x2F || ty == 0x27 || ty == 0x2D || ty == 0x25) {
            /* 1-byte length-prefixed types (INTN/BITN/FLOATN/MONEYN/DATETIMEN/
             * DECIMALN/NUMERICN/DATEN/TIMEN/DATETIME2N/DATETIMEOFFSN and the
             * legacy char/varchar/binary): length 0 = NULL */
            char *txt = NULL;
            if (i + 1 > avail) return TDS_ERR_PROTOCOL;
            unsigned int nb = p[i++];
            if (nb == 0) {
                set_cell(res, ci, NULL);
                continue;
            }
            if (i + nb > avail) return TDS_ERR_PROTOCOL;
            if (ty == 0x26 || ty == 0x68) {                /* integer types: decimal text */
                unsigned long long v = 0;
                unsigned int k;
                for (k = 0; k < nb && k < 8; k++) v |= ((unsigned long long)p[i + k]) << (8 * k);
                txt = udec_alloc(v);
            } else {
                txt = hex_alloc(p + i, nb);                /* opaque (datetime/decimal/float/legacy) */
            }
            if (!txt) return TDS_ERR_MEMORY;
            set_cell(res, ci, txt);
            i += nb;
        } else if (ty == 0x24) {
            /* GUID is a BYTELEN_TYPE on the wire too: length byte (0 = NULL,
             * 0x10 = 16 raw bytes), despite MS-TDS prose calling it fixed */
            char *txt = NULL;
            if (i + 1 > avail) return TDS_ERR_PROTOCOL;
            unsigned int nb = p[i++];
            if (nb == 0) {
                set_cell(res, ci, NULL);
                continue;
            }
            if (nb != 16 || i + 16 > avail) return TDS_ERR_PROTOCOL;
            txt = guid_alloc(p + i);
            if (!txt) return TDS_ERR_MEMORY;
            set_cell(res, ci, txt);
            i += 16;
        } else if (ty == 0x7F || ty == 0x38 || ty == 0x34 ||
                   ty == 0x30 || ty == 0x32) {             /* fixed ints/BIT, no length byte */
            unsigned int nb = meta->cols[ci].fixed ? meta->cols[ci].fixed : 1;
            unsigned long long v = 0;
            unsigned int k;
            if (i + nb > avail) return TDS_ERR_PROTOCOL;
            for (k = 0; k < nb && k < 8; k++) v |= ((unsigned long long)p[i + k]) << (8 * k);
            char *txt = udec_alloc(v);
            if (!txt) return TDS_ERR_MEMORY;
            set_cell(res, ci, txt);
            i += nb;
        } else if (ty == 0x3D || ty == 0x3A || ty == 0x3B || ty == 0x3E ||
                   ty == 0x3C || ty == 0x7A) {             /* fixed datetime/money/float: opaque */
            unsigned int nb = meta->cols[ci].fixed ? meta->cols[ci].fixed : 1;
            if (i + nb > avail) return TDS_ERR_PROTOCOL;
            char *txt = hex_alloc(p + i, nb);
            if (!txt) return TDS_ERR_MEMORY;
            set_cell(res, ci, txt);
            i += nb;
        } else {
            return TDS_ERR_PROTOCOL;
        }
    }
    if (row_cb) row_cb(res, meta->ncols);
    *consumed = i;
    return TDS_OK;
}

/* Debug aid: dump a rejected META/ROW payload (first 512 bytes) so the
 * exact wire bytes the server sent are visible in operator output. */
static void token_hexdump(const char *label, const unsigned char *p, size_t n)
{
    unsigned int shown = (n > 512) ? 512 : (unsigned int)n;
    char line[52];
    unsigned int k;
    static const char hx[] = "0123456789abcdef";

    for (k = 0; k < shown; k += 16) {
        unsigned int j, w = 0;
        unsigned int m = (shown - k > 16) ? 16 : shown - k;
        for (j = 0; j < m; j++) {
            line[w++] = hx[p[k + j] >> 4];
            line[w++] = hx[p[k + j] & 0xF];
            line[w++] = ' ';
        }
        line[w] = 0;
        BeaconPrintf(CALLBACK_ERROR, "[!] %s[+%02x] %s", label, k, line);
    }
}

/* Walk a TABULAR token stream until the final DONE* (DONE with the
 * more-results flag 0x100 continues into the next result set). */
static int parse_tokens(tds_conn *c, const buf *msg, tds_meta *meta, tds_result *res, tds_row_cb row_cb)
{
    size_t i = 0;
    xmemset(meta, 0, sizeof(*meta));

    while (i < msg->len) {
        unsigned char tok = msg->data[i++];
        switch (tok) {
        case TDS_TOK_RETURNSTATUS: {
            /* 0x79: RETVAL of an EXEC — 4 raw status bytes, NO length prefix */
            if (i + 4 > msg->len) {
                tds_fail(c, "short RETURNSTATUS token");
                token_hexdump("rstat", msg->data + i, msg->len - i);
                return TDS_ERR_PROTOCOL;
            }
            i += 4;
            break;
        }
        case TDS_TOK_ERROR:
        case TDS_TOK_INFO: {
            if (i + 2 > msg->len) {
                tds_fail(c, "short ERROR/INFO token");
                token_hexdump("msg", msg->data + i, msg->len - i);
                return TDS_ERR_PROTOCOL;
            }
            unsigned short tl = get_le16(msg->data + i);
            if ((size_t)tl > msg->len - i - 2) {
                tds_fail(c, "bad ERROR/INFO length");
                token_hexdump("msg", msg->data + i, msg->len - i);
                return TDS_ERR_PROTOCOL;
            }
            tds_msg *m = parse_msg_token(msg->data + i + 2, tl);
            if (!m) {
                tds_fail(c, "bad ERROR/INFO payload");
                token_hexdump("msg", msg->data + i, msg->len - i);
                return TDS_ERR_PROTOCOL;
            }
            if (tok == TDS_TOK_ERROR) { m->next = res->errors; res->errors = m; }
            else { m->next = res->infos; res->infos = m; }
            i += 2 + tl;                     /* past Length word + payload */
            break;
        }
        case TDS_TOK_COLMETADATA: {
            size_t used = 0;
            int rc = parse_colmetadata(msg->data + i, msg->len - i, meta, &used);
            if (rc != TDS_OK) {
                tds_fail(c, "unsupported column metadata");
                token_hexdump("meta", msg->data + i, msg->len - i);
                return rc;
            }
            i += used;
            break;
        }
        case TDS_TOK_ROW: {
            size_t used = 0;
            int rc = parse_row(msg->data + i, msg->len - i, meta, res, row_cb, &used, NULL);
            if (rc != TDS_OK) {
                tds_fail(c, "row parse failed");
                token_hexdump("row", msg->data + i, msg->len - i);
                return rc;
            }
            i += used;
            break;
        }
        case TDS_TOK_NBCROW: {
            /* NULL-bitmap row: ceil(ncols/8) bitmap bytes, then only the
             * non-NULL values. SQL Server uses this whenever a row has NULLs. */
            size_t used = 0;
            unsigned int nbytes = (meta->ncols + 7) / 8;
            int rc;
            if (meta->ncols == 0 || i + nbytes > msg->len) {
                tds_fail(c, "short NBCROW bitmap");
                token_hexdump("nbc", msg->data + i, msg->len - i);
                return TDS_ERR_PROTOCOL;
            }
            rc = parse_row(msg->data + i + nbytes, msg->len - i - nbytes, meta, res,
                           row_cb, &used, msg->data + i);
            if (rc != TDS_OK) {
                tds_fail(c, "nbcrow parse failed");
                token_hexdump("nbc", msg->data + i, msg->len - i);
                return rc;
            }
            i += nbytes + used;
            break;
        }
        case TDS_TOK_DONE:
        case TDS_TOK_DONEPROC:
        case TDS_TOK_DONEINPROC: {
            if (i + 12 > msg->len) {
                tds_fail(c, "short DONE token");
                token_hexdump("done", msg->data + i, msg->len - i);
                return TDS_ERR_PROTOCOL;
            }
            unsigned int status = get_le16(msg->data + i); i += 2;
            i += 2;                          /* CurCmd */
            unsigned long long rcnt = 0;
            unsigned int k;
            for (k = 0; k < 8; k++) rcnt |= ((unsigned long long)msg->data[i + k]) << (8 * k);
            i += 8;
            res->done_status = status;
            res->row_count = (unsigned long)rcnt;
            if (status & 0x01) continue;      /* DONE_MORE */
            return TDS_OK;
        }
        case TDS_TOK_LOGINACK: {
            if (i + 2 > msg->len) {
                tds_fail(c, "short LOGINACK token");
                token_hexdump("lgn", msg->data + i, msg->len - i);
                return TDS_ERR_PROTOCOL;
            }
            unsigned short tl = get_le16(msg->data + i);
            if ((size_t)tl > msg->len - i - 2) {
                tds_fail(c, "bad LOGINACK length");
                token_hexdump("lgn", msg->data + i, msg->len - i);
                return TDS_ERR_PROTOCOL;
            }
            if (c) c->login_ok = 1;
            i += 2 + tl;
            break;
        }
        default: {
            /* length-prefixed tokens (ENVCHANGE etc.): Length excludes the
             * 2 length bytes. RETURNSTATUS is handled above precisely because
             * it does NOT belong here. */
            if (i + 2 > msg->len) {
                tds_fail(c, "short unknown token");
                token_hexdump("unk", msg->data + i, msg->len - i);
                return TDS_ERR_PROTOCOL;
            }
            unsigned short tl = get_le16(msg->data + i);
            if ((size_t)tl > msg->len - i - 2) {
                tds_fail(c, "bad unknown-token length");
                token_hexdump("unk", msg->data + i, msg->len - i);
                return TDS_ERR_PROTOCOL;
            }
            i += 2 + tl;
            break;
        }
        }
        if (i > msg->len) { tds_fail(c, "token stream overran packet"); return TDS_ERR_PROTOCOL; }
    }
    return TDS_OK;
}

/* ---------------- handshake driver ---------------- */
int tds_handshake(tds_conn *c, const char *database)
{
    buf blob = {0};
    buf msg = {0};
    unsigned char enc = 0xFF;
    int rc = tds_prelogin(c, &enc);
    if (rc != TDS_OK) return rc;

    /* Negotiation semantics: OFF = TLS wraps the login leg only (server
     * drops TLS right after reading our encrypted LOGIN7); NOT_SUP = all
     * plaintext; ON/REQ = full-session TLS (unsupported, refuse). */
    if (enc == TDS_ENC_ON || enc == TDS_ENC_REQ) {
        tds_fail(c, "server demands full-session TLS — not implemented yet");
        return TDS_ERR_PROTOCOL;
    }
    if (enc == TDS_ENC_OFF) {
        rc = tls_handshake(c);
        if (rc != TDS_OK) return rc;
        c->tls_mode = 1;              /* sends wrapped until LOGIN7 is out */
        BeaconPrintf(CALLBACK_OUTPUT, "[*] TLS handshake OK — login leg encrypted");
    }

    rc = sspi_first_blob(c, &blob);
    if (rc != TDS_OK) { buf_free(&blob); return rc; }

    rc = tds_login(c, database, blob.data, blob.len);
    buf_free(&blob);
    if (rc != TDS_OK) return rc;
    c->tls_mode = 0;                  /* server drops TLS after our LOGIN7 */

    /* multi-leg: SSPI packets (0x11) until the server accepts, then a
     * TABULAR response (0x04) with LOGINACK + ENVCHANGEs + DONE */
    for (;;) {
        unsigned char ptype = 0;
        buf_free(&msg);
        rc = tds_recv_message(c, &ptype, &msg);
        if (rc != TDS_OK) { buf_free(&msg); return rc; }

        if (ptype == TDS_PKT_SSPI) {
            int complete = 0;
            buf out = {0};
            rc = sspi_continue(c, msg.data, msg.len, &out, &complete);
            buf_free(&msg);
            if (rc != TDS_OK) { buf_free(&out); return rc; }
            if (out.len) {
                rc = tds_send_packet(c, TDS_PKT_SSPI, out.data, out.len);
                buf_free(&out);
                if (rc != TDS_OK) return rc;
            } else {
                buf_free(&out);
            }
            continue;
        }

        if (ptype == TDS_PKT_TABULAR) {
            /* NTLM continuation tokens may arrive inside TABULAR packets as
             * token 0xED + LE16 length, not as standalone type-0x11 packets.
             * Feed the challenge back through SSPI and send the response. */
            if (msg.len >= 3 && msg.data[0] == TDS_TOK_SSPI) {
                unsigned short tl = get_le16(msg.data + 1);
                int complete = 0;
                buf out = {0};
                if ((size_t)tl > msg.len - 3) {
                    buf_free(&msg);
                    tds_fail(c, "truncated TABULAR SSPI token");
                    return TDS_ERR_PROTOCOL;
                }
                rc = sspi_continue(c, msg.data + 3, tl, &out, &complete);
                buf_free(&msg);
                if (rc != TDS_OK) { buf_free(&out); return rc; }
                if (out.len) {
                    rc = tds_send_packet(c, TDS_PKT_SSPI, out.data, out.len);
                }
                buf_free(&out);
                if (rc != TDS_OK) return rc;
                continue;
            }

            tds_meta meta;
            tds_result *res = (tds_result *)xmalloc(sizeof(tds_result));
            if (!res) { buf_free(&msg); return TDS_ERR_MEMORY; }
            xmemset(res, 0, sizeof(tds_result));
            rc = parse_tokens(c, &msg, &meta, res, NULL);

            if (res->errors) {
                tds_msg *e = res->errors;
                tds_fail(c, e->text[0] ? e->text : "login rejected");
                tds_result_free(res);
                buf_free(&msg);
                return TDS_ERR_LOGIN;
            }
            tds_result_free(res);
            if (!c->login_ok) {
                if (rc == TDS_OK) tds_fail(c, "no LOGINACK in login response");
                else tds_fail(c, "login response parse error");
                buf_free(&msg);
                return TDS_ERR_LOGIN;
            }
            buf_free(&msg);
            return TDS_OK;
        }

        buf_free(&msg);
        tds_fail(c, "unexpected packet during login");
        return TDS_ERR_PROTOCOL;
    }
}

/* ---------------- SQL batch ----------------
 * Returns TDS_ERR_SQLERROR with *out populated on SQL errors — the caller
 * MUST free *out whenever it is non-NULL.
 */
int tds_sqlbatch(tds_conn *c, const unsigned short *sql, tds_result **out, tds_row_cb row_cb)
{
    buf pay = {0};
    unsigned char ah[22];
    unsigned int i;

    put_le32(ah + 0, 22);
    put_le32(ah + 4, 18);
    put_le16(ah + 8, 2);
    for (i = 0; i < 8; i++) ah[10 + i] = 0;
    put_le32(ah + 18, 1);

    if (!buf_put(&pay, ah, sizeof(ah))) { buf_free(&pay); return TDS_ERR_MEMORY; }

    size_t ql = (size_t)xwcslen(sql) * 2;
    if (!buf_put(&pay, sql, ql)) { buf_free(&pay); return TDS_ERR_MEMORY; }

    int rc = tds_send_packet(c, TDS_PKT_SQLBATCH, pay.data, pay.len);
    buf_free(&pay);
    if (rc != TDS_OK) return rc;

    buf msg = {0};
    unsigned char ptype = 0;
    rc = tds_recv_message(c, &ptype, &msg);
    if (rc != TDS_OK) { buf_free(&msg); return rc; }

    if (ptype != TDS_PKT_TABULAR) {
        buf_free(&msg);
        tds_fail(c, "unexpected response packet for SQL batch");
        return TDS_ERR_PROTOCOL;
    }

    tds_meta meta;
    tds_result *res = (tds_result *)xmalloc(sizeof(tds_result));
    if (!res) { buf_free(&msg); return TDS_ERR_MEMORY; }
    xmemset(res, 0, sizeof(tds_result));

    rc = parse_tokens(c, &msg, &meta, res, row_cb);
    buf_free(&msg);

    /* *out is ALWAYS set — even when token parsing fails mid-stream, the
     * ERROR/INFO tokens parsed up to that point stay readable (the caller
     * prints them, then frees). Swallowing them turns a named SQL error
     * into an anonymous protocol failure. */
    *out = res;
    if (rc != TDS_OK) return rc;
    return (res->errors != NULL) ? TDS_ERR_SQLERROR : TDS_OK;
}
