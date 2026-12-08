/*
 * tds.c — clean-room TDS 7.4 client for wsusbof, implemented from the
 * [MS-TDS] open specification. No ODBC/OLEDB/.NET. See docs/DESIGN.md.
 *
 * v0.0.2 scope: WID named-pipe transport + PRELOGIN + LOGIN7 with SSPI
 * (Negotiate/NTLM) + SQL batch + minimal COLMETADATA/ROW parsing for
 * string/int columns + ERROR/INFO/DONE tokens. TCP transport and schannel
 * TLS are non-goals until the pipe path is lab-verified.
 *
 * PROTOCOL-VERIFY markers flag field layouts written from the spec that
 * MUST be confirmed against a live WID handshake. If the server resets
 * the connection right after LOGIN7, start there.
 */

#include <windows.h>
#ifndef SECURITY_WIN32
#define SECURITY_WIN32
#endif
#include <sspi.h>
#include "beacon.h"
#include "tds.h"
#include "tds_internal.h"

/* ---------------- DFR ---------------- */
DECLSPEC_IMPORT HANDLE WINAPI KERNEL32$CreateFileA(LPCSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
DECLSPEC_IMPORT BOOL   WINAPI KERNEL32$ReadFile(HANDLE, LPVOID, DWORD, LPDWORD, LPOVERLAPPED);
DECLSPEC_IMPORT BOOL   WINAPI KERNEL32$WriteFile(HANDLE, LPCVOID, DWORD, LPDWORD, LPOVERLAPPED);
DECLSPEC_IMPORT BOOL   WINAPI KERNEL32$CloseHandle(HANDLE);
DECLSPEC_IMPORT HANDLE WINAPI KERNEL32$GetProcessHeap(void);
DECLSPEC_IMPORT LPVOID WINAPI KERNEL32$HeapAlloc(HANDLE, DWORD, SIZE_T);
DECLSPEC_IMPORT BOOL   WINAPI KERNEL32$HeapFree(HANDLE, DWORD, LPVOID);

DECLSPEC_IMPORT SECURITY_STATUS WINAPI SECUR32$AcquireCredentialsHandleA(SEC_CHAR*, SEC_CHAR*, ULONG, void*, void*, SEC_GET_KEY_FN*, void*, PCredHandle, PTimeStamp);
DECLSPEC_IMPORT SECURITY_STATUS WINAPI SECUR32$InitializeSecurityContextA(PCredHandle, PCtxtHandle, SEC_CHAR*, ULONG, ULONG, ULONG, PSecBufferDesc, ULONG, PCtxtHandle, PSecBufferDesc, ULONG*, PTimeStamp);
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

/* ---------------- connection lifecycle ---------------- */
void tds_close(tds_conn *c)
{
    if (!c) return;
    if (c->hPipe && c->hPipe != INVALID_HANDLE_VALUE) KERNEL32$CloseHandle(c->hPipe);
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

static int tp_recv_exact(tds_conn *c, unsigned char *d, size_t n)
{
    DWORD got = 0;
    while (n) {
        DWORD chunk = (n > 65536) ? 65536 : (DWORD)n;
        if (!KERNEL32$ReadFile(c->hPipe, d, chunk, &got, NULL) || got == 0) {
            tds_fail(c, "pipe read failed (server closed?)");
            return TDS_ERR_TRANSPORT;
        }
        d += got; n -= got;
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
    unsigned char hdr[8];
    size_t off = 0;

    do {
        size_t chunk = plen - off;
        if (chunk > TDS_PAYLOAD_MAX) chunk = TDS_PAYLOAD_MAX;
        unsigned char last = (off + chunk >= plen);

        c->pid = (unsigned char)(c->pid + 1);
        hdr[0] = type;
        hdr[1] = last ? TDS_STAT_EOM : 0x00;
        put_be16(hdr + 2, (unsigned short)(chunk + 8));
        put_be16(hdr + 4, 0);            /* spid */
        hdr[6] = c->pid;
        hdr[7] = 0;                      /* window */

        int rc = tp_send(c, hdr, 8);
        if (rc != TDS_OK) return rc;
        if (chunk) {
            rc = tp_send(c, payload + off, chunk);
            if (rc != TDS_OK) return rc;
        }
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
 * Server must reply ENCRYPT_OFF or ENCRYPT_NOT_SUP for plaintext; anything
 * else means TLS is required (schannel = later milestone).
 */
int tds_prelogin(tds_conn *c, unsigned char *enc_out)
{
    unsigned char full[64];
    unsigned int dir = 4 * 5 + 1;
    unsigned int off = 0;
    unsigned int total = dir + 12;

    full[off++] = TDS_PREOPT_VERSION;   put_be16(full + off, (unsigned short)dir);      off += 2; put_be16(full + off, 6); off += 2;
    full[off++] = TDS_PREOPT_ENCRYPTION; put_be16(full + off, (unsigned short)(dir + 6)); off += 2; put_be16(full + off, 1); off += 2;
    full[off++] = TDS_PREOPT_INSTOPT;   put_be16(full + off, (unsigned short)(dir + 7)); off += 2; put_be16(full + off, 1); off += 2;
    full[off++] = TDS_PREOPT_THREADID;  put_be16(full + off, (unsigned short)(dir + 8)); off += 2; put_be16(full + off, 4); off += 2;
    full[off++] = TDS_PREOPT_TERMINATOR;

    unsigned char *data = full + dir;
    data[0] = 0x74; data[1] = 0x00; data[2] = 0x00; data[3] = 0x04; data[4] = 0x00; data[5] = 0x00;
    data[6] = TDS_ENC_OFF;
    data[7] = 0x00;
    xmemset(data + 8, 0, 4);

    int rc = tds_send_packet(c, TDS_PKT_PRELOGIN, full, total);
    if (rc != TDS_OK) return rc;

    buf reply = {0};
    unsigned char ptype = 0;
    rc = tds_recv_message(c, &ptype, &reply);
    if (rc != TDS_OK) { buf_free(&reply); return rc; }
    if (ptype != TDS_PKT_PRELOGIN) {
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
        if (tok == TDS_PREOPT_ENCRYPTION) enc = reply.data[o];
        i += 5;
    }
    buf_free(&reply);

    if (enc == 0xFF) { tds_fail(c, "no ENCRYPTION option in PRELOGIN reply"); return TDS_ERR_PROTOCOL; }
    if (enc != TDS_ENC_OFF && enc != TDS_ENC_NOT_SUP) {
        tds_fail(c, "server requires TLS — schannel not implemented yet");
        return TDS_ERR_PROTOCOL;
    }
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

    st = SECUR32$AcquireCredentialsHandleA(NULL, "Negotiate", SECPKG_CRED_OUTBOUND,
                                           NULL, NULL, NULL, NULL, &c->hcred, NULL);
    if (st != SEC_E_OK) { tds_fail(c, "AcquireCredentialsHandle failed"); return TDS_ERR_LOGIN; }

    outb.BufferType = SECBUFFER_TOKEN; outb.cbBuffer = 0; outb.pvBuffer = NULL;
    outd.ulVersion = SECBUFFER_VERSION; outd.cBuffers = 1; outd.pBuffers = &outb;

    st = SECUR32$InitializeSecurityContextA(&c->hcred, NULL, NULL, WSUSBOF_ISC_FLAGS,
                                            0, SECURITY_NATIVE_DREP, NULL, 0,
                                            &c->hctx, &outd, NULL, NULL);
    if (st != SEC_I_CONTINUE_NEEDED && st != SEC_E_OK) {
        tds_fail(c, "SSPI first leg failed");
        return TDS_ERR_LOGIN;
    }
    if (outb.cbBuffer && !buf_put(blob, outb.pvBuffer, outb.cbBuffer)) return TDS_ERR_MEMORY;
    return TDS_OK;
}

static int sspi_continue(tds_conn *c, const unsigned char *in, size_t inlen,
                         buf *out, int *complete)
{
    SecBuffer inb, outb;
    SecBufferDesc ind, outd;
    SECURITY_STATUS st;

    inb.BufferType = SECBUFFER_TOKEN; inb.cbBuffer = (unsigned long)inlen; inb.pvBuffer = (void *)in;
    ind.ulVersion = SECBUFFER_VERSION; ind.cBuffers = 1; ind.pBuffers = &inb;
    outb.BufferType = SECBUFFER_TOKEN; outb.cbBuffer = 0; outb.pvBuffer = NULL;
    outd.ulVersion = SECBUFFER_VERSION; outd.cBuffers = 1; outd.pBuffers = &outb;

    st = SECUR32$InitializeSecurityContextA(&c->hcred, &c->hctx, NULL, WSUSBOF_ISC_FLAGS,
                                            0, SECURITY_NATIVE_DREP, &ind, 0,
                                            &c->hctx, &outd, NULL, NULL);
    if (st != SEC_E_OK && st != SEC_I_CONTINUE_NEEDED) {
        tds_fail(c, "SSPI continuation rejected (token not valid for this DB?)");
        return TDS_ERR_LOGIN;
    }
    if (outb.cbBuffer && !buf_put(out, outb.pvBuffer, outb.cbBuffer)) return TDS_ERR_MEMORY;
    *complete = (st == SEC_E_OK);
    return TDS_OK;
}

/* ---------------- LOGIN7 ----------------
 * PROTOCOL-VERIFY (primary risk).
 * Fixed: Length(4) TDSVersion(4) PacketSize(4) ClientProgVer(4) ClientPID(4)
 *   ConnectionID(4) OptionFlags1(1) OptionFlags2(1) TypeFlags(1)
 *   OptionFlags3(1) ClientTimeZone(4) ClientLCID(4)
 * Then 9 SSShortOff pairs: FileName, HostName, UserName, Password, AppName,
 *   ServerName, CltIntName, Language, Database (ushort offset + ushort len,
 *   offsets relative to start of the LOGIN7 record).
 * Then 2 SSLongOff pairs: SSPI, Authentication (ulong offset + ulong len).
 * OptionFlags1 bit 0x80 = integrated security. Strings are ucs2; SSPI is raw.
 */
static void put_sso(unsigned char *p, unsigned short off, unsigned short len)
{
    put_le16(p, off); put_le16(p + 2, len);
}
static void put_slo(unsigned char *p, unsigned long off, unsigned long len)
{
    put_le32(p, off); put_le32(p + 4, len);
}

static size_t ucs2_append(buf *b, const char *ascii)
{
    size_t start = b->len;
    unsigned int n = xstrlen(ascii);
    unsigned int i;
    if (!buf_reserve(b, (size_t)(n + 1) * 2)) return (size_t)-1;
    for (i = 0; i < n; i++) {
        b->data[b->len++] = (unsigned char)ascii[i];
        b->data[b->len++] = 0;
    }
    b->data[b->len++] = 0; b->data[b->len++] = 0;
    return start;
}

static unsigned short ucs2_blen(const char *s)
{
    return (unsigned short)((xstrlen(s) + 1) * 2);
}

int tds_login(tds_conn *c, const char *database, const unsigned char *sspi1, size_t sspi1len)
{
    buf var = {0};
    size_t off_host, off_app, off_svr, off_db, off_sspi;
    const char *host = "wsusbof";
    const char *app  = "wsusbof";
    const char *db   = (database && *database) ? database : "";

    off_host = ucs2_append(&var, host);
    off_app  = ucs2_append(&var, app);
    off_svr  = ucs2_append(&var, "");
    off_db   = ucs2_append(&var, db);
    off_sspi = var.len;
    if (off_host == (size_t)-1 || off_app == (size_t)-1 ||
        off_svr == (size_t)-1 || off_db == (size_t)-1) {
        buf_free(&var);
        return TDS_ERR_MEMORY;
    }
    if (!buf_put(&var, sspi1, sspi1len)) { buf_free(&var); return TDS_ERR_MEMORY; }

    size_t fixed = 4 + 4 + 4 + 4 + 4 + 4 + 1 + 1 + 1 + 1 + 4 + 4  /* through ClientLCID */
                 + 9 * 4                                          /* SSShortOff pairs */
                 + 2 * 8;                                         /* SSLongOff pairs */
    size_t total = fixed + var.len;

    unsigned char *lg = (unsigned char *)xmalloc(total);
    if (!lg) { buf_free(&var); return TDS_ERR_MEMORY; }
    xmemset(lg, 0, total);

    put_le32(lg + 0, (unsigned long)total);
    put_le32(lg + 4, 0x74000004);                 /* TDS 7.4 */
    put_le32(lg + 8, 0x1000);                     /* requested packet size 4096 */
    put_le32(lg + 12, 0x0D000000);                /* ClientProgVersion (verify) */
    put_le32(lg + 16, 0);                         /* ClientPID */
    put_le32(lg + 20, 0);                         /* ConnectionID */
    lg[24] = 0x80;                                /* OptionFlags1: fIntSecurity */
    lg[25] = 0x00;                                /* OptionFlags2 */
    lg[26] = 0x00;                                /* TypeFlags */
    lg[27] = 0x00;                                /* OptionFlags3 */
    put_le32(lg + 28, 0);                         /* ClientTimeZone */
    put_le32(lg + 32, 0);                         /* ClientLCID */

    unsigned char *p = lg + 36;
    put_sso(p +  0, 0, 0);                                              /* FileName */
    put_sso(p +  4, (unsigned short)off_host, ucs2_blen(host));         /* HostName */
    put_sso(p +  8, 0, 0);                                              /* UserName */
    put_sso(p + 12, 0, 0);                                              /* Password */
    put_sso(p + 16, (unsigned short)off_app, ucs2_blen(app));           /* AppName */
    put_sso(p + 20, (unsigned short)off_svr, ucs2_blen(""));            /* ServerName */
    put_sso(p + 24, 0, 0);                                              /* CltIntName */
    put_sso(p + 28, 0, 0);                                              /* Language */
    put_sso(p + 32, (unsigned short)off_db, ucs2_blen(db));             /* Database */
    put_slo(p + 36, (unsigned long)off_sspi, (unsigned long)sspi1len);  /* SSPI blob */
    put_slo(p + 44, 0, 0);                                              /* Authentication (NTLMv2 unused) */

    xmemcpy(lg + fixed, var.data, var.len);
    buf_free(&var);

    int rc = tds_send_packet(c, TDS_PKT_LOGIN7, lg, total);
    xfree(lg);
    return rc;
}

/* ---------------- token stream ---------------- */
static void free_msgs(tds_msg *m)
{
    while (m) { tds_msg *n = m->next; xfree(m); m = n; }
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

static tds_msg *parse_msg_token(const unsigned char *t)
{
    /* TokenType(1) Length(2) Number(4) State(1) Class(1)
     * MsgText(us(2)+ucs2) ServerName(us(2)+ucs2) ProcName(us(2)+ucs2) LineNumber(2) */
    const unsigned char *p = t + 1;
    tds_msg *m = (tds_msg *)xmalloc(sizeof(tds_msg));
    if (!m) return NULL;
    xmemset(m, 0, sizeof(tds_msg));

    m->msgno = (long)get_le32(p); p += 4;
    m->state = *p++;
    m->severity = *p++;                        /* class */
    unsigned short ml = get_le16(p); p += 2;
    unsigned int i, j = 0;
    for (i = 0; i + 1 < (unsigned)ml && j + 1 < sizeof(m->text) - 1; i += 2, p += 2) {
        unsigned short ch = get_le16(p);
        if (ch >= 32 && ch < 127) m->text[j++] = (char)ch;
        else if (j && m->text[j - 1] != ' ') m->text[j++] = ' ';
    }
    m->text[j] = 0;
    return m;
}

/* COLMETADATA: Count(2, 0xFFFF = none), per column: UserType(4) Flags(2)
 * TypeInfo(token(1) + params). PROTOCOL-VERIFY — supported param shapes:
 *   0xA7/0xE7/0xAF/0xEF (var/char families): maxlen(2) + collation(5)
 *   0x26 INTN / 0x68 BITN / 0x7F BIGINTN: size(1)
 *   0x38 INT4 / 0x34 INT2 / 0x30 TINYINT / 0x3B BIT: fixed sizes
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
        case 0xA7: case 0xE7: case 0xAF: case 0xEF:
            if (i + 7 > avail) return TDS_ERR_PROTOCOL;
            meta->cols[ci].size = get_le16(p);
            p += 7; i += 7;
            break;
        case 0x26: case 0x68: case 0x7F:
            if (i + 1 > avail) return TDS_ERR_PROTOCOL;
            meta->cols[ci].fixed = *p++;
            i++;
            break;
        case 0x38: meta->cols[ci].fixed = 4; break;
        case 0x34: meta->cols[ci].fixed = 2; break;
        case 0x30: case 0x3B: meta->cols[ci].fixed = 1; break;
        default:
            return TDS_ERR_PROTOCOL;           /* unsupported column type */
        }
    }
    *consumed = i;
    return TDS_OK;
}

/* ROW (0xD1): per column, size-prefixed (2-byte len) or fixed bytes.
 * Last row wins into res->cells — enough for @@VERSION and `check`. */
static int parse_row(const unsigned char *p, size_t avail, const tds_meta *meta, tds_result *res, size_t *consumed)
{
    size_t i = 0;
    unsigned int ci;
    for (ci = 0; ci < meta->ncols; ci++) {
        unsigned char ty = meta->cols[ci].type;
        if (ty == 0xA7 || ty == 0xE7 || ty == 0xAF || ty == 0xEF) {
            if (i + 2 > avail) return TDS_ERR_PROTOCOL;
            unsigned short dl = get_le16(p + i); i += 2;
            if (dl == 0xFFFF) continue;             /* NULL */
            if (i + dl > avail) return TDS_ERR_PROTOCOL;
            char *txt;
            if (ty == 0xA7 || ty == 0xAF) {
                txt = (char *)xmalloc((size_t)dl + 1);
                if (!txt) return TDS_ERR_MEMORY;
                xmemcpy(txt, p + i, dl); txt[dl] = 0;
            } else {
                unsigned int n = dl / 2, k;
                txt = (char *)xmalloc((size_t)n + 1);
                if (!txt) return TDS_ERR_MEMORY;
                for (k = 0; k < n; k++) txt[k] = (char)get_le16(p + i + 2 * k);
                txt[n] = 0;
            }
            if (res->cells[ci]) xfree(res->cells[ci]);
            res->cells[ci] = txt;
            i += dl;
        } else if (ty == 0x26 || ty == 0x68 || ty == 0x7F ||
                   ty == 0x38 || ty == 0x34 || ty == 0x30 || ty == 0x3B) {
            unsigned int nb = meta->cols[ci].fixed ? meta->cols[ci].fixed : 1;
            if (i + nb > avail) return TDS_ERR_PROTOCOL;
            unsigned long long v = 0;
            unsigned int k;
            for (k = 0; k < nb && k < 8; k++) v |= ((unsigned long long)p[i + k]) << (8 * k);
            char tmp[24];
            unsigned int tn = 0, w = 0;
            if (v == 0) tmp[tn++] = '0';
            else while (v && tn < 23) { tmp[tn++] = (char)('0' + (v % 10)); v /= 10; }
            char *txt = (char *)xmalloc(tn + 1);
            if (!txt) return TDS_ERR_MEMORY;
            while (tn) txt[w++] = tmp[--tn];
            txt[w] = 0;
            if (res->cells[ci]) xfree(res->cells[ci]);
            res->cells[ci] = txt;
            i += nb;
        } else {
            return TDS_ERR_PROTOCOL;
        }
    }
    *consumed = i;
    return TDS_OK;
}

/* Walk a TABULAR token stream until DONE*. */
static int parse_tokens(tds_conn *c, const buf *msg, tds_meta *meta, tds_result *res)
{
    size_t i = 0;
    xmemset(meta, 0, sizeof(*meta));

    while (i < msg->len) {
        unsigned char tok = msg->data[i++];
        switch (tok) {
        case TDS_TOK_ERROR:
        case TDS_TOK_INFO: {
            unsigned short tl = get_le16(msg->data + i);
            tds_msg *m = parse_msg_token(msg->data + i - 1);
            if (!m) return TDS_ERR_MEMORY;
            if (tok == TDS_TOK_ERROR) { m->next = res->errors; res->errors = m; }
            else { m->next = res->infos; res->infos = m; }
            i += 2 + tl;                     /* past Length word + payload */
            break;
        }
        case TDS_TOK_COLMETADATA: {
            size_t used = 0;
            int rc = parse_colmetadata(msg->data + i, msg->len - i, meta, &used);
            if (rc != TDS_OK) { tds_fail(c, "unsupported column metadata"); return rc; }
            i += used;
            break;
        }
        case TDS_TOK_ROW: {
            size_t used = 0;
            int rc = parse_row(msg->data + i, msg->len - i, meta, res, &used);
            if (rc != TDS_OK) { tds_fail(c, "row parse failed"); return rc; }
            i += used;
            break;
        }
        case TDS_TOK_DONE:
        case TDS_TOK_DONEPROC:
        case TDS_TOK_DONEINPROC: {
            i += 2;                          /* Length */
            if (i + 14 > msg->len) break;
            unsigned long status = get_le32(msg->data + i); i += 4;
            i += 2;                          /* CurCmd */
            unsigned long long rcnt = 0;
            unsigned int k;
            for (k = 0; k < 8; k++) rcnt |= ((unsigned long long)msg->data[i + k]) << (8 * k);
            i += 8;
            res->done_status = (unsigned int)status;
            res->row_count = (unsigned long)rcnt;
            return TDS_OK;
        }
        case TDS_TOK_LOGINACK: {
            unsigned short tl = get_le16(msg->data + i);
            c->login_ok = 1;
            i += 2 + tl;
            break;
        }
        default: {
            /* ENVCHANGE/ORDER/RETURNSTATUS/etc. carry a leading length word */
            unsigned short tl = get_le16(msg->data + i);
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
    int rc = tds_prelogin(c, NULL);
    if (rc != TDS_OK) return rc;

    rc = sspi_first_blob(c, &blob);
    if (rc != TDS_OK) { buf_free(&blob); return rc; }

    rc = tds_login(c, database, blob.data, blob.len);
    buf_free(&blob);
    if (rc != TDS_OK) return rc;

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
            tds_meta meta;
            tds_result *res = (tds_result *)xmalloc(sizeof(tds_result));
            if (!res) { buf_free(&msg); return TDS_ERR_MEMORY; }
            xmemset(res, 0, sizeof(tds_result));
            rc = parse_tokens(c, &msg, &meta, res);
            buf_free(&msg);
            if (rc == TDS_OK && res->errors) {
                tds_msg *e = res->errors;
                tds_fail(c, e->text[0] ? e->text : "login rejected");
                tds_result_free(res);
                return TDS_ERR_LOGIN;
            }
            tds_result_free(res);
            if (!c->login_ok) { tds_fail(c, "no LOGINACK in login response"); return TDS_ERR_LOGIN; }
            return TDS_OK;
        }

        buf_free(&msg);
        tds_fail(c, "unexpected packet during login");
        return TDS_ERR_PROTOCOL;
    }
}

/* ---------------- SQL batch ----------------
 * PROTOCOL-VERIFY: ALL_HEADERS carries one transaction-descriptor header
 * (type 2) before the UTF-16 query text. If the server chokes, try a
 * zero-header ALL_HEADERS (total length 4).
 *
 * Returns TDS_ERR_SQLERROR with *out populated on SQL errors — the caller
 * MUST free *out whenever it is non-NULL.
 */
int tds_sqlbatch(tds_conn *c, const unsigned short *sql, tds_result **out)
{
    buf pay = {0};
    unsigned char ah[24];
    unsigned int i;

    put_le32(ah + 0, 24);          /* total all-headers length */
    put_le32(ah + 4, 16);          /* this header's length */
    put_le32(ah + 8, 2);           /* header type: transaction descriptor */
    for (i = 0; i < 8; i++) ah[12 + i] = 0;   /* transaction id 0 */
    put_le32(ah + 20, 1);          /* outstanding request count */

    if (!buf_put(&pay, ah, 24)) { buf_free(&pay); return TDS_ERR_MEMORY; }

    size_t ql = (size_t)(xwcslen(sql) + 1) * 2;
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

    rc = parse_tokens(c, &msg, &meta, res);
    buf_free(&msg);
    if (rc != TDS_OK) { tds_result_free(res); return rc; }

    *out = res;                                /* always — errors readable in res */
    return (res->errors != NULL) ? TDS_ERR_SQLERROR : TDS_OK;
}
