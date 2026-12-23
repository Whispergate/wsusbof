/*
 * Native unit test for the wsusbof helpers (runs on the dev box, never
 * shipped). Includes the whole BOF translation unit with empty
 * DECLSPEC_IMPORT and stubbed Beacon/DFR symbols, then validates the pure
 * logic against reference vectors.
 *
 * Build & run:  make unittest
 */

#define DECLSPEC_IMPORT
#include <windows.h>
#include <stdio.h>
#include <stdarg.h>
#include <string.h>

/* pull in the BOF (single TU incl. tds.c) with DFR decls turned plain */
#include "../src/bofs/wsusbof.c"

/* ---------------- Beacon API stubs (faithful wire semantics) ---------------- */
static char g_lastline[2048];

void BeaconPrintf(int type, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(g_lastline, sizeof(g_lastline), fmt, ap);
    va_end(ap);
    printf("%s\n", g_lastline);
}

void BeaconOutput(int type, const char *data, int len) { (void)type; (void)data; (void)len; }

void BeaconDataParse(datap *parser, char *buffer, int size)
{
    parser->original = buffer;
    parser->buffer = buffer;
    parser->length = size;
    parser->size = size;
}

char *BeaconDataExtract(datap *parser, int *size)
{
    int len;
    char *out;
    if (parser->length < 4) return NULL;
    len = *(int *)parser->buffer;
    parser->buffer += 4;
    parser->length -= 4;
    if (len > parser->length) return NULL;
    out = parser->buffer;
    parser->buffer += len;
    parser->length -= len;
    if (size) *size = len;
    return out;
}

/* ---------------- DFR stubs -> real system APIs ---------------- */
LONG WINAPI ADVAPI32$RegOpenKeyExA(HKEY k, LPCSTR s, DWORD r, REGSAM a, PHKEY h) { return RegOpenKeyExA(k, s, r, a, h); }
LONG WINAPI ADVAPI32$RegQueryValueExA(HKEY k, LPCSTR s, LPDWORD t, LPDWORD y, LPBYTE d, LPDWORD l) { return RegQueryValueExA(k, s, t, y, d, l); }
LONG WINAPI ADVAPI32$RegEnumValueA(HKEY k, DWORD i, LPSTR n, LPDWORD nl, LPDWORD r, LPDWORD t, LPBYTE d, LPDWORD l) { return RegEnumValueA(k, i, n, nl, r, t, d, l); }
LONG WINAPI ADVAPI32$RegCloseKey(HKEY k) { return RegCloseKey(k); }
HANDLE WINAPI KERNEL32$GetProcessHeap(void) { return GetProcessHeap(); }
LPVOID WINAPI KERNEL32$HeapAlloc(HANDLE h, DWORD f, SIZE_T s) { return HeapAlloc(h, f, s); }
BOOL WINAPI KERNEL32$HeapFree(HANDLE h, DWORD f, LPVOID p) { return HeapFree(h, f, p); }
HANDLE WINAPI KERNEL32$CreateFileA(LPCSTR a, DWORD b, DWORD c, LPSECURITY_ATTRIBUTES d, DWORD e, DWORD f, HANDLE g) { return CreateFileA(a, b, c, d, e, f, g); }
BOOL WINAPI KERNEL32$ReadFile(HANDLE a, LPVOID b, DWORD c, LPDWORD d, LPOVERLAPPED e) { return ReadFile(a, b, c, d, e); }
BOOL WINAPI KERNEL32$CloseHandle(HANDLE h) { return CloseHandle(h); }
BOOL WINAPI KERNEL32$GetFileSizeEx(HANDLE h, PLARGE_INTEGER s) { return GetFileSizeEx(h, s); }
BOOL WINAPI KERNEL32$CopyFileA(LPCSTR a, LPCSTR b, BOOL c) { return CopyFileA(a, b, c); }
BOOL WINAPI KERNEL32$DeleteFileA(LPCSTR a) { return DeleteFileA(a); }
BOOL WINAPI KERNEL32$GetComputerNameExA(COMPUTER_NAME_FORMAT f, LPSTR n, LPDWORD s) { return GetComputerNameExA(f, n, s); }
VOID WINAPI KERNEL32$GetSystemTime(LPSYSTEMTIME t) { GetSystemTime(t); }
LONG WINAPI RPCRT4$UuidCreate(GUID *g) { return UuidCreate(g); }
LONG WINAPI BCRYPT$BCryptOpenAlgorithmProvider(HANDLE *a, LPCWSTR b, LPCWSTR c, ULONG d) { return BCryptOpenAlgorithmProvider(a, b, c, d); }
LONG WINAPI BCRYPT$BCryptCloseAlgorithmProvider(HANDLE a, ULONG b) { return BCryptCloseAlgorithmProvider(a, b); }
LONG WINAPI BCRYPT$BCryptCreateHash(HANDLE a, HANDLE *b, PUCHAR c, ULONG d, PUCHAR e, ULONG f, ULONG g) { return BCryptCreateHash(a, b, c, d, e, f, g); }
LONG WINAPI BCRYPT$BCryptDestroyHash(HANDLE h) { return BCryptDestroyHash(h); }
LONG WINAPI BCRYPT$BCryptHashData(HANDLE h, PUCHAR d, ULONG l, ULONG f) { return BCryptHashData(h, d, l, f); }
LONG WINAPI BCRYPT$BCryptFinishHash(HANDLE h, PUCHAR d, ULONG l, ULONG f) { return BCryptFinishHash(h, d, l, f); }
HANDLE WINAPI KERNEL32$CreateFileW(LPCWSTR a, DWORD b, DWORD c, LPSECURITY_ATTRIBUTES d, DWORD e, DWORD f, HANDLE g) { return CreateFileW(a, b, c, d, e, f, g); }
BOOL WINAPI KERNEL32$WriteFile(HANDLE a, LPCVOID b, DWORD c, LPDWORD d, LPOVERLAPPED e) { return WriteFile(a, b, c, d, e); }
BOOL WINAPI KERNEL32$PeekNamedPipe(HANDLE a, LPVOID b, DWORD c, LPDWORD d, LPDWORD e, LPDWORD f) { return PeekNamedPipe(a, b, c, d, e, f); }
VOID WINAPI KERNEL32$Sleep(DWORD ms) { Sleep(ms); }
DWORD WINAPI KERNEL32$GetTickCount(void) { return GetTickCount(); }
BOOL WINAPI KERNEL32$WaitForSingleObject(HANDLE h, DWORD ms) { return WaitForSingleObject(h, ms); }
DWORD WINAPI KERNEL32$GetLastError(void) { return GetLastError(); }
BOOL WINAPI KERNEL32$DisconnectNamedPipe(HANDLE h) { return DisconnectNamedPipe(h); }
BOOL WINAPI KERNEL32$SetNamedPipeHandleState(HANDLE p, LPDWORD m, LPDWORD c, LPDWORD d) { return SetNamedPipeHandleState(p, m, c, d); }
LONG WINAPI SECUR32$AcquireCredentialsHandleA(SEC_CHAR *p1, SEC_CHAR *p2, ULONG p3, void *p4, void *p5, SEC_GET_KEY_FN p6, void *p7, PCredHandle p8, PTimeStamp p9) { return AcquireCredentialsHandleA(p1, p2, p3, p4, p5, p6, p7, p8, p9); }
/* signature matches the BOF's own DFR declaration in tds.c */
LONG WINAPI SECUR32$InitializeSecurityContextA(PCredHandle p1, PCtxtHandle p2, SEC_CHAR *p3, ULONG p4, ULONG p5, ULONG p6, PSecBufferDesc p7, ULONG p8, PCtxtHandle p9, PSecBufferDesc p10, ULONG *p11, PTimeStamp p12)
{
    return InitializeSecurityContextA(p1, p2, p3, p4, p5, p6, p7, p8, p9, p10, p11, p12);
}
LONG WINAPI SECUR32$QueryContextAttributesA(PCtxtHandle h, ULONG a, void *b) { return QueryContextAttributesA(h, a, b); }
LONG WINAPI SECUR32$EncryptMessage(PCtxtHandle h, ULONG q, PSecBufferDesc d, ULONG s) { return EncryptMessage(h, q, d, s); }
LONG WINAPI SECUR32$FreeContextBuffer(void *b) { return FreeContextBuffer(b); }
LONG WINAPI SECUR32$DeleteSecurityContext(PCtxtHandle h) { return DeleteSecurityContext(h); }
LONG WINAPI SECUR32$FreeCredentialsHandle(PCredHandle h) { return FreeCredentialsHandle(h); }

/* ---------------- assertions ---------------- */
static int g_fail;

static void ck(int cond, const char *what)
{
    printf("[%s] %s\n", cond ? "PASS" : "FAIL", what);
    if (!cond) g_fail++;
}

/* ---------------- tests ---------------- */
static void test_b64(void)
{
    char out[64];
    unsigned char sha1_abc[] = {0xa9,0x99,0x3e,0x36,0x47,0x06,0x81,0x6a,0xba,0x3e,0x25,0x71,0x78,0x50,0xc2,0x6c,0x9c,0xd0,0xd8,0x9d};
    b64_encode(sha1_abc, 20, out);
    ck(strcmp(out, "qZk+NkcGgWq6PiVxeFDCbJzQ2J0=") == 0, "b64(SHA1('abc')) == qZk+NkcGgWq6PiVxeFDCbJzQ2J0=");
}

static void test_guid(void)
{
    GUID g;
    char s[40];
    g.Data1 = 0x12345678; g.Data2 = 0x9abc; g.Data3 = 0xdef0;
    g.Data4[0] = 0x11; g.Data4[1] = 0x22; g.Data4[2] = 0xaa; g.Data4[3] = 0xbb;
    g.Data4[4] = 0xcc; g.Data4[5] = 0xdd; g.Data4[6] = 0xee; g.Data4[7] = 0xff;
    guid_str(&g, s);
    ck(strcmp(s, "12345678-9abc-def0-1122-aabbccddeeff") == 0, "guid_str formats lower-case dashed");
    ck(looks_like_guid(s) == 1, "looks_like_guid accepts its own output");
    ck(looks_like_guid("123456789abc-def0-1122-aabbccddeeff") == 0, "looks_like_guid rejects misplaced dash");
    ck(looks_like_guid("not-a-guid-at-all-this-is-long!!!!!") == 0, "looks_like_guid rejects non-hex");
}

static void test_html2_and_sql(void)
{
    sbuf s = {0};
    sb_put_html2(&s, "a&b<c>");
    ck(s.p && strcmp(s.p, "a&amp;amp;b&amp;lt;c&amp;gt;") == 0, "double HTML encode");
    sb_free(&s);
    {
        sbuf q = {0};
        sb_puts(&q, "N'");
        sb_put_sql(&q, "O'Brien");
        sb_puts(&q, "'");
        ck(q.p && strcmp(q.p, "N'O''Brien'") == 0, "SQL literal quote doubling");
        sb_free(&q);
    }
}

static void test_hash_file(void)
{
    /* payload written in main; vectors generated with python hashlib/base64 */
    unsigned char sha1[20], sha256[32];
    unsigned long long size = 0;
    char b1[32], b2[56];
    int rc = hash_file("test_payload.bin", sha1, sha256, &size);
    b64_encode(sha1, 20, b1);
    b64_encode(sha256, 32, b2);
    ck(rc == 1, "hash_file succeeds");
    ck(size == 37, "hash_file size == 37");
    ck(strcmp(b1, "wGp/Ybbmikp9kvY6klltH6LDyLc=") == 0, "SHA1 digest matches python reference");
    ck(strcmp(b2, "MO3AewcoXDZKq8xc/2O0ZF+OSe5gW8guSVE+83ljxPU=") == 0, "SHA256 digest matches python reference");
}

static void test_wire_args(void)
{
    /* packs: [u32 len][bytes] per arg — same as the CS wire format */
    char buf[512];
    datap parser;
    char *a;
    int off = 0, i;
    const char *args[] = {"create", "", "", "C:\\x\\p.exe", "/q /norestart", "T", "KB"};

    for (i = 0; i < 7; i++) {
        int l = (int)strlen(args[i]) + 1;
        *(int *)(buf + off) = l; off += 4;
        memcpy(buf + off, args[i], l); off += l;
    }
    BeaconDataParse(&parser, buf, off);
    a = BeaconDataExtract(&parser, NULL);
    ck(a && strcmp(a, "create") == 0, "wire: action extracted");
    a = BeaconDataExtract(&parser, NULL);
    ck(a && a[0] == 0, "wire: empty optional reads as empty string");
    a = BeaconDataExtract(&parser, NULL);
    ck(a && a[0] == 0, "wire: second empty optional");
    a = BeaconDataExtract(&parser, NULL);
    ck(a && strcmp(a, "C:\\x\\p.exe") == 0, "wire: payload path extracted");
}

int main(void)
{
    FILE *f = fopen("test_payload.bin", "wb");
    fwrite("wsusbof unit test payload 1234567890\n", 1, 37, f);
    fclose(f);

    test_b64();
    test_guid();
    test_html2_and_sql();
    test_hash_file();
    test_wire_args();
    printf("\n%s\n", g_fail ? "UNIT TESTS FAILED" : "ALL UNIT TESTS PASSED");
    return g_fail ? 1 : 0;
}
