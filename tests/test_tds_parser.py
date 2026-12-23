import pathlib
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src" / "tds" / "tds.c"


def extract_function(source, signature):
    start = source.index(signature)
    opening = source.index("{", start)
    depth = 1
    index = opening + 1
    while depth:
        depth += (source[index] == "{") - (source[index] == "}")
        index += 1
    return source[start:index]


class TdsParserTest(unittest.TestCase):
    def test_error_token_does_not_crash_and_preserves_text(self):
        source = SOURCE.read_text(encoding="utf-8")
        parser = extract_function(source, "static tds_msg *parse_msg_token(")
        harness = r'''
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>
typedef struct tds_msg {
    int severity, state;
    long msgno;
    unsigned short line;
    char *text;
    struct tds_msg *next;
} tds_msg;
static void *xmalloc(size_t n) { return calloc(1, n); }
static void xfree(void *p) { free(p); }
static void xmemset(void *p, int value, size_t n) { memset(p, value, n); }
static unsigned short get_le16(const unsigned char *p) { return p[0] | p[1] << 8; }
static unsigned long get_le32(const unsigned char *p) { return p[0] | p[1] << 8 | (unsigned long)p[2] << 16 | (unsigned long)p[3] << 24; }
'''
        harness += parser + r'''
int main(void) {
    /* ERROR: number=18456, state=1, severity=14, text="Bad" (3 UTF-16 chars). */
    unsigned char token[] = {0xaa, 0x0e, 0, 0x18, 0x48, 0, 0, 1, 14,
                             3, 0, 'B', 0, 'a', 0, 'd', 0};
    tds_msg *m = parse_msg_token(token + 3, 14);
    if (!m || m->msgno != 18456 || m->severity != 14 || !m->text ||
        strcmp(m->text, "Bad") != 0) return 1;
    free(m->text);
    free(m);
    return 0;
}
'''
        with tempfile.TemporaryDirectory(dir=ROOT / ".tmp") as tmp:
            src = pathlib.Path(tmp) / "parser.c"
            exe = pathlib.Path(tmp) / "parser.exe"
            src.write_text(harness, encoding="utf-8")
            subprocess.run(["gcc", "-O0", "-g", str(src), "-o", str(exe)], check=True)
            result = subprocess.run([str(exe)], capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))

    def test_colmetadata_consumes_column_name(self):
        source = SOURCE.read_text(encoding="utf-8")
        parser = extract_function(source, "static int parse_colmetadata(")
        harness = r'''
#include <stdlib.h>
#include <stdint.h>
#include <stddef.h>
typedef struct { unsigned char type; unsigned short size; unsigned char fixed; unsigned char plp; } tds_col;
typedef struct { unsigned int ncols; tds_col cols[32]; } tds_meta;
#define TDS_MAX_COLS 32
#define TDS_OK 0
#define TDS_ERR_PROTOCOL (-2)
static unsigned short get_le16(const unsigned char *p) { return p[0] | p[1] << 8; }
'''
        harness += parser + r'''
int main(void) {
    /* One nvarchar column with a one-character name; ROW follows metadata. */
    unsigned char wire[] = {1,0, 0,0,0,0, 0,0, 0xe7,
                            0x20,0, 0,0,0,0,0, 1, 'x',0, 0xd1};
    tds_meta meta = {0};
    size_t used = 0;
    if (parse_colmetadata(wire,sizeof(wire),&meta,&used) != 0) return 1;
    if (used != sizeof(wire)-1 || wire[used] != 0xd1 || meta.cols[0].type != 0xe7) return 2;
    return 0;
}
'''
        with tempfile.TemporaryDirectory(dir=ROOT / ".tmp") as tmp:
            src = pathlib.Path(tmp) / "meta.c"
            exe = pathlib.Path(tmp) / "meta.exe"
            src.write_text(harness, encoding="utf-8")
            subprocess.run(["gcc", "-O0", str(src), "-o", str(exe)], check=True)
            result = subprocess.run([str(exe)], capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))

    def test_colmetadata_guid_and_intn_row_parses(self):
        source = SOURCE.read_text(encoding="utf-8")
        functions = [
            "static unsigned short get_le16(",
            "static unsigned long  get_le32(",
            "static char *hex_alloc(",
            "static char *guid_alloc(",
            "static char *udec_alloc(",
            "static void set_cell(",
            "static int parse_colmetadata(",
            "static int parse_plp_value(",
            "static int parse_row(",
        ]
        harness = r'''
#include <stdlib.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
typedef struct tds_msg { int x; } tds_msg;
typedef struct { char *cells[32]; } tds_result;
typedef void (*tds_row_cb)(tds_result *, unsigned int);
typedef struct { unsigned char type; unsigned short size; unsigned char fixed; unsigned char plp; } tds_col;
typedef struct { unsigned int ncols; tds_col cols[32]; } tds_meta;
#define TDS_MAX_COLS 32
#define TDS_OK 0
#define TDS_ERR_PROTOCOL (-2)
#define TDS_ERR_MEMORY (-5)
static void *xmalloc(size_t n) { return calloc(1, n); }
static void xfree(void *p) { free(p); }
static void xmemcpy(void *d, const void *s, size_t n) { memcpy(d, s, n); }
static unsigned int xstrlen(const char *s) { return (unsigned int)strlen(s); }
'''
        harness += "\n".join(extract_function(source, f) for f in functions)
        harness += r'''
int main(void) {
    /* Wire shape captured from live SQL 2014 WID (SELECT UpdateID, LocalUpdateID
     * FROM dbo.tbUpdate): GUID is a BYTELEN_TYPE — metadata = 0x24 + size byte
     * 0x10; row = length byte 0x10 + 16 raw bytes. INTN = 0x26 + size byte 4,
     * row = length byte 4 + little-endian int. */
    unsigned char meta_wire[] = {
        2, 0,
        0,0,0,0, 0x08,0x00, 0x24, 0x10,  8, 'U',0,'p',0,'d',0,'a',0,'t',0,'e',0,'I',0,'D',0,
        0,0,0,0, 0x10,0x00, 0x26, 4, 13, 'L',0,'o',0,'c',0,'a',0,'l',0,'U',0,'p',0,'d',0,'a',0,'t',0,'e',0,'I',0,'D',0,
    };
    tds_meta meta = {0};
    tds_result res = {0};
    size_t used = 0;
    unsigned char row_body[] = {
        0x10,                                     /* GUID length byte */
        0x1b,0x18,0x45,0x71, 0x56,0x95, 0x11,0x4b,
        0xb6,0x59, 0x01,0x62,0xfa,0x9d,0xf1,0x1f, /* 16 GUID bytes */
        4, 0xd2, 0x04, 0x00, 0x00 };              /* INTN: length 4, value 1234 */

    if (parse_colmetadata(meta_wire, sizeof(meta_wire), &meta, &used) != 0) return 1;
    if (used != sizeof(meta_wire)) return 2;
    if (meta.ncols != 2 || meta.cols[0].type != 0x24 || meta.cols[0].fixed != 16 ||
        meta.cols[1].type != 0x26 || meta.cols[1].fixed != 4) return 3;

    if (parse_row(row_body, sizeof(row_body), &meta, &res, NULL, &used, NULL) != 0) return 4;
    if (used != sizeof(row_body)) return 5;
    if (!res.cells[0] || strcmp(res.cells[0], "7145181b-9556-4b11-b659-0162fa9df11f") != 0) return 6;
    if (!res.cells[1] || strcmp(res.cells[1], "1234") != 0) return 7;

    free(res.cells[0]); free(res.cells[1]);
    return 0;
}
'''
        with tempfile.TemporaryDirectory(dir=ROOT / ".tmp") as tmp:
            src = pathlib.Path(tmp) / "guid.c"
            exe = pathlib.Path(tmp) / "guid.exe"
            src.write_text(harness, encoding="utf-8")
            subprocess.run(["gcc", "-O0", str(src), "-o", str(exe)], check=True)
            result = subprocess.run([str(exe)], capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))

    def test_intn_null_row_renders_null_cell(self):
        source = SOURCE.read_text(encoding="utf-8")
        functions = [
            "static unsigned short get_le16(",
            "static unsigned long  get_le32(",
            "static char *hex_alloc(",
            "static char *guid_alloc(",
            "static char *udec_alloc(",
            "static void set_cell(",
            "static int parse_colmetadata(",
            "static int parse_plp_value(",
            "static int parse_row(",
        ]
        harness = r'''
#include <stdlib.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
typedef struct tds_msg { int x; } tds_msg;
typedef struct { char *cells[32]; } tds_result;
typedef void (*tds_row_cb)(tds_result *, unsigned int);
typedef struct { unsigned char type; unsigned short size; unsigned char fixed; unsigned char plp; } tds_col;
typedef struct { unsigned int ncols; tds_col cols[32]; } tds_meta;
#define TDS_MAX_COLS 32
#define TDS_OK 0
#define TDS_ERR_PROTOCOL (-2)
#define TDS_ERR_MEMORY (-5)
static void *xmalloc(size_t n) { return calloc(1, n); }
static void xfree(void *p) { free(p); }
static void xmemcpy(void *d, const void *s, size_t n) { memcpy(d, s, n); }
static unsigned int xstrlen(const char *s) { return (unsigned int)strlen(s); }
'''
        harness += "\n".join(extract_function(source, f) for f in functions)
        harness += r'''
int main(void) {
    /* one nullable int column; NULL row value is a single 0 length byte */
    unsigned char meta_wire[] = {1, 0, 0,0,0,0, 0,0, 0x26, 4, 1, 'i', 0};
    unsigned char row_body[] = {0};
    tds_meta meta = {0};
    tds_result res = {0};
    size_t used = 0;
    if (parse_colmetadata(meta_wire, sizeof(meta_wire), &meta, &used) != 0) return 1;
    if (parse_row(row_body, sizeof(row_body), &meta, &res, NULL, &used, NULL) != 0) return 2;
    if (used != 1 || res.cells[0] != NULL) return 3;
    return 0;
}
'''
        with tempfile.TemporaryDirectory(dir=ROOT / ".tmp") as tmp:
            src = pathlib.Path(tmp) / "intn.c"
            exe = pathlib.Path(tmp) / "intn.exe"
            src.write_text(harness, encoding="utf-8")
            subprocess.run(["gcc", "-O0", str(src), "-o", str(exe)], check=True)
            result = subprocess.run([str(exe)], capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))

    def test_returnstatus_token_does_not_desync_walk(self):
        source = SOURCE.read_text(encoding="utf-8")
        functions = [
            "static unsigned short get_le16(",
            "static unsigned long  get_le32(",
            "static char *hex_alloc(",
            "static char *guid_alloc(",
            "static char *udec_alloc(",
            "static void set_cell(",
            "static tds_msg *parse_msg_token(",
            "static int parse_colmetadata(",
            "static int parse_plp_value(",
            "static int parse_row(",
            "static int parse_tokens(",
        ]
        harness = r'''
#include <stdlib.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
typedef struct tds_conn { char err[512]; int login_ok; } tds_conn;
typedef struct { unsigned char *data; size_t len, cap; } buf;
typedef struct tds_msg { int severity, state; long msgno; unsigned short line; char *text; struct tds_msg *next; } tds_msg;
typedef struct { char *cells[32]; tds_msg *errors; tds_msg *infos; unsigned int done_status; unsigned long row_count; } tds_result;
typedef void (*tds_row_cb)(tds_result *, unsigned int);
typedef struct { unsigned char type; unsigned short size; unsigned char fixed; unsigned char plp; } tds_col;
typedef struct { unsigned int ncols; tds_col cols[32]; } tds_meta;
#define TDS_MAX_COLS 32
#define TDS_OK 0
#define TDS_ERR_PROTOCOL (-2)
#define TDS_ERR_MEMORY (-5)
#define TDS_TOK_RETURNSTATUS 0x79
#define TDS_TOK_COLMETADATA  0x81
#define TDS_TOK_ERROR        0xAA
#define TDS_TOK_INFO         0xAB
#define TDS_TOK_LOGINACK     0xAD
#define TDS_TOK_ROW          0xD1
#define TDS_TOK_NBCROW       0xD2
#define TDS_TOK_DONE         0xFD
#define TDS_TOK_DONEPROC     0xFE
#define TDS_TOK_DONEINPROC   0xFF
#define CALLBACK_ERROR 0xd
static void *xmalloc(size_t n) { return calloc(1, n); }
static void xfree(void *p) { free(p); }
static void xmemcpy(void *d, const void *s, size_t n) { memcpy(d, s, n); }
static unsigned int xstrlen(const char *s) { return (unsigned int)strlen(s); }
static void xmemset(void *d, int c, size_t n) { memset(d, c, n); }
static void BeaconPrintf(int t, const char *fmt, ...) { (void)t; (void)fmt; }
/* stubs: the real ones live in tds.c but extraction of tds_fail grabs its
 * forward declaration; behavior is irrelevant to this test */
static void tds_fail(tds_conn *c, const char *msg) { int i = 0; while (msg && msg[i] && i < 511) { c->err[i] = msg[i]; i++; } c->err[i] = 0; }
static void token_hexdump(const char *l, const unsigned char *p, size_t n) { (void)l; (void)p; (void)n; }
'''
        harness += "\n".join(extract_function(source, f) for f in functions)
        harness += r'''
int main(void) {
    /* EXEC spImportUpdate-class response: RETURNSTATUS (4 raw bytes, no
     * length prefix) + COLMETADATA(none) + DONE. The old walker treated
     * 0x79 as length-prefixed and desynced into a bounds error. */
    unsigned char stream[] = {
        0x79, 0x00, 0x00, 0x00, 0x00,
        0x81, 0xFF, 0xFF,
        0xFD, 0x00, 0x00, 0x00, 0x00, 0,0,0,0,0,0,0,0 };
    tds_conn c = {0};
    buf msg = { stream, sizeof(stream), sizeof(stream) };
    tds_meta meta;
    tds_result *res = calloc(1, sizeof(tds_result));
    if (parse_tokens(&c, &msg, &meta, res, NULL) != TDS_OK) return 1;
    if (res->done_status != 0) return 2;
    free(res);
    return 0;
}
'''
        with tempfile.TemporaryDirectory(dir=ROOT / ".tmp") as tmp:
            src = pathlib.Path(tmp) / "rstat.c"
            exe = pathlib.Path(tmp) / "rstat.exe"
            src.write_text(harness, encoding="utf-8")
            subprocess.run(["gcc", "-O0", str(src), "-o", str(exe)], check=True)
            result = subprocess.run([str(exe)], capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))

    def test_nbcrow_null_bitmap_row_parses(self):
        source = SOURCE.read_text(encoding="utf-8")
        functions = [
            "static unsigned short get_le16(",
            "static unsigned long  get_le32(",
            "static char *hex_alloc(",
            "static char *guid_alloc(",
            "static char *udec_alloc(",
            "static void set_cell(",
            "static tds_msg *parse_msg_token(",
            "static int parse_colmetadata(",
            "static int parse_plp_value(",
            "static int parse_row(",
            "static int parse_tokens(",
        ]
        harness = r'''
#include <stdlib.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
typedef struct tds_conn { char err[512]; int login_ok; } tds_conn;
typedef struct { unsigned char *data; size_t len, cap; } buf;
typedef struct tds_msg { int severity, state; long msgno; unsigned short line; char *text; struct tds_msg *next; } tds_msg;
typedef struct { char *cells[32]; tds_msg *errors; tds_msg *infos; unsigned int done_status; unsigned long row_count; } tds_result;
typedef void (*tds_row_cb)(tds_result *, unsigned int);
typedef struct { unsigned char type; unsigned short size; unsigned char fixed; unsigned char plp; } tds_col;
typedef struct { unsigned int ncols; tds_col cols[32]; } tds_meta;
#define TDS_MAX_COLS 32
#define TDS_OK 0
#define TDS_ERR_PROTOCOL (-2)
#define TDS_ERR_MEMORY (-5)
#define TDS_TOK_RETURNSTATUS 0x79
#define TDS_TOK_COLMETADATA  0x81
#define TDS_TOK_ERROR        0xAA
#define TDS_TOK_INFO         0xAB
#define TDS_TOK_LOGINACK     0xAD
#define TDS_TOK_ROW          0xD1
#define TDS_TOK_NBCROW       0xD2
#define TDS_TOK_DONE         0xFD
#define TDS_TOK_DONEPROC     0xFE
#define TDS_TOK_DONEINPROC   0xFF
#define CALLBACK_ERROR 0xd
static void *xmalloc(size_t n) { return calloc(1, n); }
static void xfree(void *p) { free(p); }
static void xmemcpy(void *d, const void *s, size_t n) { memcpy(d, s, n); }
static unsigned int xstrlen(const char *s) { return (unsigned int)strlen(s); }
static void xmemset(void *d, int c, size_t n) { memset(d, c, n); }
static void BeaconPrintf(int t, const char *fmt, ...) { (void)t; (void)fmt; }
static void tds_fail(tds_conn *c, const char *msg) { int i = 0; while (msg && msg[i] && i < 511) { c->err[i] = msg[i]; i++; } c->err[i] = 0; }
static void token_hexdump(const char *l, const unsigned char *p, size_t n) { (void)l; (void)p; (void)n; }
'''
        harness += "\n".join(extract_function(source, f) for f in functions)
        harness += r'''
int main(void) {
    /* The live-2014 shape that killed the walker: select of two unassigned
     * int variables -> COLMETADATA(2 int cols) + NBCROW(bitmap 0x03) + DONE.
     * Bit 1 = NULL -> no value bytes at all for that column. */
    unsigned char stream[] = {
        0x81, 2, 0,
        0,0,0,0, 0,0, 0x26, 4, 1, 'i', 0,
        0,0,0,0, 0,0, 0x26, 4, 1, 'j', 0,
        0xD2, 0x03,
        0xFD, 0x10, 0x00, 0xc1, 0x00, 1,0,0,0,0,0,0,0 };
    tds_conn c = {0};
    buf msg = { stream, sizeof(stream), sizeof(stream) };
    tds_meta meta;
    tds_result *res = calloc(1, sizeof(tds_result));
    if (parse_tokens(&c, &msg, &meta, res, NULL) != TDS_OK) return 1;
    if (meta.ncols != 2) return 2;
    if (res->cells[0] != NULL || res->cells[1] != NULL) return 3;
    if (res->row_count != 1) return 4;
    free(res);
    return 0;
}
'''
        with tempfile.TemporaryDirectory(dir=ROOT / ".tmp") as tmp:
            src = pathlib.Path(tmp) / "nbc.c"
            exe = pathlib.Path(tmp) / "nbc.exe"
            src.write_text(harness, encoding="utf-8")
            subprocess.run(["gcc", "-O0", str(src), "-o", str(exe)], check=True)
            result = subprocess.run([str(exe)], capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))

    def test_nbcrow_null_bitmap_row_parses(self):
        source = SOURCE.read_text(encoding="utf-8")
        functions = [
            "static unsigned short get_le16(",
            "static unsigned long  get_le32(",
            "static char *hex_alloc(",
            "static char *guid_alloc(",
            "static char *udec_alloc(",
            "static void set_cell(",
            "static int parse_colmetadata(",
            "static int parse_plp_value(",
            "static int parse_row(",
        ]
        harness = r'''
#include <stdlib.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
typedef struct { char *cells[32]; } tds_result;
typedef void (*tds_row_cb)(tds_result *, unsigned int);
typedef struct { unsigned char type; unsigned short size; unsigned char fixed; unsigned char plp; } tds_col;
typedef struct { unsigned int ncols; tds_col cols[32]; } tds_meta;
#define TDS_MAX_COLS 32
#define TDS_OK 0
#define TDS_ERR_PROTOCOL (-2)
#define TDS_ERR_MEMORY (-5)
static void *xmalloc(size_t n) { return calloc(1, n); }
static void xfree(void *p) { free(p); }
static void xmemcpy(void *d, const void *s, size_t n) { memcpy(d, s, n); }
static unsigned int xstrlen(const char *s) { return (unsigned int)strlen(s); }
'''
        harness += "\n".join(extract_function(source, f) for f in functions)
        harness += r'''
int main(void) {
    /* two INTN columns, matching the spImportUpdate output-params select.
     * NBCROW with bitmap 0x03 = BOTH NULL (captured live: 03 | fd ... DONE)
     * and bitmap 0x02 = only col 2 NULL (value present for col 1). */
    unsigned char meta_wire[] = {
        2, 0,
        0,0,0,0, 0,0, 0x26, 4, 1, 'i', 0,
        0,0,0,0, 0,0, 0x26, 4, 1, 'j', 0 };
    tds_meta meta = {0};
    tds_result res = {0};
    size_t used = 0;

    if (parse_colmetadata(meta_wire, sizeof(meta_wire), &meta, &used) != 0) return 1;

    /* all-NULL row: bitmap only, no value bytes */
    unsigned char allnull[] = {0x03};
    if (parse_row(allnull, sizeof(allnull), &meta, &res, NULL, &used, allnull) != 0) return 2;
    if (used != 0 || res.cells[0] != NULL || res.cells[1] != NULL) return 3;

    /* col2 NULL only: col1 length-prefixed value present */
    unsigned char partial[] = {0x02, 4, 0x2a, 0x00, 0x00, 0x00};
    if (parse_row(partial + 1, sizeof(partial) - 1, &meta, &res, NULL, &used, partial) != 0) return 4;
    if (used != 5 || !res.cells[0] || strcmp(res.cells[0], "42") != 0 || res.cells[1] != NULL) return 5;

    free(res.cells[0]);
    return 0;
}
'''
        with tempfile.TemporaryDirectory(dir=ROOT / ".tmp") as tmp:
            src = pathlib.Path(tmp) / "nbc.c"
            exe = pathlib.Path(tmp) / "nbc.exe"
            src.write_text(harness, encoding="utf-8")
            subprocess.run(["gcc", "-O0", str(src), "-o", str(exe)], check=True)
            result = subprocess.run([str(exe)], capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))

    def test_plp_nvarchar_max_row_parses(self):
        source = SOURCE.read_text(encoding="utf-8")
        functions = [
            "static unsigned short get_le16(",
            "static unsigned long  get_le32(",
            "static char *hex_alloc(",
            "static char *guid_alloc(",
            "static char *udec_alloc(",
            "static void set_cell(",
            "static int parse_colmetadata(",
            "static int parse_plp_value(",
            "static int parse_row(",
        ]
        harness = r'''
#include <stdlib.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
typedef struct { char *cells[32]; } tds_result;
typedef void (*tds_row_cb)(tds_result *, unsigned int);
typedef struct { unsigned char type; unsigned short size; unsigned char fixed; unsigned char plp; } tds_col;
typedef struct { unsigned int ncols; tds_col cols[32]; } tds_meta;
#define TDS_MAX_COLS 32
#define TDS_OK 0
#define TDS_ERR_PROTOCOL (-2)
#define TDS_ERR_MEMORY (-5)
#define PLP_TEXT_CAP (128 * 1024)
static void *xmalloc(size_t n) { return calloc(1, n); }
static void xfree(void *p) { free(p); }
static void xmemcpy(void *d, const void *s, size_t n) { memcpy(d, s, n); }
static unsigned int xstrlen(const char *s) { return (unsigned int)strlen(s); }
'''
        harness += "\n".join(extract_function(source, f) for f in functions)
        harness += r'''
static unsigned long le32(const unsigned char *p) { return p[0] | p[1] << 8 | (unsigned long)p[2] << 16 | (unsigned long)p[3] << 24; }
int main(void) {
    /* sys.all_sql_modules.definition shape: NVARCHAR(MAX) — metadata maxlen
     * 0xFFFF flags PLP; row = 8-byte total length, chunked values, 0 terminator.
     * Value: "ab" (4 UTF-16 bytes) in one chunk; total 4. */
    unsigned char meta_wire[] = {
        1, 0,
        0,0,0,0, 0x09,0x00, 0xe7, 0xff,0xff, 0x00,0x00,0x00,0x00,0x00, 1, 'd', 0 };
    unsigned char row_body[] = {
        4,0,0,0,0,0,0,0,          /* PLP total length = 4 bytes */
        4,0,0,0,                  /* chunk length = 4 */
        'a',0,'b',0,              /* UTF-16 "ab" */
        0,0,0,0 };                /* terminator */
    unsigned char null_row[] = {
        0,0,0,0,0,0,0,0 };        /* PLP total 0 = NULL */
    tds_meta meta = {0};
    tds_result res = {0};
    size_t used = 0;

    if (parse_colmetadata(meta_wire, sizeof(meta_wire), &meta, &used) != 0) return 1;
    if (used != sizeof(meta_wire) || meta.cols[0].plp != 1) return 2;

    if (parse_row(row_body, sizeof(row_body), &meta, &res, NULL, &used, NULL) != 0) return 3;
    if (used != sizeof(row_body)) return 4;
    if (!res.cells[0] || strcmp(res.cells[0], "ab") != 0) return 5;

    if (parse_row(null_row, sizeof(null_row), &meta, &res, NULL, &used, NULL) != 0) return 6;
    if (used != 8 || res.cells[0] != NULL) return 7;

    free(res.cells[0]);
    return 0;
}
'''
        with tempfile.TemporaryDirectory(dir=ROOT / ".tmp") as tmp:
            src = pathlib.Path(tmp) / "plp.c"
            exe = pathlib.Path(tmp) / "plp.exe"
            src.write_text(harness, encoding="utf-8")
            subprocess.run(["gcc", "-O0", str(src), "-o", str(exe)], check=True)
            result = subprocess.run([str(exe)], capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))

    def test_datetime2_and_legacy_types_parse(self):
        source = SOURCE.read_text(encoding="utf-8")
        functions = [
            "static unsigned short get_le16(",
            "static unsigned long  get_le32(",
            "static char *hex_alloc(",
            "static char *guid_alloc(",
            "static char *udec_alloc(",
            "static void set_cell(",
            "static int parse_colmetadata(",
            "static int parse_plp_value(",
            "static int parse_row(",
        ]
        harness = r'''
#include <stdlib.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
typedef struct { char *cells[32]; } tds_result;
typedef void (*tds_row_cb)(tds_result *, unsigned int);
typedef struct { unsigned char type; unsigned short size; unsigned char fixed; unsigned char plp; } tds_col;
typedef struct { unsigned int ncols; tds_col cols[32]; } tds_meta;
#define TDS_MAX_COLS 32
#define TDS_OK 0
#define TDS_ERR_PROTOCOL (-2)
#define TDS_ERR_MEMORY (-5)
static void *xmalloc(size_t n) { return calloc(1, n); }
static void xfree(void *p) { free(p); }
static void xmemcpy(void *d, const void *s, size_t n) { memcpy(d, s, n); }
static unsigned int xstrlen(const char *s) { return (unsigned int)strlen(s); }
'''
        harness += "\n".join(extract_function(source, f) for f in functions)
        harness += r'''
int main(void) {
    /* spGetComputerTargetByName-shaped columns: BIT(fixed), datetime2(BYTELEN
     * with scale in metadata, length-prefixed value), NULL datetime2. */
    unsigned char meta_wire[] = {
        3, 0,
        0,0,0,0, 0,0, 0x32,                    2, 'i',0,'d',0,
        0,0,0,0, 0,0, 0x2a, 7,                2, 't',0,'1',0,
        0,0,0,0, 0,0, 0x2a, 7,                2, 't',0,'2',0 };
    unsigned char row_body[] = {
        0x01,                                    /* BIT fixed: 1 */
        8, 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88, /* datetime2: len 8 + bytes */
        0 };                                     /* datetime2 NULL: len 0 */
    tds_meta meta = {0};
    tds_result res = {0};
    size_t used = 0;

    if (parse_colmetadata(meta_wire, sizeof(meta_wire), &meta, &used) != 0) return 1;
    if (used != sizeof(meta_wire) || meta.ncols != 3) return 2;
    if (meta.cols[0].type != 0x32 || meta.cols[0].fixed != 1) return 3;
    if (meta.cols[1].type != 0x2a || meta.cols[1].fixed != 7) return 4;

    if (parse_row(row_body, sizeof(row_body), &meta, &res, NULL, &used, NULL) != 0) return 5;
    if (used != sizeof(row_body)) return 6;
    if (!res.cells[0] || strcmp(res.cells[0], "1") != 0) return 7;
    if (!res.cells[1] || strlen(res.cells[1]) != 18) return 8; /* "0x" + 16 hex */
    if (res.cells[2] != NULL) return 9;

    free(res.cells[0]); free(res.cells[1]);
    return 0;
}
'''
        with tempfile.TemporaryDirectory(dir=ROOT / ".tmp") as tmp:
            src = pathlib.Path(tmp) / "dt.c"
            exe = pathlib.Path(tmp) / "dt.exe"
            src.write_text(harness, encoding="utf-8")
            subprocess.run(["gcc", "-O0", str(src), "-o", str(exe)], check=True)
            result = subprocess.run([str(exe)], capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))

    def test_login7_offsets_are_absolute(self):
        source = SOURCE.read_text(encoding="utf-8")
        functions = [
            "static void put_le16(", "static void put_le32(",
            "static int buf_reserve(", "static int buf_put(", "static void buf_free(",
            "static void put_sso(", "static size_t ucs2_append(", "int tds_login(",
        ]
        harness = r'''
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>
typedef struct { unsigned char *data; size_t len, cap; } buf;
typedef struct { int unused; } tds_conn;
#define TDS_OK 0
#define TDS_ERR_MEMORY (-5)
#define TDS_ERR_PROTOCOL (-2)
#define TDS_PKT_LOGIN7 0x10
static unsigned char captured[4096];
static size_t captured_len;
static void *xmalloc(size_t n) { return calloc(1, n); }
static void xfree(void *p) { free(p); }
static void xmemcpy(void *d, const void *s, size_t n) { memcpy(d,s,n); }
static void xmemset(void *d, int c, size_t n) { memset(d,c,n); }
static unsigned int xstrlen(const char *s) { return (unsigned int)strlen(s); }
static int tds_send_packet(tds_conn *c, unsigned char type, const unsigned char *p, size_t n) {
    (void)c;
    if (type != TDS_PKT_LOGIN7 || n > sizeof(captured)) return -1;
    memcpy(captured,p,n); captured_len = n; return 0;
}
'''
        harness += "\n".join(extract_function(source, f) for f in functions)
        harness += r'''
static unsigned short le16(const unsigned char *p) { return p[0] | p[1] << 8; }
int main(void) {
    tds_conn c = {0};
    unsigned char sspi[] = {0x4e, 0x54, 0x4c, 0x4d};
    if (tds_login(&c, "SUSDB", sspi, sizeof(sspi)) != 0) return 1;
    if (captured_len < 94 || captured[25] != 0x80) return 2;
    unsigned short host = le16(captured + 36);
    unsigned short db = le16(captured + 36 + 32);
    unsigned short auth = le16(captured + 36 + 42);
    if (host < 94 || db < 94 || auth < 94 || auth + sizeof(sspi) > captured_len) return 3;
    if (captured[host] != 'w' || captured[host+1] != 0 ||
        captured[db] != 'S' || captured[db+1] != 0 ||
        memcmp(captured + auth, sspi, sizeof(sspi))) return 4;
    return 0;
}
'''
        with tempfile.TemporaryDirectory(dir=ROOT / ".tmp") as tmp:
            src = pathlib.Path(tmp) / "login.c"
            exe = pathlib.Path(tmp) / "login.exe"
            src.write_text(harness, encoding="utf-8")
            subprocess.run(["gcc", "-O0", str(src), "-o", str(exe)], check=True)
            result = subprocess.run([str(exe)], capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))


if __name__ == "__main__":
    unittest.main()
