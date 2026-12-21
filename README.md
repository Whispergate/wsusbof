# wsusbof

WSUS attack toolkit as Beacon Object Files. Injects updates into a real WSUS
server's SUSDB over raw TDS — no .NET, no `System.Data.SqlClient`, no
`execute-assembly`, no SQL client DLL ever loaded in the beacon process.

The technique (WSUS update injection for lateral movement) is Aaron
Lancaster's / Nettitude's, published as **SharpWSUS**. This project is a
clean-room BOF reimplementation — see **Credits** below.

## Why

`SharpWSUS.exe` via `execute-assembly` means fork&run, a CLR instance, and a
`System.Data.SqlClient` assembly load in a sacrificial process — high-signal
EDR telemetry for a task that is really just a bounded sequence of SQL
statements against the WSUS database. `wsusbof` runs the same technique
in-process, one COFF, no new process, no CLR.

The WSUS database backend matters for positioning:

- **WID (Windows Internal Database)** — the common case — listens **only** on
  a local named pipe (`\\.\pipe\MICROSOFT##WID\tsql\query`). Run `wsusbof`
  from a beacon **on the WSUS server** (admin). No winsock involved at all.
- **Full SQL Server** — TDS over TCP, remote execution possible.

## Actions

| Action | Status | What it does |
|---|---|---|
| `locate` | **working** | Dumps WSUS server config (DB backend, content dir) + this host's WU client policy (WUServer URL, HTTP/HTTPS, UseWUServer) |
| `test` | **working** | TDS handshake + `SELECT @@VERSION` over the WID pipe |
| `query` | **working** | Arbitrary T-SQL against the local WID pipe |
| `create` | **lab-pending** | Stages a payload into the WSUS content tree and injects a fake update (inner CommandLineInstallation update + bundle) into SUSDB; prints the bundle UpdateID |
| `approve` | **lab-pending** | Looks up/creates a target group, adds the victim, approves the update (`spDeployUpdate`) |
| `check` | **lab-pending** | Deployment status of an injected update (`tbUpdateStatusPerComputer` state) |
| `delete` | **lab-pending** | Declines + deletes the update, removes victim from group, deletes group + staged payload file |

"lab-pending" = implemented and smoke-tested against the TrustedSec COFF
harness (dispatch, arg parsing, staging/hashing against reference vectors),
but the SUSDB statement sequences still need end-to-end validation on a real
WSUS server (see `docs/DESIGN.md`).

Usage: `wsusbof <action> [args]` — see the BOF's own usage output.

## Build

Requires mingw-w64:

```sh
make            # -> wsusbof.x64.o (add ARCH=x86 if you have the i686 toolchain)
make check      # objdump gate: no CRT symbols, no .bss, sane relocations
make unittest   # native unit tests: b64/guid/html-encode/file hashing vs reference vectors
make adaptix    # copy the object beside adaptix/wsusbof.axs
python3 -m unittest discover -s tests -v  # offline TDS regressions
```

## Clean-room policy

This codebase deliberately copies nothing. In short:

- **TDS**: implemented from the `[MS-TDS]` open specification published by
  Microsoft. Existing TDS-capable BOFs (e.g. `mssqlbof`, MIT) are used as
  debug-time cross-check references only, never as source.
- **SUSDB queries**: re-derived from live schema introspection of the WSUS
  database in a lab environment. No code from SharpWSUS (which carries no
  license) is used or included; the stored procedures of SUSDB
  (`spSaveXmlFragment`, ...) define the SQL, so implementations converge, but
  nothing here is lifted from its source.
- **beacon.h**: vendored from Fortra's official `bof_template` — it is the
  canonical BOF ABI and is meant to be shipped alongside every BOF.

## Credits

- **Aaron Lancaster / Nettitude** — the WSUS injection technique
  (SharpWSUS, BSides Manchester 2022).
- **MazX0p / `mssqlbof`** — proved raw-TDS-in-a-BOF is viable; cross-check
  reference for protocol debugging.
- **Fortra** — `beacon.h` from the official BOF template.

## License

BSD 2-Clause — see LICENSE.
