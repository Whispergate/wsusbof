# wsusbof

WSUS attack toolkit as Beacon Object Files. Injects updates into a real WSUS
server's SUSDB over raw TDS: no .NET, no `System.Data.SqlClient`, no
`execute-assembly`, no SQL client DLL ever loaded in the beacon process.

The technique (WSUS update injection for lateral movement) is Phil
Keeble's / Nettitude's, published as **SharpWSUS**. This project is a
clean-room BOF reimplementation; see **Credits**.

## Why

`SharpWSUS.exe` via `execute-assembly` means fork&run, a CLR instance, and a
`System.Data.SqlClient` assembly load in a sacrificial process: high-signal
EDR telemetry for a task that is really just a bounded sequence of SQL
statements against the WSUS database. `wsusbof` runs the same technique
in-process, one COFF, no new process, no CLR.

The WSUS database backend matters for positioning:

- **WID (Windows Internal Database)**, the common case, listens **only** on a
  local named pipe (`\\.\pipe\MICROSOFT##WID\tsql\query`). Run `wsusbof`
  from a beacon **on the WSUS server** (admin). No winsock involved at all.
- **Full SQL Server**: TCP transport planned, not yet implemented. The
  current build only speaks the local WID named pipe, so `wsusbof` must run
  from a beacon on the WSUS server itself, which is also the quiet path:
  no network socket involved at all.

## Actions

| Action | What it does |
|---|---|
| `locate` | Dumps WSUS server config (DB backend, content dir) + this host's WU client policy (WUServer URL, HTTP/HTTPS, UseWUServer) |
| `test` | TDS handshake + `SELECT @@VERSION` over the WID pipe |
| `query` | Arbitrary T-SQL against the local WID pipe |
| `create` | Stages a payload into the WSUS content tree and injects a fake update (inner CommandLineInstallation update + bundle) into SUSDB; prints the bundle UpdateID. Optional staged filename (default `wuagent.exe`): a `.txt`/`.esd` name skips the WSUS server-side Authenticode check, so payloads that are not embedded-signed deploy too |
| `approve` | Looks up/creates a target group, adds the victim, approves the update (`spDeployUpdate`) |
| `check` | Deployment status of an injected update (`tbUpdateStatusPerComputer` state) |
| `delete` | Declines + deletes the update, removes victim from group, deletes group + staged payload file |

All actions are lab-validated end-to-end (WSUS on Server 2025, WID backend,
real WU client install).

Usage: `wsusbof <action> [args]`; see the BOF's own usage output.

## Payload signing

WSUS verifies an Authenticode signature on every update file it downloads
before making it available to clients, and the check is for an *embedded*
signature: catalog-signed system binaries fail it, and so does your own
tooling. Two ways through:

- Stage an embedded-signed binary (e.g. a Sysinternals tool) under the
  default `wuagent.exe` name.
- Stage as `wuagent.txt` (or any `.txt`/`.esd` name) via `create`'s staged
  filename option. The verification step skips the certificate check for
  those extensions, and the CommandLineInstallation handler still executes
  the file on the client, which does not care about the extension.
  This signing behavior was documented by SpecterOps (see Credits); expect
  `.txt`/`.esd` update files to be a detection pattern.

## Build

Requires mingw-w64:

```sh
make            # -> wsusbof.x64.o (add ARCH=x86 if you have the i686 toolchain)
make check      # objdump gate: no CRT symbols, no .bss, sane relocations
make unittest   # native unit tests: b64/guid/html-encode/file hashing vs reference vectors
make adaptix    # copy the object beside adaptix/wsusbof.axs
python3 -m unittest discover -s tests -v  # offline TDS regressions
```

After any rebuild, `make adaptix` refreshes only the repo copy. If your C2
client loads the script from another directory, copy **both** `wsusbof.axs`
and `wsusbof.x64.o` from `adaptix/` there and reload the script: a stale
script silently drops new flags (e.g. `-name`) while a stale object runs
old code.

## C2 integration

- **Adaptix**: `adaptix/wsusbof.axs` (AxScript) registers the command aliases
  `wsusbof_locate/_test/_query/_create/_approve/_check/_delete` with typed
  flags (`-name`, `-computer`, `-group`, `-keepgroup`, `-pipe`, `-db`).
  Load it via AdaptixClient → AxScript Manager, with `wsusbof.<arch>.o`
  beside the script.
- Some consoles drop empty-string positional arguments. If an argument is
  optional-by-empty (like `args` in `create`), pass a placeholder such as
  `"none"` rather than `""`.
- Other loaders: pack the standard BOF wire format (the object exports `go`),
  first string argument = action, then the action's args in the order shown
  in the BOF's usage output.

## Credits

- **Phil Keeble / Nettitude** for the WSUS injection technique and
  [SharpWSUS](https://github.com/nettitude/SharpWSUS)
  ([Introducing SharpWSUS](https://labs.nettitude.com/blog/introducing-sharpwsus/)).
- **SpecterOps** (Beyviel David) for the research on WSUS content-file
  signing and the extension-based verification gap that unsigned payload
  staging relies on:
  [Turning Enterprise Update Servers Into Backdoor Factories (0_o), Part 1](https://specterops.io/blog/2026/08/05/turning-enterprise-update-servers-into-backdoor-factories-part-1/),
  [Part 2](https://specterops.io/blog/2026/08/05/turning-enterprise-update-servers-into-backdoor-factories-part-2/).
- **Fortra** for `beacon.h` from the official
  [BOF template](https://github.com/Cobalt-Strike/bof_template).

## License

BSD 2-Clause, see LICENSE.
