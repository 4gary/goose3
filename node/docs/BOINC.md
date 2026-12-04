# BOINC with the wallet (Windows)

The Windows wallet comes with the official BOINC client, so GPU science needs no separate install
(g, 12-03). Linux keeps using the BOINC that is installed on the PC for now.

## What ships

`goosecoin-wallet-<version>-windows-x86_64.zip` holds the wallet next to a `boinc` folder:

| File | What |
|---|---|
| `boinc/boinc.exe` | the BOINC 8.2.11 client, unchanged (the same file the goosecoin-2 wallets bundled) |
| `boinc/boinccmd.exe` | BOINC's own command-line tool, unchanged (shipped and checked; the wallet itself talks to the port) |
| `boinc/COPYING`, `boinc/COPYRIGHT` | BOINC's licence (LGPL) and copyright notice |

Both programs come from the Space Sciences Laboratory's official installer
(`https://boinc.berkeley.edu/dl/boinc_8.2.11_windows_x86_64.exe`). `node/tools/boinc-pins.json` pins the
installer and every file by SHA-256; `node/tools/fetch_boinc.py` downloads and unpacks it (needs `7z`) and
refuses anything that does not match; `node/tools/package_wallet.py --boinc-dir DIR` puts the files in the zip
and refuses a folder that does not match. The wallet itself checks both programs against the same hashes
(`crates/goose-wallet-app/src/bundle.rs`) before every start and runs nothing else.

## How the wallet runs it

- **Own folder, own port, own client.** Data in `%LOCALAPPDATA%\GOOSECOIN-3\science`, control port 31428.
  It never touches `C:\Program Files\BOINC` or `C:\ProgramData\BOINC`, nor a BOINC the person runs.
- **Only while science is on.** The wallet starts it when GPU science is turned on (and for a Kessler sign-in
  or sign-out), keeps it while science is paused, and stops it when science is turned off and when the wallet
  quits. A killed or crashed wallet ends it too (a Windows job object). Science starts off.
- **GPU only.** BOINC may use one CPU core (`max_ncpus_pct` 1, which feeds the GPU), and the wallet ends any
  task that would compute on the CPU: at each start of the client the CPU mode (and the GPU mode unless science
  may run) is set to "never" first, since a crash or kill can leave "auto" saved; the CPU tasks are ended; only
  then is the CPU mode "auto". A CPU task that arrives later is ended at the next look (within 10 s). Each task
  ended counts at Kessler as a failed task; after 3, or if one cannot be ended, the Science screen says so and
  asks the person to turn off "Use CPU" in their Kessler preferences. BOINC's CPU mode is "auto" while science runs, never
  "never": in BOINC 8.2.11 CPU "never" suspends every task, the GPU's too ("Suspending computation - user
  request"; `check_suspend_processing` looks at the GPU mode only when the CPU is free). Until 2026-12-03 the
  wallet set it to "never", and on the 1.0.0 test PC 26 GPU tasks waited and none started. The client is left
  at CPU "never" when it quits.
  The GPU follows the wallet's switch and the rule in `UI-CONTRACT.md` (off and pause are never overridden;
  only the person's turn-on or resume gives the GPU back).
- **Quiet.** `--suppress_net_info` (the PC's name and local address stay off the project's server),
  `--no_info_fetch`, no contact with BOINC's reference site, a 15 GB disk cap.
- **Its own password, never read from a file.** Before every start the wallet makes a new control password
  (32 hex characters, 128 random bits), writes it into the client's own folder as `gui_rpc_auth.cfg` (this
  account only) for the client to load, and keeps it in memory. It then talks to the client directly on
  127.0.0.1:31428 (BOINC's GUI RPC, the way BOINC Manager does), logging in with that password. It never reads
  a BOINC password file, its own client's or any other BOINC's. (Until 2026-12-03 it used `boinccmd`, which on
  Windows took the password of a BOINC named in the registry, such as a leftover `C:\ProgramData\BOINC`, and
  so every call failed.) The Kessler account key goes to the client over the port, not on a command line.
- **A client it cannot talk to does not run.** If the client does not answer (a minute after its start, or at
  once when science is off or the wallet quits), the wallet ends it and says why on the Science screen; it is
  not started again by itself for five minutes.

## Traffic and the proxy setting

The wallet's own requests (the Kessler sign-in, the goose pool, nodes) follow the proxy setting. The BOINC
client's traffic to kesslerathome.org (scheduler requests, downloads of the science app, uploads) is its own
and does not go through the wallet's proxy unless the client is given the same proxy (PR 3).
