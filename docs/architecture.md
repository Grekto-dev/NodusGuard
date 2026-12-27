# NodusGuard — Architecture Overview

## Overview

NodusGuard is a modular, open-source security suite targeting Linux Mint 22.x (Ubuntu 24.04 LTS base), structured across six decoupled layers:

1. **GTK 3 Desktop Panel (`src/mintsec_ui/`)**:
   - Server-side window decorations (SSD), flat-design adaptive palettes (soft lavender, neutral light, modern dark, graphite dark) driven by `theme_bg_color` luminance, complete omission of custom CSS in High Contrast mode, full ATK accessibility (keyboard navigation and Orca screen reader compatibility), live English (`en` default) and Brazilian Portuguese (`pt_BR`) localization (`i18n.py`), multi-size transparent PNG icons (`assets/`), and **zero idle repaints** when idle.
2. **Core, D-Bus & Module Services (`src/mintsec/`)**:
   - Versioned JSON contracts for all 7 modules (`manifests/*.json`), system D-Bus activation (`dbus_client.py`), real package/version/origin inspection (`dpkg-query` + `apt-cache policy`), `aptkit` installation integration, non-retentive Polkit authorization for destructive actions, optional WAL SQLite event history (`history.py`), exclusive `UDisks2` device opening (`OpenDevice` with `O_EXCL`), and out-of-`$HOME` incident preservation folders (`incident.py`).
3. **OpenSnitch Connector, Post-Update Trust & APT Hooks (`src/mintsec/opensnitch_grpc.py`, `src/mintsec/firewall_trust.py`, `apt/`, `bin/mint-security-apt-hook`)**:
   - Framed protobuf Unix-socket client with automatic reconnect, SHA-256 verification cache keyed by `(dev, ino, ctime_ns, size)` (`p95 < 5 ms`), root-owned path-chain validation up to `/`, and `DPkg::Pre-Install-Pkgs` / `DPkg::Post-Invoke` trust revalidation hooks.
4. **Hardened Native C11 Helpers (`helpers/`)**:
   - `mintsec-netmon`: local ARP/DHCP observer scoped with `CAP_NET_RAW`.
   - `mintsec-containment`: `FAN_OPEN_EXEC_PERM` loop (`FAN_CLOEXEC`, `200 ms` budget, `FAN_Q_OVERFLOW` awareness), `inotify` canary watcher, `cgroup v2` freezer controller (`frozen 1` / `populated 0`), and `sd_notify` watchdog heartbeat (`WatchdogSec=5s`). This helper is a prototype: it is packaged and self-tested, but nothing in the app starts it.
5. **Offline Rescue & Isolated Session Launcher (`scripts/build_rescue_iso.py`, `bin/mint-security-bank-mode`)**:
   - Hybrid BIOS + UEFI rescue ISO builder via `grub-mkrescue` with read-only root mount and an experimental separate-session launcher for Bank Mode.
6. **Rust Session Agent (`agent/`)**:
   - `org.kde.StatusNotifierItem` tray integration, grouped D-Bus desktop notifications, and on-demand GTK confirmation dialogs (`mint-security-dialog`).

## Safe Browsing DNS Path

`mintsec-dnsfilter.service` runs a small supervisor (`mint-security-dns run`) and, under it, a dedicated `dnsmasq` on `127.0.0.77`. After `dnsmasq` answers a canary name, the supervisor creates a dummy link (`nodus0`) and tells `systemd-resolved` to route default lookups (`~.`) to it. No network configuration file is changed. The supervisor follows network changes: it keeps the upstream servers current and removes the link while another link or the global settings also claim `~.`, because `systemd-resolved` would query both at once and leak lookups. It also withdraws when DNS over TLS is in use or `/etc/resolv.conf` bypasses `systemd-resolved`. Any exit removes the link (`ExecStopPost` covers a killed supervisor), returning DNS to normal. Links with their own routing domains, such as Tailscale, keep answering for those domains. A udev rule keeps NetworkManager away from `nodus0`. The panel shows the filter as active only if the canary resolves through the system resolver and no such conflict exists. Lists and exceptions are applied with a reload; lists are refreshed every 12 hours by `mintsec-dnsfilter-update.timer`.

## Backup Space Control

`mintsec/restic_repo.py` measures the compressed size with `restic backup --dry-run` before writing. If the backup does not fit the user's limit (or free space minus a reserve), older NodusGuard copies from the same computer are deleted when that should make room; the latest copy and the last complete one are never deleted. Because `restic` cannot predict how much data a new backup shares with a copy about to be deleted, the estimate is repeated after each deletion. Growth is watched during the backup, and data from an interrupted run is pruned. Local repositories do not use restic's cache, so nothing is stored outside the destination.

`restic` reuses data it has already stored without checking that it is still there. `ResticRepository.verify()` therefore runs `restic check` with a random 256 MB sample before each copy to a disk, and a damaged destination stops the backup before anything is written or deleted. Only the conclusions in which `restic` itself reports damage count as such; a full disk, missing permission, or an interrupted check have their own messages. Copies dated more than a day in the future do not use up the slots of the retention rule.

`mintsec/backup_plan.py` defines what goes into a backup: folders, exclusions, file types, name rules, and the recommended and manual modes. The same rules feed both `restic` and the "What takes up space" analysis. Links to folders elsewhere are followed only when the link itself is checked; otherwise they are reported.

Names and pins are stored as `restic` tags, so they survive a reinstall. Pinned copies are never removed by automatic cleanup. Cleanup repacks in steps sized to the free space, so it also works on a nearly full disk. Restores go to a temporary subfolder first and are moved into place only when complete.

## Ransomware Watch

`mintsec/scrambled.py` recognizes a document whose content became random-looking data: the first bytes no longer match its extension, and their entropy is that of encrypted data. It also counts documents that disappeared while a scrambled file with another name showed up.

- **Live** (`document_watch.py`, `services/containment.py`): one thread follows the personal and backed-up folders with `inotify`. Five damaged documents within about two minutes raise an alert. To find the program, the thread looks at the user's processes in `/proc` after each damaged document, then less and less often for up to three seconds, at irregular intervals so as not to fall into step with the attack. The first look only records how much each process has read and written; the next ones inspect the open files of the programs that started since then or that are writing fast enough to be replacing files. A program is identified in one of three ways:
  - **Caught in the act**: it opened, advanced in or closed at least two of the damaged files (matched by inode) around the time they changed, or it started at least three processes that each worked on one of them. If unrelated files showed up as the documents disappeared, it must also have been seen reading the documents, because a program that only receives files, or an encrypted vault, writes new files in the same way. Keeping a document open proves nothing, and neither does adding to a log or receiving an open file from the parent process.
  - **By what it read**: it read at least three documents that were still intact and were then replaced by scrambled data of the same size, it wrote at least as much as they held, and there is some sign that it wrote one of the new files. A backup running just ahead of the attack reads the same documents but writes elsewhere.
  - **By the amount**: it is the only program that wrote exactly what took the place of the documents, for at least three different sizes and with little else written, after reading that much minus a small header, or three quarters of it for Base64. A program that copies or uploads what changed reads at least as much as it writes, and one that receives files in blocks reads ahead by irregular amounts.

  A scrambled file counts as the document itself when it is the same file, renamed or not, or when it carries the name of a document that disappeared from that folder, such as `photo.jpg.enc` or `photo.enc`, and was already complete when that document was deleted. A sync program that replaces documents here, one by one, with copies encrypted on another computer can therefore be identified as well. Any other new file takes the place of a document only if one disappeared from the same folder within three seconds of its arrival, one for one: deleting several documents and then receiving unreadable files is just housekeeping.

  Known backup programs and those that serve a FUSE folder are identified only when they change the documents themselves. If the user chose automatic pausing and the program was identified, it and the processes it started receive `SIGSTOP` through a pidfd. The NodusGuard backup destination is not watched. If the pause cannot be recorded, it is undone. Settings shows whether the watch is running, partial (more folders than the system allows), or could not start.
- **Before each backup** (`RecoveryService._damaged_since_last_copy`): files changed since the last complete copy go through the same test. If five or more documents that exist in that copy are now unreadable (or three, when that is at least half of them), including those replaced by a scrambled file with another name or in another folder, the backup stops before any old copy is deleted, and the user decides.

## Core Commands

```bash
# Build C helpers and Rust agent, then run self-tests, Rust tests, and Python unit tests
make test

# Run full homologation suite H1–H8 (includes QEMU/KVM 6.14 + BIOS/UEFI + Xephyr)
make homologate

# Build hybrid BIOS + UEFI offline rescue ISO
PYTHONPATH=src python3 scripts/build_rescue_iso.py --iso --out dist/mintsec-rescue-live.iso

# Build all 11 modular .deb packages into dist/
make deb
```

See detailed test evidence in [homologation-report.md](homologation-report.md) and [release-manifest.json](release-manifest.json).
