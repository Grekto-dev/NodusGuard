# Changelog

All notable changes to **NodusGuard** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.5.3] - 2026-12-28

### Added
- **The tray icon tooltip tells what NodusGuard is doing**, also while the window is minimized or closed: a scan and its percentage, virus definition updates, backups, the countdown to suspend or shut down, and other tasks.

### Fixed
- **"View unverified items" did nothing.** The list now opens below the button and is brought into view.
- With more than 200 unverified items, the number shown no longer counts the summary of the remaining ones as a single item.

## [0.5.2] - 2026-12-27

### Changed
- **The ransomware watch identifies the responsible program in more cases.** It can now also recognize a program that reads each document whole and replaces it with a scrambled file, one that changes a single file every few seconds, and a script that starts other programs for each file. Before, these mostly only raised an alert, even with automatic pausing chosen. An attack that finishes in under a second may still only raise an alert.
- **The search for the program is much lighter.** One suspicious document used to take about a second of processor time; it now takes less than a tenth of that. The first look is also quicker on a PC with many open programs, which leaves less time for files to change before the pause. Extracting thousands of unreadable files no longer keeps the processor busy.
- Encrypting your own documents in a loop and deleting the originals, for example with `gpg`, looks exactly like an attack and is now more likely to be paused. Resume the application to let it finish.

### Fixed
- Several cases in which a program that only happened to deal with the same documents was paused in place of, or along with, the one damaging them: programs that keep documents open for writing, add lines to log files, or receive files into a folder while something else deletes documents from it, such as `rsync` and `wget`.
- Cleaning a folder and writing its documents again right away, as website generators do, no longer raises an alert or pauses the generator. Neither does renaming a folder that holds documents and unreadable files.
- Debian packages, web fonts, files locked by `git-crypt`, less common compressed formats such as `lzip`, and the later volumes of a split archive are no longer mistaken for scrambled data. Deleting several documents and then downloading a few packages could raise a false alert.
- A document that is renamed more than once before being scrambled, or renamed and then erased once a scrambled copy exists, is no longer missed.
- An alert with up to 200 documents no longer counts the same one twice.
- An alert with no program identified is no longer recorded as certain about who caused it.
- A momentary lack of system resources during the search no longer stops the watch for up to a minute.
- The watch no longer keeps growing in memory while many files are created, renamed and deleted.

## [0.5.1] - 2026-12-26

### Added
- **The backup destination is checked before each copy**: if a file there is missing or damaged, the backup stops before writing or deleting anything and tells you what to do. Before, a copy made on a failing disk could end without errors and not be fully recoverable. The structure is always checked, and up to 256 MB of random content is read again. Remote destinations are only checked when you test them.
- The ransomware watch can now pause a program that writes the scrambled files to another folder, if it was also seen reading the originals. A program that reads each file whole and closes it before writing is still only reported.

### Security
- A file with other names on the disk (hard links) no longer has the permissions of those names changed when it goes to quarantine, and you are told that they exist.
- Restoring from quarantine is refused if a folder in the original path has been replaced by a link. You can choose another destination.
- **A block list can no longer take down all sites under a country domain** such as `com.br` or `co.uk`, or block the name NodusGuard uses to test its own filter. Incomplete downloads are refused, because a domain cut in half would block a different site.
- The administrator services only accept the exact type of each option, and new "local network" rules no longer accept ranges that cover much of the internet.

### Fixed
- Copies dated in the future, made while the clock was wrong, no longer take the place of the real ones when old copies are cleaned up.
- The backup destination is no longer followed by the ransomware watch, which could mistake a backup for an attack.
- A recovery that does not fit no longer leaves the disk full.
- One block list with an invalid response no longer stops the others from being updated.
- When restoring from quarantine fails, the reason is now shown.
- Backup errors show the cause instead of internal details.

## [0.5.0] - 2026-12-26

### Added
- **Ransomware watch**: while NodusGuard is open, it follows your personal and backed-up folders and warns you when several documents turn into unreadable data in a row. If you choose **Pause the program and alert** in Settings, the program is paused when NodusGuard can identify it, and you decide whether to resume or close it. This is a safety net, not a guarantee: some files change before it reacts, and a very fast or slow attack can get through. Keep a copy on a disk that stays disconnected.
- **Backups protect your good copies**: if several documents became unreadable since the last copy, the backup stops before copying anything or deleting older copies, and asks you what to do. Renaming the files or moving them to another folder does not get around this.

### Changed
- **Lighter in the background**: NodusGuard no longer loads Python add-ons from your user folder, which could more than double its memory use and was also a security risk. The Home animation now rests after a few seconds, automatic scans use a single ClamAV process, and long tasks give way to whatever you are doing.

### Security
- **Archives that ClamAV could not fully read were reported as clean**: password-protected, deeply nested, very large, or unusual ZIP files are now listed as not verified.
- **A disk removed during a scan was reported as clean**: the scan is now marked as incomplete.
- Quarantine only takes the exact file that was detected. Before, another file could be moved if a folder in its path had been replaced by a link. If the move cannot be recorded, the file goes back to its place.
- A small package of files with very long names could make NodusGuard's own data too large to be read, which stopped automatic tasks until a file was deleted by hand.

### Fixed
- **The automatic pause offered during setup never worked**: nothing in the app triggered it. It has been replaced by the ransomware watch above. If you had chosen it, your choice still applies.
- An error in a single item during a restore, such as a link that the destination disk does not support, no longer discards everything else that was recovered. The recovered files are kept in a separate folder, and the error is shown.
- NodusGuard starts normally when its history or settings data is damaged. The unreadable file is kept with the `.ilegivel` suffix, and quarantined files return to the list.
- Thousands of detections no longer freeze the window. Scan results show the first 50 and how many more there are.
- Downloads in folders with more than 500 subfolders are now watched, up to 5,000. A notice appears if there are more.
- The session agent no longer ignores every pending alert when a file name is not valid UTF-8.

## [0.4.1] - 2026-12-25

### Added
- **Recommended and Manual Backup Modes** (Recovery → Customize backups). Recommended covers documents, desktop, and pictures, with a space limit suited to your files and disk. Changing any option switches to Manual, and your manual choices are kept if you go back and forth.
- **Choose exactly what to copy**:
  - A tree of folders and files with check boxes and folder sizes, including other disks.
  - Quick selection for documents, pictures, videos, SSH and GPG keys, email, browser profiles, and program settings.
  - Leave items out by file type, name, size, or hidden status, and choose whether to include other disks.
  - **What takes up space** lists the largest folders, files, and types, and lets you leave them out from there.
- **More control over space**: any limit, free space to keep on the disk, custom numbers of daily, weekly, monthly, and yearly copies, compression level, and whether to delete old copies or stop when space runs out.
- **Saved copies**: open a copy and recover only the items you want, name or pin copies, see how much space each one uses alone, delete several at once, clean up by the current rule, and reclaim unused space. The space to be freed is shown before you confirm.
- Automatic backups can wait until the laptop is plugged in.

### Changed
- Restored files are moved into place only when complete. Cancelling a restore changes nothing in the chosen folder.
- Recovery now fails with a list of missing items instead of reporting success when something did not come back.

### Fixed
- **Cleanup could fail on a nearly full disk and leave no way to free space.** It now works in steps that fit the available space.
- Changing the destination during a backup could make the new destination unusable.
- A disk mounted inside a chosen folder could disappear without the copy being marked as incomplete.
- A wrong password when listing copies is now recognized, and an outdated saved password is asked for again.
- Server passwords could appear in history when the user name was an email address.
- A new copy could be deleted right away if older ones had dates in the future.
- Files with names that are not valid UTF-8 can now be recovered individually.
- Several backup messages were still in Portuguese when the app was in English.

## [0.4.0] - 2026-12-25

### Added
- **Backup Space Control** (Recovery → My files):
  - **Calculate space** shows how much the next backup would add, already compressed and deduplicated, before anything is written.
  - A space limit (20 GiB by default), checked before and during each backup. If the new copy would not fit, older copies made by this computer are deleted, oldest first; the latest copy and the last complete one are always kept, and copies from other computers or programs are never touched. If it still does not fit, nothing is written.
  - Choose folders, how many old copies to keep, and the largest file size to include. Folders that programs recreate, such as caches and `node_modules`, are skipped by default.
  - **Manage copies** lists saved copies to restore or delete, showing how much space was freed.
  - Missing folders, such as those on a disconnected disk, are reported, and the copy is marked as incomplete.
  - Backups can be cancelled, and the space used by an interrupted backup is given back.
  - A warning appears when the destination is on the same disk as the original files.
- **Automatic Backups**: run on the chosen schedule while NodusGuard is open and the destination is connected. The password is kept in the system keyring.
- **Download Protection**: files arriving in the Downloads folder are checked once the download finishes.
- **New Version Alerts**: checks GitHub once a day. Nothing is downloaded or installed automatically.
- **On-Screen Threat Alerts** with a direct link to review them. Reviewing a detection made in the background now offers quarantine.
- **Parallel Scanning**: large scans use up to 4 ClamAV processes, limited to half of the CPU and memory. On a 12-core PC, a first quick scan of about 25,000 files dropped from 38 to 11 minutes. Automatic scans run at low priority.

### Fixed
- **Safe Browsing did not block anything**: rules were generated for three placeholder domains and never loaded. It is now a real system-wide DNS filter using the HaGeZi and NoCoin lists, refreshed twice a day, with per-site exceptions. It is shown as active only when a live check confirms that lookups go through it. The NetworkManager file left by earlier versions, which changed DNS handling without filtering, is removed on upgrade.
  - When a VPN takes over all DNS, the filter steps aside, so lookups do not leak from the VPN to the local network, and returns when the VPN disconnects. The panel explains the pause. It also refuses to replace DNS over TLS.
- **Quick scans skipped the Desktop** on systems where its folder has a localized or custom name. Personal folders now follow the desktop's own settings.
- **Schedules never ran**: timers were written but not enabled in systemd.
- **Files that were never read were counted as clean**: files over 100 MB, and files more than 15 folders deep in Home, full system, and custom scans. Files up to 2,000 MB are now read at any depth, and larger ones are reported as unverified.
- **Threats in files with unusual names could be lost**: names with line breaks or non-UTF-8 characters now keep their real path from detection to quarantine.
- Quarantining one of several infected files with the same name no longer closes the alert for the others.
- Alerts raised at the same time by the app and by a schedule no longer overwrite each other.
- Scan exclusions no longer also skip items whose path merely starts with or contains the excluded one.
- Turning the antivirus off and on again keeps its schedules.
- **Ask when connecting USB drives** and **Group repeated alerts** were saved but had no effect.
- **Verify backup integrity** no longer restores the whole backup to `/tmp`; it checks the repository and restores a small random sample.
- Restoring files no longer freezes the window.

### Removed
- **Separate maintenance password on remote destinations**: the option never had any effect. Use an append-only destination instead.

## [0.3.0] - 2026-12-25

### Added
- **Incremental Quick Scans**:
  - Quick scans now read only files that are new, changed, or due for a recheck, instead of rereading Downloads, Desktop, and Documents in full every time. A file counts as unchanged only when its inode, size, modification time, and kernel-maintained change time (`ctime`) all match a previous clean result.
  - When new virus definitions arrive, files changed in the last 3 days are rechecked immediately and all others in rotation, within about a week with daily scans.
  - Only files ClamAV explicitly reported as clean are remembered. Detections, unreadable files, files modified during the scan, ambiguous file names, and files on filesystems without a trustworthy `ctime` (FAT, NTFS, network shares) are always read again. Changing scan limits or upgrading ClamAV discards the cache.
  - Progress is saved in batches of 5,000 files, so an interrupted quick scan does not start over.
  - Home, full system, and custom folder scans never use the cache and still read everything.

### Fixed
- **Automatic Virus Database Updates**: the **Automatic database updates** switch was saved but never acted on, so definitions were only refreshed by hand. NodusGuard now checks for new signatures every 12 hours while it is running, retries failures every 3 hours, updates before a due scan, and stands aside when the system `clamav-freshclam` service is active.
  - Uses a dedicated Polkit action (`org.mintsecurity.antimalware.auto-update-db`) that needs no password in the active local session, takes no parameters, and is rate-limited by the root service. Manual updates still require administrator authorization.
- **Background Scan Records**: automatic scans now log their result, appear as automatic in Activity, and are attributed to NodusGuard rather than to the user.
- **Files Missed After a Paused Scan**: ClamAV stops reading a file after 120 seconds of wall-clock time and still reports it as clean. Pausing the scan or suspending the PC could trigger this. The limit is now 30 minutes, and a file that reaches it is reported as unverified in every scan type.
- Files ClamAV could not process because of an internal error, such as a full temporary disk, are now reported as unverified.
- A scan finishing after a database update no longer overwrites the update timestamp.
- Successful database updates no longer show harmless FreshClam warnings as if they were errors in **Settings → Logs**.
- Folders that cannot be opened during a quick scan are now reported as unverified instead of being skipped silently.
- Translated scan results that still appeared in Portuguese in the English history.

## [0.2.6] - 2026-11-28

### Fixed
- **Virus Database Update Resolution & Freshness Detection**:
  - Fixed silent `ValueError` (4-tuple unpack mismatch) when clicking single-recommendation action buttons such as **Update now** on the Home dashboard (`HomePage._on_apply_single_rec`), and routed `update_db` recommendations directly through `MainWindow.trigger_db_update` with proper button sensitivity and cache invalidation.
  - Updated `AntimalwareService.signature_status()` to combine on-disk `.cvd`/`.cld` timestamps with validated `last_signature_update_at` and `freshclam.dat` check timestamps (bounded against future clock skew), so a clean `freshclam` run reporting *"database is up-to-date"* without touching `daily.cld`'s `mtime` immediately clears `db_outdated` warnings.
  - Verified database file availability after `freshclam` exits cleanly in `AntimalwareService.update_signatures()`.
- **Global UI & D-Bus Responsiveness**:
  - Switched live `DbusModuleClient.call_dbus()` calls to isolated private `dbus.SystemBus(private=True)` connections with `dbus.mainloop.glib.threads_init()` to eliminate cross-thread GLib/D-Bus contention and multi-second UI stalls.
  - Migrated `MainWindow.trigger_db_update()`, `RecoveryPage` backup/test-restore/USB-write actions, and `ModuleDetailPage` network discovery to non-blocking `run_ui_task()` execution with global progress feedback and localized diagnostics (`win.activity_backup`, `win.activity_test_restore`, `win.activity_usb_write`, `win.activity_net_discover`).

## [0.2.5] - 2026-11-25

### Fixed
- **Full Bilingual Language Consistency (`en` / `pt_BR`)**:
  - Made date/time and binary size formatters (`format_local_datetime`, `format_confirmed_at`, `format_bytes`) language-aware and wired UI helpers (`format_ui_datetime`, `format_ui_bytes`) across Home, Scans, Quarantine, Recovery, Activity, Notifications, and Module Detail pages.
  - Added localized descriptions and engine names (`manifest.<id>.desc`, `manifest.<id>.engine`) plus bidirectional text/log translation (`localize_text`, `localize_log_entry`) covering package origins, backend evidence/mode strings, essential firewall rule previews, OpenSnitch choice labels, X11/Bank Mode notices, history actions/reasons, and Settings → Logs entries.
  - Added automated Xephyr zero-leak regression tests (`tests/test_language_isolation.py`) ensuring zero Portuguese text leaks when running in English and clean live switching.

## [0.2.4] - 2026-11-25

### Added
- **Non-Intrusive Global Progress & Activity Indicator**:
  - Added a subtle collapsible progress bar (`activity_bar`) in the main window that shows live background operations and deterministic progress percentages (`Checking protections…`, module switches, database updates, package installs, firewall edits, batch recommendation apply) and hides completely with zero idle timers once finished.
  - Added static loading progress indicators in Protections and Module Detail placeholders.
- **Application Logs Tab (`Settings → Logs`)**:
  - Added persistent symlink-safe operational logging (`AppLogStore` under `XDG_STATE_HOME/app.log.jsonl`) recording checks, scans, protection changes, and error diagnostics, with level filtering (`Info`, `Warnings`, `Errors`), keyword search, refresh, and confirmation-guarded **Clear logs…** action.
- **Detailed & Actionable Error Diagnostics**:
  - Added structured error classification (`build_error_report` + `show_error_dialog`) explaining probable causes, recommended fixes, expandable technical details, and a direct **Open Logs** shortcut for Polkit denials, root/daemon issues, D-Bus errors, timeouts, FreshClam lock/DNS failures, missing binaries, and firewall rule rejections.

## [0.2.3] - 2026-11-25

### Added
- **Configurable System Title Bar (`use_system_titlebar`)**:
  - Added a **Use system title bar** checkbox in **Settings → General**, defaulting to `true` (native system SSD window frame).
  - Unchecking switches live between native window borders (SSD) and NodusGuard's flat integrated `Gtk.HeaderBar` (CSD) while preserving window visibility, size, position, maximize state, and dark/light/high-contrast theme consistency.

## [0.2.2] - 2026-11-25

### Added
- **Firewall App Exceptions (`Allow apps` tab)**:
  - Added curated presets for popular companion and LAN tools — including **KDE Connect** (`1714:1764` TCP/UDP) and **AudioRelay** (`59100/tcp`, `59200/udp`), plus Warpinator, LocalSend, Tailscale, Syncthing, Steam Remote Play, Sunshine/Moonlight, Samba, Spotify Connect, SSH, and CUPS — with local-subnet LAN scoping (`192.168.0.0/16`, `10.0.0.0/8`, etc.).
  - Added live non-loopback network listener discovery (`ss`), safe `/etc/ufw/applications.d` UFW profile listing & allow controls, custom app/port/protocol/direction form, automatic LAN app allowance on firewall activation, and Polkit-guarded D-Bus methods (`AllowAppPreset`, `RevokeAppPreset`, `AllowCustomPorts`, `AllowUfwProfile`).
- **One-Click Automatic Protection Recommendations**:
  - Upgraded **Home** recommendations with **Apply all automatically** (`apply_recommendation` / `apply_all_recommendations`) to enable protections, update signatures, schedule automatic quick scans, and allow detected LAN companion apps in one click.

## [0.2.1] - 2026-11-22

### Added
- **Pause & Resume Security Scans**:
  - Added a **Pause scan / Resume scan** control during active ClamAV scans, using process-group `SIGSTOP`/`SIGCONT` signaling and excluding paused intervals from ETA calculations.
- **Immediate & Default Post-Scan Power Action**:
  - Added a **When scan finishes** selector (`Do nothing`, `Suspend PC`, `Shut down PC`) on the Scans page that applies immediately even to scans already in progress, with a cancellable countdown via `org.freedesktop.login1` (and `systemctl` fallback).
  - Added **Default action after scan** (`default_scan_post_action`, defaulting to `none`) in **Settings → Alerts & Protection**.

### Fixed
- **Polkit & Root Elevation Routing**:
  - Routed privileged Firewall (`enable`, `disable`, `revoke_rule`), Safe Browsing (`enable`, `disable`), and ClamAV (`FreshClam` database updates) mutations through the root D-Bus services (`mint-security-daemon`) instead of invoking root-only binaries from the unprivileged UI process.
  - Isolated root daemon persistence under `STATE_DIRECTORY` (`/var/lib/mint-security-suite`), mapped `AuthorizationError` cleanly to `org.freedesktop.DBus.Error.AccessDenied`, and granted required systemd capabilities (`CAP_NET_ADMIN`, `CAP_NET_RAW`, `CAP_DAC_OVERRIDE`, `CAP_SETUID`, `CAP_SETGID`) without relaxing `ProtectSystem=strict` or Polkit boundaries.
  - Stopped active on-demand `mintsec-*.service` units during core `.deb` upgrades so updated daemon code and systemd units take effect immediately.

## [0.2.0] - 2026-11-22

### Added
- **Home Protection Hero Animation & Recommendations**:
  - Added an ultra-light vector Cairo hero animation (`ProtectionStatusCanvas`) switching smoothly between emerald green (healthy) and alert red (issues/paused), with cached radial glow surfaces and automatic pause when off-page, minimized, hidden, or in high contrast.
  - Added Last Scan & Virus Database status chips, quick **Update DB** button, and actionable protection recommendations with **Ignore** and **Restore ignored** controls.
- **System Tray Icon & Pause Protection Popup**:
  - Added status-reactive tray icons (`ok`, `alert`, `paused`) via `XApp.StatusIcon` (with `AyatanaAppIndicator3` fallback), where left-clicking always opens the **Home** page and right-clicking opens the full tray menu (`NodusGuard`, `Pause Protection…`, conditional `Resume Protection`, `Settings`, `Enable Do Not Disturb`, `Game Mode`, `About`, `Quit`).
  - Added `PauseProtectionDialog` offering timed pauses (`1 minute`, `3 minutes`, `5 minutes`, `15 minutes`, `30 minutes`, `1 hour`, `3 hours`, `5 hours`), **Pause until application restart**, and **Pause**.
- **Full System Scan, Live % & ETA Progress, Quarantine & Notifications**:
  - Added **Full system scan** (`scope="system"`, excluding virtual mounts) alongside live scan progress bars, `%` counters, and smoothed ETA across all scans.
  - Added dedicated **Quarantine** and **Notifications** pages, moving the notification bell counter to the left of **Settings** at the bottom of the sidebar.
- **Autostart & Periodic Automation Defaults**:
  - Enabled autostart (`--minimized` via XDG `.desktop`) and daily automatic quick scans + DB updates by default, configurable in **Settings**.

### Security & Performance
- Hardened JSON state/config readers against symlinks (including broken symlinks), oversized payloads, and corrupted files.
- Enforced thread-safe locking (`RLock`), config field sanitization, symlink rejection in XDG autostart management, capped error lists on system scans, companion `.service` units honoring pause/Game Mode schedules, and notification popup suppression in Rust session agent during DND/Game Mode/Pause (while keeping critical `paused_app` alerts active).
- Added granular sub-signatures on Home, lazy hidden-page rendering, pixbuf cache trimming + GC on minimize-to-tray, non-allocating `PendingStore.count_open()`, and mtime/WAL-aware caching in `HistoryStore`.

## [0.1.0] - 2026-11-21

### Added
- **Unified GTK 3 Control Panel (`NodusGuard`)**:
  - Clean flat-design interface with server-side window decorations, light/dark/high-contrast theme adaptation, and zero idle repaints.
  - Interactive language switcher supporting **English** (default) and **Brazilian Portuguese (`pt_BR`)** live without restarting.
  - **Settings → About** page displaying version (`0.1.0`), official app icon, and open-source project credits.
  - Multi-size RGBA application icon (`48×48`, `64×64`, `128×128`, `256×256`) registered globally and packaged into `hicolor`.
  - Custom flat-design illustrations created with ComfyUI and Qwen Image 2.1.
- **Modular Protection Architecture (7 Modules)**:
  - **Antivirus**: unprivileged ClamAV on-demand & scheduled scans, FreshClam updates, and confirmed quarantine with collision handling.
  - **Network Shield (Firewall)**: UFW incoming firewall with essential rule preservation + OpenSnitch per-application outbound contract and APT SHA-256 post-update trust verification.
  - **File Backups & Recovery**: encrypted `restic` backups, Timeshift system snapshots, out-of-`$HOME` incident preservation folder, and Nemo/Caja/Thunar file-manager integrations.
  - **Wi-Fi Network**: NetworkManager device inventory with a `CAP_NET_RAW` ARP/DHCP helper (`mintsec-netmon`) and client-isolation safeguards.
  - **Safe Browsing**: local DNS filtering via `dnsmasq` with local exceptions, DoH conflict detection, and split-VPN domain preservation.
  - **Protected Browser & Isolation**: AppArmor status inspection, Bubblewrap isolated browser sessions, and experimental nested Bank Mode (`mint-security-bank-mode`).
  - **Emergency USB Rescue**: GPG-verified rescue ISO builder (BIOS + UEFI) and exclusive `UDisks2` block-device imaging with identity re-verification.
- **Native Rust Session Agent (`mint-security-agent`)**: `StatusNotifierItem` tray integration, grouped D-Bus notifications, and on-demand GTK confirmation dialogs.
- **Hardened C11 System Helpers**: `mintsec-netmon` and `mintsec-containment` (`FAN_OPEN_EXEC_PERM`, `inotify` canary monitor, `cgroup v2` freezer, `sd_notify` watchdog).
- **Modular Debian Packaging**: 11 `.deb` packages (`core`, 7 protection modules, and 3 file-manager integrations) plus automated GitHub CI & Release workflows.
