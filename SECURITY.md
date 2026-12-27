# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in **NodusGuard**, please **do not open a public issue** with exploit details.

Instead, report it privately via GitHub Security Advisories:
- Go to the repository's **Security → Advisories → Report a vulnerability** page on GitHub (`https://github.com/Grekto-dev/NodusGuard/security/advisories/new`).

Please include:
- A clear description of the vulnerability and affected component (UI, Python core services, Polkit policy, D-Bus services, Rust session agent, or C11 helpers).
- Reproduction steps or a minimal proof of concept.
- Potential impact and any suggested mitigation.

## Security Design Guarantees

NodusGuard enforces several structural safeguards:
- **Strict Polkit Authorization**: Destructive actions (such as overwriting files during incident recovery or erasing removable media) require non-cached administrator authorization (`auth_admin`, no retention).
- **Minimal Privilege Boundaries**: File scanning (`clamscan`), the GTK 3 desktop panel, and the Rust session agent run unprivileged. Native C11 helpers are compiled with `-fstack-protector-strong`, `-D_FORTIFY_SOURCE=2`, `-fPIE`, and `-Wl,-z,relro,-z,now`.
- **Password-Free Signature Updates Only**: The single Polkit action that needs no password beyond read-only status queries is `org.mintsecurity.antimalware.auto-update-db`. It is limited to the active local session, accepts no parameters, runs only the system's configured `freshclam`, and is rate-limited by the root service.
- **Conservative Scan Cache**: Quick scans skip a file only when inode, size, `mtime`, and `ctime` match a previous explicit clean result. The cache belongs to the user account, so code already running as that user could tamper with it; full, system, and custom scans never consult it.
- **DNS Filter Fails Open**: The Safe Browsing filter listens only on a loopback address. Block lists are accepted only as strictly validated domain names, never as configuration, and lists that are incomplete, too large, or shrink abruptly are rejected. Rules that would block a whole country's domains (such as `com.br`) are ignored. If the filter stops, its virtual link is removed and system DNS returns to normal. While a VPN handles all DNS, the filter withdraws within about a second; lookups made in that instant may still reach the local network. It is a safety net, not a guarantee: browsers using their own encrypted DNS bypass it, and NodusGuard warns when it detects that.
- **Backup Passwords Stay in the Keyring**: The backup password is kept only in the desktop keyring, and only if automatic backups are turned on. While the list of saved copies is in use, it is also held in memory until NodusGuard closes or the destination changes. It is passed to `restic` through the environment, never on the command line, and passwords in destination addresses are masked in history and messages. A lost password cannot be recovered.
- **Outbound Connections**: NodusGuard contacts the ClamAV mirrors for definitions, GitHub once a day to look for a new version (can be turned off), and GitHub twice a day for block lists while Safe Browsing is on. No usage data is sent.
- **Safe Recovery & Deactivation**: Disabling any module preserves existing user backups, quarantine archives, and firewall rules created outside NodusGuard.
- **Resilient Input Validation**: Symlink traversal checks, path-chain root-ownership verification, strict package-name/domain regex validation, and hardware identity (`Serial`/`WWN`/capacity) re-checks before block writes.
- **Ransomware Watch Pauses Programs Only by Choice**: A program is paused automatically only if the user selected it. The watch runs as the user, without elevated privileges, and never pauses desktop components. It is a safety net, not a guarantee: some files change before it reacts (in our virtual machine tests of version 0.5.1, very fast attacks changed between 108 and 155 of 206 files before the pause, and one that replaced each file with a renamed copy changed all of them without being paused), it works only while NodusGuard is running, and it can miss or fail to identify programs that encrypt very fast or very slowly, read each file whole before writing to another folder, change only part of a file, or run as another user. Malware running as the same user can also stop NodusGuard, change its settings to alert only, or delete backups that your account can delete; nothing that runs with your own permissions can prevent this. Keep a copy on a disk that stays disconnected.

## Supported Versions

| Version | Supported |
|---|---|
| `0.5.x` | Yes |
| `< 0.5.0` | End-of-life (upgrade to the latest release) |
