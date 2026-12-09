# PERMISSIONS

## Full Disk Access

MacGuard Pro requests **Full Disk Access (FDA)** via the TCC (Transparency, Consent, and Control) mechanism. When granted by the user in System Settings → Privacy & Security → Files and Folders, the scanner can enumerate all files on the system, compute SHA-256 hashes, and read executable binaries (launchesd, /usr/bin, /bin, /opt, user directories).

The app is **non-sandboxed**. A hardened runtime entitlement is required for distribution (e.g., `macOSHardenedRuntime = YES` in Xcode settings).

## Endpoint Security (stretch goal)

Endpoint Security API is not available on this toolchain build; the app instead uses **FSEvents** (via Process/FSEvents if available) or subprocess-based checks (csrutil, spctl, fdesetup) for SIP, FileVault, Gatekeeper, Firewall, and Auto Updates status.

## macOS Built-in Permissions Used
- `NSWorkspace` (PermissionManager) to query full disk access.
- `Process`/`Pipe` to run `codesign`, `spctl`, `csrutil`, `fdesetup`, `lsof`, `ps`, etc.
