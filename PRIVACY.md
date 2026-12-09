# PRIVACY

## Data Collection & Privacy

MacGuard Pro is designed to be **privacy-respecting** by default:

1. **No cloud uploads** – all scanning, hashing, and reporting happen locally on the device.
2. **No personal data collection** – the app does not request, store, or transmit personally identifiable information (PII) such as user names, email addresses, or device identifiers.
3. **User-granted permissions** – Full Disk Access is granted only after explicit user consent in System Settings → Privacy & Security → Files and Folders.
4. **No telemetry** – no telemetry, crash reporting, or usage analytics are sent from the app.
5. **Local quarantine** – quarantined files are stored in a user-owned directory (`~/Library/Application Support/MacGuardPro/Quarantine`) with permissions set to `600` (owner read/write only).
6. **Data retention** – findings and quarantine records are stored indefinitely unless manually removed by the user via the Settings view.
7. **Encryption at rest** – sensitive metadata (e.g., quarantine paths) are not encrypted; however, the app does not store any secrets (API keys, passwords, tokens) that would require encryption.

## User Controls

- **Allowlist** – Users can add files or directories to an allowlist via Settings → Allowlist, preventing them from being scanned or flagged.
- **Quarantine Management** – Users can restore, delete, or permanently remove quarantined files via the Quarantine view.
- **Settings Export** – Settings (key/value pairs) can be exported/imported via JSON files for backup or migration.

## Data Minimization

- The app does **not** store any system logs, screenshots, or user activity data.
- All file hashes are computed on-the-fly and discarded after report generation.
- No persistent identifiers are generated for the scanner or scanner sessions (except for internal UUIDs used for session persistence).

For detailed privacy policy details, see [LIMITATIONS.md].

EOF

echo done
