MacGuard Pro — Install (no Gatekeeper warnings)

RECOMMENDED — run this in Terminal (one line, no prompts):
    bash install.sh
(run it from this mounted disk image folder — it copies MacGuardPro.app to
/Applications, removes the download quarantine flag, and opens the app.
After this, MacGuard Pro opens normally forever, with no warnings.)

ALTERNATIVE — drag & drop, then one Terminal command:
    1. Drag MacGuardPro.app onto the Applications folder shortcut here.
    2. In Terminal run:
       xattr -dr com.apple.quarantine /Applications/MacGuardPro.app
    3. Open MacGuard Pro from your Applications folder.

Why is this needed? This build is ad-hoc signed (not Apple-notarized yet):
macOS flags any browser-downloaded, non-notarized app with a
"could not verify ... free of malware" message. The steps above clear that
download flag locally — the app itself is unchanged and fully functional.

Requires macOS 14+. For complete scans grant Full Disk Access:
System Settings > Privacy & Security > Full Disk Access (see the
Permissions tab inside the app).

Project & releases: https://github.com/murshed/MacGuardPro