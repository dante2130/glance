

## Peer verification

The PAM client validates the connected socket peer's process signature against Glance's bundle identifier and signing team before it accepts an `ALLOW` reply. The app also accepts PAM requests only from a root-owned client. If either check fails, PAM falls through to Touch ID or the password.

Face matching still uses a 2D webcam. Glance does not reliably defeat a video replay, so this remains a convenience option and is weaker than Touch ID.
