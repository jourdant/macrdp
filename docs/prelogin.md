# Pre-login access on macOS 26

This experimental, admin-installed mode lets one operator reach the macOS login
window after the disk is unlocked. Ordinary per-user installations are unchanged.
Keep local access available while testing, including for the first logout.

## Before installing

- Use an Apple silicon Mac on macOS 26 with Command Line Tools installed
  (`otool` and `/usr/bin/python3`). Use a trusted checkout and a trusted, signed
  build that includes the pre-login roles. Prefer a stable signing identity so
  grants survive updates. Signature verification alone doesn't identify a trusted
  publisher. The selected build will run as root.
- Set up and test [ordinary packaged mode](../packaging/README.md) with the
  default `com.clintcan.macrdp` label and the authorized local account's
  Keychain password. Keep the ordinary app for rollback. Stop any separate
  bare-binary server. Don't run `install-launchagent.sh` while the broker is active.
- Use a trusted LAN or VPN. Restrict inbound TCP to trusted peers. Never
  port-forward RDP from the public internet. The broker defaults to **all IPv4
  interfaces** on TCP 3390, independent of the desktop's `config.env`. Specify
  `--bind` to narrow it. A VPN running only in a user's session may be unavailable
  before login.

## Install and test

From the repository root, run the installer in a private terminal. Replace
`alice` and the example IP with the local short name and the Mac's LAN address.

```sh
sudo packaging/install-prelogin.sh install --user alice --bind 192.168.1.20:3390
sudo packaging/install-prelogin.sh status
```

The default source is `/Applications/macrdp.app`. Use `--app PATH` to select a
different build and `--prelogin-user NAME` to change the default
`macrdp-prelogin` name. Save the random pre-login password in a password manager.
It's displayed once. Avoid terminal recording and output redirection.
The installer rejects ad-hoc signatures by default. For a trusted development
build only, pass `--allow-adhoc` on install or upgrade.

Both phases present the same certificate. Supply `--cert PATH --key PATH` together
for a PEM certificate and matching unencrypted private key. Otherwise the installer
keeps the system pair, imports the account's existing `cert.pem` and `key.pem`
from `~/Library/Application Support/macrdp`, or generates a self-signed pair.
Verify the fingerprint out of band before accepting a new identity.

1. In System Settings → Privacy & Security → Screen & System Audio Recording,
   click **+**, press Command-Shift-G and select
   `/Library/Application Support/macrdp/macrdp.app`. Enable Screen Recording.
   Add the same system copy under **Accessibility**.
2. In [Network → Firewall → Options](https://support.apple.com/guide/mac-help/mh11783/mac),
   allow incoming connections for that copy if needed. Check “Block all incoming
   connections” if clients time out. Keep the firewall enabled.
3. Restart the desktop agent from the controller and test from a trusted client.
   Have someone at the Mac choose **Allow** on macOS 26's one-time
   ScreenCaptureKit bypass consent dialog when first prompted. Test logout and
   capture locally before relying on unattended access. The LoginWindow helper
   normally runs only while logged out.
4. At the logged-out Mac, connect using the **pre-login** name and password.
   Type your own macOS credentials into the login window. The broker disconnects
   the session as the console changes. **Reconnect once** to the same endpoint
   with your ordinary desktop credentials. Use separate client profiles to
   avoid saved-password retries. During the first 60 seconds after handover,
   up to three refusals from the same IP count toward the rate limit only.
   A successful login ends this grace period.

### Periodic Screen Recording consent

The first Allow prompt may be followed by a roughly monthly reminder. On
macOS 26.6.2 with SIP enabled, advancing the clock 35 days and rebooting brought
up a `UserNotificationCenter` re-consent alert at LoginWindow. The alert was
outside the SecurityAgent capture filter, so the remote client couldn't see it.
Capture continued and the Name and Password fields still accepted posted input
with the alert open. That single test doesn't guarantee future unattended access.

On unmanaged Macs, check for and reconfirm Screen Recording consent after
desktop login. macrdp deliberately leaves Apple's consent policy in place.
On managed Macs, consult your administrator about Apple's
[Privacy Preferences Policy Control](https://support.apple.com/guide/deployment/dep38df53c2a/web)
and the separate [screen capture alert restriction](https://developer.apple.com/documentation/devicemanagement/restrictions).
Managing the alert doesn't grant capture access.

## What runs

The root broker owns TCP and tracks console identity and authentication failures.
It hands accepted sockets to an unprivileged `_macrdp` protocol worker before
login or to the authorized user's Aqua agent after login. A separate root
LoginWindow agent captures only login UI and posts input. The worker receives
its connection to that agent only after authentication. See the
[security model](../SECURITY.md#pre-login-mode).

There is one authorized account and one active desktop. Switching to another
account closes remote access. Pre-login is bitmap-only with positional key input,
no clipboard, device channels or automatic unlock. LoginWindow does not
synchronize Caps Lock with the client. Use Shift for uppercase letters.

The desktop agent uses the broker socket exclusively. The controller preserves
this when rewriting its plist.
Privileged jobs use `/Library/Application Support/macrdp/prelogin.conf`.
The broker reads the pre-login secret from
`/Library/Application Support/macrdp/cred/prelogin.cred` (root-owned mode 0600
inside a root-only 0700 directory). A new authenticated connection replaces
the previous session. Failed authentication leaves that session running.
Check `/Library/Logs/macrdp/{broker,prelogin-helper}.err.log` for startup failures.

## Maintenance and rollback

```sh
sudo packaging/install-prelogin.sh rotate-credential
sudo packaging/install-prelogin.sh revoke-credential
sudo packaging/install-prelogin.sh renew-cert
sudo packaging/install-prelogin.sh upgrade --app /Applications/macrdp.app
sudo packaging/install-prelogin.sh disable
sudo packaging/install-prelogin.sh uninstall --purge-user
```

These are independent operations. Rotation prints a new
secret once. Revocation removes the secret and stops pre-login authentication
until you rotate or reinstall. Both signal the broker to close pre-login
connections and leave desktop sessions running. Overwriting a file
cannot guarantee erasure from APFS snapshots or backups.

`renew-cert` replaces the TLS key and certificate with a new self-signed X.509
v3 pair, restarts the jobs and prints the SHA-256 fingerprint. It disconnects
active clients. Verify the new fingerprint before reconnecting.

Upgrade migrates the legacy credential into the private directory. It checks
the new signature against the installed app's designated requirement. Use
`--force-identity` only after independently verifying a change of signer.
The installer swaps the system bundle, restarts the jobs and rolls back
on startup failure. Replacing only the copy in Applications leaves the system
build untouched. Recheck permissions if signing identity changes.

Disable removes both system jobs and the socket, moves the config to
`prelogin.conf.disabled` and restores the ordinary user agent from
`com.clintcan.macrdp.plist.pre-prelogin.bak`. The ordinary agent resumes its
own bind settings. If no agent existed before installation, disable removes
the broker agent instead. A failed restoration stops uninstall so you can
resolve the issue and retry before removing the system copy.

Run `install --user alice` again to reuse the saved settings and TLS identity
with a fresh password. Uninstall also removes the system app,
configuration, credentials, TLS pair and system logs. Include `--purge-user` to
delete the worker account and group. The ordinary user's files and Keychain stay.

## FileVault

macrdp cannot run in FileVault preboot. On Apple silicon with macOS 26, enable
Remote Login in advance and ensure networking is available at preboot for
[FileVault unlock over SSH](https://support.apple.com/guide/security/sec8447f5049/web).
After restart, connect with `ssh alice@host` using a FileVault-enabled account
and follow the unlock prompt. In the macOS 26.6.2 probe, unlocking booted to
LoginWindow without creating an Aqua session. Keep SSH on a trusted network too.

For a planned restart, check `sudo fdesetup supportsauthrestart`. Where supported,
`sudo fdesetup authrestart` authenticates locally and **restarts the Mac** with
a one-time unlock. This temporarily reduces FileVault protection. See
`man fdesetup` before using it. It won't cover a later power failure.
