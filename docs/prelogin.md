# Pre-login access on macOS 26+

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
  port-forward RDP from the public internet. A per-user VPN may be unavailable
  before login.
- Choose the listener for **both** login and desktop access. On first install,
  omitting `--bind` inherits the account's valid `BIND` from
  `~/Library/Application Support/macrdp/config.env`. If missing or invalid,
  the installer uses **`127.0.0.1:3390`** (loopback only). Check the printed
  address. An inherited wildcard exposes all interfaces. Use `--bind IP:PORT`
  or `--bind '[IPv6]:PORT'` to override it. Later desktop settings changes
  leave the broker's address unchanged.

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

On install and upgrade, check the staged app's printed signing authorities,
TeamIdentifier and CDHash against a trusted source. Pass `--team-id ID` on
each command to require a specific Apple signing team. By default the installer
requires a non-ad-hoc signature and hardened runtime. It rejects entitlements
that allow debugging, disable library validation or enable DYLD environment
variables. **Only for a trusted test build**, `--allow-adhoc` relaxes those
checks. Signature integrity and any requested team pin still apply.

Both phases present the same certificate. The installer keeps the existing
system pair or generates a new self-signed X.509 v3 certificate and private key
in a root-only directory. It never automatically imports the desktop user's
key. To import a PEM certificate and matching unencrypted key explicitly, pass
`--cert PATH --key PATH` together. Each must be a regular file of at most
1 MiB. Symlinks are rejected. Verify the fingerprint out of band before
accepting a new identity. Read about the [shared TLS key risk](../SECURITY.md#pre-login-mode)
before using a key shared with any other service.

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

The installer adds **two root jobs**. One persistent LaunchDaemon runs the
broker, which owns TCP, tracks the console and emits `macrdp::audit` events.
One LoginWindow LaunchAgent runs the helper, which captures only login UI and
posts input. The broker hands accepted sockets to a sandboxed `_macrdp` worker
before login or to the authorized user's Aqua agent after login. Only after
authentication does the worker receive a connection to the helper. See the
[security model](../SECURITY.md#pre-login-mode).

There is one authorized account and one active desktop. Switching to another
account closes remote access. Pre-login is bitmap-only with positional key input,
no clipboard, device channels or automatic unlock. LoginWindow does not
synchronize Caps Lock with the client. Use Shift for uppercase letters.

The desktop agent uses the broker socket exclusively. The controller preserves
this when rewriting its plist.

The broker reads `/Library/Application Support/macrdp/prelogin.conf`. It accepts
`AUTHORIZED_USER`, `AUTHORIZED_UID`, `AUTHORIZED_UUID`, the required `BIND`,
`PRELOGIN_USER`, `WORKER_UID`, `WORKER_GID` and supported optional `GUARD_*`
settings. The worker account and paths are hard-coded. The broker rejects
`TLS_CERT`, `TLS_KEY`, `PRELOGIN_CRED_FILE`, `WORKER_USER` and `LOG_DIR` here.

- The system directory contains `tls/cert.pem`, `tls/key.pem` and
  `cred/prelogin.cred`. The root-owned secret has mode 0600 in a 0700 directory.
- Check `/Library/Logs/macrdp/{broker,prelogin-helper}.err.log` for failures.

A new authenticated connection replaces the previous session. Failed
authentication leaves that session running.

## Maintenance and rollback

Use only `packaging/install-prelogin.sh` for status, rotation and revocation.
The server's former credential-management flag has been removed.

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

Upgrade migrates the legacy credential into the private directory, removes
obsolete path and worker settings, and updates the helper job. A legacy config
without `BIND` gets `127.0.0.1:3390` on upgrade. The installer checks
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

Run `install --user alice` again to reuse the saved bind address and TLS identity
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
