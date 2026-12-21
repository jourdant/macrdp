#!/bin/bash
# Opt-in system installation. Run only from a trusted checkout with a trusted
# signed build. See docs/prelogin.md. Requires macOS 26 and Command Line Tools.
set -euo pipefail
set +x
umask 077
export PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C
unset CDPATH DEVELOPER_DIR SDKROOT OPENSSL_CONF

pkg=$(cd "$(dirname "$0")" && pwd)
base="/Library/Application Support/macrdp"
app="$base/macrdp.app"
bin="$app/Contents/MacOS/macrdp"
conf="$base/prelogin.conf"
cred="$base/cred/prelogin.cred"
legacy="$base/prelogin.cred"
socket="$base/run/broker.sock"
logs=/Library/Logs/macrdp
label=com.clintcan.macrdp
broker="$label.broker"
helper="$label.prelogin-helper"
daemon="/Library/LaunchDaemons/$broker.plist"
agent="/Library/LaunchAgents/$helper.plist"

die() { echo "install-prelogin: $*" >&2; exit 1; }
usage() {
    cat >&2 <<EOF
Usage: sudo $0 install --user NAME [--bind IP:PORT] [--app PATH] [--cert PATH --key PATH] [--prelogin-user NAME] [--team-id ID] [--allow-adhoc]
       --bind defaults to the desktop config.env BIND or 127.0.0.1:3390 (reinstall keeps saved BIND).
       sudo $0 status | rotate-credential | revoke-credential | renew-cert | disable
       sudo $0 upgrade [--app PATH] [--team-id ID] [--allow-adhoc] [--force-identity]
       sudo $0 uninstall [--purge-user]
EOF
    exit 2
}

# Never adopt a directory someone else controls, even if we could chmod it.
trusted_dir() {
    # ls -e prints a separate line for every macOS ACL entry.
    # shellcheck disable=SC2012
    [[ -d $1 && ! -L $1 && $(stat -f '%u:%Lp' "$1") =~ ^0:7[0145][0145]$ &&
       $(ls -lde "$1" | wc -l) -eq 1 ]] || die "unsafe directory: $1"
}
ensure_dir() {
    [[ -e $1 ]] || mkdir -m "$2" "$1"
    trusted_dir "$1"
    chown root:wheel "$1"
    chmod "$2" "$1"
}

# Read only named fields. Neither config is shell code.
field() { awk -F= -v key="$1" '$1 == key {print substr($0,length(key)+2)}' "$settings"; }
attribute() { dscl . -read "$1" "$2" | sed -nE "s/^(dsAttrTypeNative:)?$2: //p"; }
valid_name() { [[ $1 =~ ^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$ ]]; }

resolve_user() {
    valid_name "$account" || return 1
    local record="/Users/$account"
    user_id=$(attribute "$record" UniqueID) || return 1
    uuid=$(attribute "$record" GeneratedUID) || return 1
    home=$(attribute "$record" NFSHomeDirectory) || return 1
    [[ $user_id =~ ^[1-9][0-9]*$ && $uuid =~ ^[[:xdigit:]-]{36}$ && $home == /* &&
       $account != _macrdp && $(id -u "$account") == "$user_id" ]] || return 1
    gui="gui/$user_id"
    plist="$home/Library/LaunchAgents/$label.plist"
    support="$home/Library/Application Support/macrdp"
}

installed_user() {
    account=$(field AUTHORIZED_USER)
    resolve_user && [[ $user_id == "$(field AUTHORIZED_UID)" && $uuid == "$(field AUTHORIZED_UUID)" ]]
}

# Never open or rewrite a user-controlled path as root (including a backup
# or a TLS symlink). launchd also reads this plist in the user's domain.
as_user() { sudo -H -u "#$user_id" -- "$@"; }

# Require a dedicated role, including when reusing a previous installation.
check_role() {
    worker_uid=$(attribute /Users/_macrdp UniqueID)
    worker_gid=$(attribute /Groups/_macrdp PrimaryGroupID)
    [[ $worker_uid =~ ^[2-4][0-9][0-9]$ && $worker_gid =~ ^[2-4][0-9][0-9]$ &&
       $(attribute /Users/_macrdp PrimaryGroupID) == "$worker_gid" &&
       $(attribute /Users/_macrdp UserShell) == /usr/bin/false &&
       $(attribute /Users/_macrdp NFSHomeDirectory) == /var/empty &&
       $(attribute /Users/_macrdp IsHidden) == 1 &&
       $(dscl /Search -list /Users UniqueID | awk -v n="$worker_uid" '$2==n {print $1}') == _macrdp &&
       $(dscl /Search -list /Groups PrimaryGroupID | awk -v n="$worker_gid" '$2==n {print $1}') == _macrdp ]] ||
        die "unexpected _macrdp account or group, inspect Directory Services"
}

create_role() {
    local used n
    if ! dscl . -read /Users/_macrdp >/dev/null 2>&1 &&
       ! dscl . -read /Groups/_macrdp >/dev/null 2>&1; then
        used=$(dscl /Search -list /Users UniqueID)
        used+=$'\n'$(dscl /Search -list /Groups PrimaryGroupID)
        for ((n=499; n>=200; n--)); do
            if ! grep -Eq "[[:space:]]$n$" <<<"$used"; then break; fi
        done
        ((n >= 200)) || die "no free system UID/GID"
        dscl . -create /Groups/_macrdp
        CREATED_ROLE=1
        dscl . -create /Groups/_macrdp PrimaryGroupID "$n"
        dscl . -create /Groups/_macrdp Password '*'
        dscl . -create /Users/_macrdp
        dscl . -create /Users/_macrdp IsHidden 1
        dscl . -create /Users/_macrdp Password '*'
        dscl . -create /Users/_macrdp UserShell /usr/bin/false
        dscl . -create /Users/_macrdp NFSHomeDirectory /var/empty
        dscl . -create /Users/_macrdp PrimaryGroupID "$n"
        dscl . -create /Users/_macrdp UniqueID "$n"
    fi
    check_role
    [[ $worker_uid != "$user_id" ]] || die "worker and desktop UIDs must differ"
}

verify_app() {
    local executable="$1/Contents/MacOS/macrdp" details runtime=no
    details=$(codesign -dvvv "$1" 2>&1) || return 1
    if grep -Eq '^CodeDirectory .*flags=0x[[:xdigit:]]+\(([^,]+,)*runtime(,|\))' <<<"$details"; then
        runtime=yes
    fi
    echo "App: $1 (hardened runtime: $runtime)"
    grep -E '^(Authority|TeamIdentifier|CDHash|Signature)=' <<<"$details" || return 1
    if ! grep -q '^Authority=' <<<"$details"; then echo "Authority=(none)"; fi
    if [[ -n $team_id ]]; then
        # A self-signed certificate can claim another team's OU.
        if ! grep -Fxq "TeamIdentifier=$team_id" <<<"$details" ||
           ! codesign --verify --strict -R="anchor apple generic and certificate leaf[subject.OU] = \"$team_id\"" "$1"; then
            echo "Expected Apple team $team_id" >&2
            return 1
        fi
    fi
    # Status reports the installed signature independently of install policy.
    if [[ $command != status && $allow_adhoc != yes ]]; then
        if grep -Fxq 'Signature=adhoc' <<<"$details" || [[ $runtime != yes ]]; then
            echo "Require a non-ad-hoc signature and hardened runtime. Use --allow-adhoc only for a trusted test build." >&2
            return 1
        fi
        # Non-deprecated XML entitlement dump. Fail closed on codesign or parse errors;
        # zero entitlements produces rc=0 with empty stdout.
        local ent_xml
        ent_xml=$(codesign -d --entitlements - --xml "$1" 2>/dev/null) || return 1
        printf '%s' "$ent_xml" | /usr/bin/python3 -I -S -c '
import plistlib, sys
raw = sys.stdin.buffer.read()
entitlements = plistlib.loads(raw) if raw else {}
for key in ("com.apple.security.get-task-allow",
            "com.apple.security.cs.disable-library-validation",
            "com.apple.security.cs.allow-dyld-environment-variables",
            "com.apple.security.cs.debugger",
            "com.apple.security.cs.allow-unsigned-executable-memory",
            "com.apple.security.cs.disable-executable-page-protection"):
    if entitlements.get(key):
        sys.exit("Rejected dangerous entitlement: " + key)
' || return 1
    fi
    [[ -x $executable && $(plutil -extract CFBundleExecutable raw "$1/Contents/Info.plist") == macrdp ]] &&
        codesign --verify --strict "$1" &&
        codesign --verify --strict "$executable" &&
        otool -l "$executable" | awk '
            $1=="sectname" && $2=="__cgpreloginapp" {
                getline
                if ($1=="segname" && $2=="__CGPreLoginApp") ok=1
            }
            END {exit !ok}'
}

stage_app() {
    local copy="$stage/macrdp.app" requirement
    [[ -d $source_app && ! -L $source_app ]] || die "missing app: $source_app"
    source_app=$(cd "$source_app" && pwd -P)
    cp -RX "$source_app" "$copy"
    [[ -z $(find "$copy" ! -type f ! -type d -print) ]] || die "unsupported bundle links or devices"
    chown -R root:wheel "$copy"
    chmod -RN "$copy"
    chmod -R 'u=rwX,go=rX' "$copy"
    verify_app "$copy" || die "invalid signature or missing __CGPreLoginApp section"
    if [[ $command == upgrade && $force_identity != yes ]]; then
        requirement=$(codesign -d -r- "$app" 2>&1 | sed -nE 's/^(# )?designated => //p') || requirement=
        if [[ -z $requirement ]] || ! codesign --verify --strict -R="$requirement" "$copy"; then
            die "new build does not meet the installed designated requirement. Inspect the signer before using --force-identity"
        fi
    fi
}

# Darwin RENAME_SWAP exchanges two nonempty directories atomically. The old
# version stays in the private staging directory until launchd is healthy.
swap_dirs() {
    /usr/bin/python3 -I -S - "$1" "$2" <<'PY'
import ctypes, os, sys
if ctypes.CDLL(None, use_errno=True).renamex_np(os.fsencode(sys.argv[1]), os.fsencode(sys.argv[2]), 2):
    err = ctypes.get_errno()
    raise OSError(err, os.strerror(err))
PY
}

# Open once and bound the read even if the file changes during import.
copy_pem() {
    /usr/bin/python3 -I -S - "$1" "$2" <<'PY'
import os, stat, sys
limit = 1024 * 1024
fd = os.open(sys.argv[1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
with os.fdopen(fd, "rb") as source:
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
        sys.exit("Expected a regular PEM file of at most 1 MiB")
    data = source.read(limit + 1)
    if len(data) > limit:
        sys.exit("PEM file exceeds 1 MiB")
with open(sys.argv[2], "xb") as dest:
    dest.write(data)
PY
}

stage_tls() {
    local tls="$stage/tls"
    mkdir "$tls"
    if [[ -n $cert ]]; then
        copy_pem "$cert" "$tls/cert.pem"
        copy_pem "$key" "$tls/key.pem"
    elif [[ $command != renew-cert && ( -e $base/tls/cert.pem || -e $base/tls/key.pem ) ]]; then
        copy_pem "$base/tls/cert.pem" "$tls/cert.pem"
        copy_pem "$base/tls/key.pem" "$tls/key.pem"
    else
        # macOS ships LibreSSL whose `openssl req -x509` defaults to X.509 v1
        # without an extensions section, which rustls rejects (UnsupportedCertVersion).
        cat > "$stage/openssl.cnf" <<'CNF'
[req]
distinguished_name = dn
x509_extensions = v3_ext
prompt = no
[dn]
CN = macrdp
[v3_ext]
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost, IP:127.0.0.1
CNF
        openssl req -x509 -newkey rsa:3072 -nodes -days 365 \
            -config "$stage/openssl.cnf" \
            -keyout "$tls/key.pem" -out "$tls/cert.pem"
    fi
    openssl x509 -in "$tls/cert.pem" -checkend 0 -noout
    openssl x509 -in "$tls/cert.pem" -pubkey -noout > "$stage/pub"
    openssl pkey -in "$tls/key.pem" -passin pass: -pubout | cmp -s "$stage/pub" - ||
        die "expected a matching certificate and unencrypted key"
    chown -R root:wheel "$tls"
    chmod 700 "$tls"
    chmod 644 "$tls/cert.pem"
    chmod 600 "$tls/key.pem"
}

# Publish a fresh inode inside the private directory even if a local account
# linked the old credential. Never follow or overwrite a legacy link.
migrate_credential() {
    ensure_dir "$base/cred" 700
    local configured
    configured=$(field PRELOGIN_CRED_FILE)
    if [[ $configured == "$legacy" || ( -z $configured && -e $legacy && ! -e $cred ) ]]; then
        if [[ -e $legacy ]]; then
            [[ -f $legacy && ! -L $legacy && $(stat -f '%u:%Lp:%z' "$legacy") == 0:600:48 ]] ||
                die "unsafe legacy credential, revoke it first"
            install -o root -g wheel -m 600 "$legacy" "$stage/secret"
            mv -f "$stage/secret" "$cred"
        else
            # A revoked legacy credential must stay revoked across an upgrade.
            rm -f "$cred"
        fi
    elif [[ -n $configured && $configured != "$cred" ]]; then
        die "unexpected PRELOGIN_CRED_FILE in $settings"
    fi
    # Keep the legacy secret for rollback until the new broker starts.
    sed -E '/^[[:space:]]*(TLS_CERT|TLS_KEY|PRELOGIN_CRED_FILE|WORKER_USER|LOG_DIR)[[:space:]]*=/d' "$settings" > "$stage/config"
    if ! grep -Eq '^[[:space:]]*BIND[[:space:]]*=' "$stage/config"; then
        # Older brokers accepted a missing BIND and listened on every interface.
        printf '\nBIND=127.0.0.1:3390\n' >> "$stage/config"
        echo "Legacy config has no BIND. Limiting the listener to 127.0.0.1:3390." >&2
    fi
    chown root:wheel "$stage/config"
    chmod 644 "$stage/config"
    mv "$stage/config" "$settings"
}

# Match prelogin::cred (24 random bytes as 48 hex digits, no trailing LF).
# No CLI dependency, argv secret or shell variable. Publish by rename.
rotate() {
    openssl rand -hex 24 | tr -d '\n' > "$stage/secret"
    [[ $(stat -f %z "$stage/secret") == 48 ]] || die "credential generation failed"
    chown root:wheel "$stage/secret"
    chmod 600 "$stage/secret"
    mv -f "$stage/secret" "$cred"
    rm -f "$legacy"
    printf 'Pre-login user: %s\nPassword (shown once): ' "$(field PRELOGIN_USER)"
    cat "$cred"
    printf '\n'
}

revoke() {
    rm -f "$legacy"
    if [[ -e $cred ]]; then
        [[ -f $cred && ! -L $cred && $(stat -f %l "$cred") == 1 ]] || die "unsafe credential file"
        # Best effort on APFS, which may retain snapshots.
        dd if=/dev/zero of="$cred" bs=48 count=1 conv=notrunc 2>/dev/null
        rm -f "$cred"
    fi
}

write_settings() {
    cat > "$stage/config" <<EOF
AUTHORIZED_USER=$account
AUTHORIZED_UID=$user_id
AUTHORIZED_UUID=$uuid
BIND=$bind
PRELOGIN_USER=$login
WORKER_UID=$worker_uid
WORKER_GID=$worker_gid
EOF
    chown root:wheel "$stage/config"
    chmod 644 "$stage/config"
    mv "$stage/config" "$conf"
    settings=$conf
}

# Preserve the original plist bytes or record that no agent existed.
user_agent() {
    as_user /usr/bin/python3 -I -S - "$1" "$plist" "$label" "$home" "$bin" "$socket" <<'PY'
import os, pathlib, plistlib, subprocess, sys, tempfile

def load_plist(raw: bytes) -> dict:
    # Upstream launchagent.plist.template contains `--config` inside an XML comment,
    # which launchd/plutil accept but strict Expat rejects; normalize via plutil first.
    normalized = subprocess.run(
        ["/usr/bin/plutil", "-convert", "xml1", "-o", "-", "--", "-"],
        input=raw, capture_output=True, check=True,
    ).stdout
    return plistlib.loads(normalized)
action, path, label, home, binary, socket = sys.argv[1:]
path = pathlib.Path(path)
backup = path.with_name(path.name + ".pre-prelogin.bak")
absent = path.with_name(path.name + ".pre-prelogin.none")
library = pathlib.Path(home) / "Library"
config = library / "Application Support/macrdp/config.env"

def save(target, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(data)
    os.replace(f.name, target)

if action == "status":
    if not path.is_file():
        print("User agent missing")
    else:
        args = load_plist(path.read_bytes()).get("ProgramArguments", [])
        print("User agent present, broker arguments",
              "configured" if args[:1] == [binary] and args[-2:] == ["--broker-socket", socket]
              else "absent or incorrect")
    sys.exit()

if action == "restore":
    if not library.is_dir():
        sys.exit("User Library unavailable. Mount the home directory and retry.")
    if backup.is_file():
        os.replace(backup, path)
    elif absent.is_file():
        path.unlink(missing_ok=True)
        absent.unlink()
    elif path.is_file() and "--broker-socket" in load_plist(path.read_bytes()).get("ProgramArguments", []):
        sys.exit("Broker agent has no restoration marker. Inspect " + str(path))
    sys.exit()

if backup.exists() or absent.exists():
    sys.exit("Existing user agent backup or marker. Run disable before installing again.")
if path.is_file():
    original = path.read_bytes()
    job = load_plist(original)
    if job["Label"] != label or "Program" in job:
        sys.exit("Expected the packaged macrdp LaunchAgent")
else:
    path.parent.mkdir(parents=True, exist_ok=True)
    (library / "Logs").mkdir(exist_ok=True)
    job = dict(Label=label, RunAtLoad=True, KeepAlive=True, ProcessType="Interactive",
               EnvironmentVariables=dict(RUST_LOG="info"),
               StandardErrorPath=str(library / "Logs/macrdp.err.log"),
               ProgramArguments=["/Applications/macrdp.app/Contents/MacOS/macrdp", "--config", str(config)])
    original = None

args = job["ProgramArguments"]
if "--broker-socket" in args:
    sys.exit("Existing broker agent. Run disable before installing again.")
if original is None:
    save(absent, b"")
else:
    save(backup, original)
args[0] = binary
args.extend(["--broker-socket", socket])
save(path, plistlib.dumps(job))
PY
}

loaded() { launchctl print "$1" >/dev/null 2>&1; }
bootout() {
    if loaded "$1"; then
        launchctl bootout "$1"
        for _ in {1..20}; do
            loaded "$1" || return 0
            sleep 0.25
        done
        die "launchd did not unload $1"
    fi
}

bootstrap() {
    local domain=$1 path=$2
    shift 2
    # launchd may still be tearing down the previous job (EIO).
    for _ in {1..5}; do
        if "$@" launchctl bootstrap "$domain" "$path" 2>/dev/null; then return; fi
        sleep 1
    done
    "$@" launchctl bootstrap "$domain" "$path"
}

start_user() {
    if as_user test -f "$plist" && loaded "$gui"; then
        launchctl enable "$gui/$label"
        bootstrap "$gui" "$plist" as_user
    fi
}

# A LoginWindow LaunchAgent belongs to the login audit session, not system.
# launchd loads it automatically next logout. Handle an existing session too.
helper_jobs() {
    local asid domain sessions
    sessions=$(echo 'show State:/Users/ConsoleUser' | scutil |
        awk '$1=="kCGSSessionAuditIDKey" && $3~/^[0-9]+$/ {print $3}')
    for asid in $sessions; do
        domain="login/$asid"
        if [[ $1 == stop ]]; then
            bootout "$domain/$helper"
        elif launchctl print "$domain" 2>/dev/null | grep -E 'session = LoginWindow$' >/dev/null &&
             ! loaded "$domain/$helper"; then
            bootstrap "$domain" "$agent"
        fi
    done
}

stop_broker() {
    bootout "system/$broker"
    rm -f "$socket"
}

start_broker() {
    local i
    launchctl enable "system/$broker"
    bootstrap system "$daemon"
    for ((i=0; i<40; i++)); do
        if [[ -S $socket && $(stat -f '%u:%g:%Lp' "$socket") == "$user_id:0:600" ]]; then
            return 0
        fi
        sleep 0.25
    done
    echo "Broker socket not ready. Check $logs/broker.err.log" >&2
    return 1
}

start_jobs() {
    start_broker
    helper_jobs start
    start_user
}

stop_jobs() {
    stop_broker
    helper_jobs stop
    bootout "$gui/$label"
}

disable() {
    stop_broker
    rm -f "$daemon" "$agent"
    helper_jobs stop
    if [[ -f $conf ]]; then
        # Keep a retry marker if the home isn't mounted or bootstrap fails.
        touch "$base/.restore-agent"
        mv "$conf" "$conf.disabled"
        settings="$conf.disabled"
    fi
    if [[ -f $base/.restore-agent ]]; then
        if installed_user; then
            bootout "$gui/$label"
            user_agent restore || { echo "Cannot restore user LaunchAgent. Keeping system files for retry." >&2; return 1; }
            start_user
            rm -f "$base/.restore-agent"
        else
            echo "Account identity changed or missing. Cannot restore user LaunchAgent. Keeping system files for retry." >&2
            return 1
        fi
    fi
}

status() {
    if loaded "system/$broker"; then
        launchctl print "system/$broker" | awk '$1=="state" || $1=="pid" {print "Broker", $0}'
    else
        echo "Broker unloaded"
    fi
    [[ -f $daemon ]] && echo "Daemon plist installed" || echo "Daemon plist absent"
    [[ -f $agent ]] && echo "LoginWindow plist installed" || echo "LoginWindow plist absent"
    if ! pgrep -u 0 -f "^$bin --prelogin-helper( |$)" | sed 's/^/LoginWindow helper pid /'; then
        echo "No LoginWindow helper process"
    fi
    id _macrdp 2>/dev/null || echo "_macrdp missing"
    [[ -S $socket ]] && stat -f 'Socket %N %Su:%Sg %Lp' "$socket" || echo "Socket absent"
    [[ -f $cred ]] && echo "Credential present" || echo "Credential absent"
    if verify_app "$app"; then echo "Signature and __CGPreLoginApp valid"
    else echo "App missing or invalid"; fi
    if [[ -f $settings ]]; then
        echo "Settings: $settings"
        grep -E '^(AUTHORIZED_(USER|UID|UUID)|BIND|PRELOGIN_USER|WORKER_(UID|GID))=' "$settings"
        if installed_user; then
            user_agent status
            loaded "$gui/$label" && echo "User agent loaded" || echo "User agent unloaded"
        else
            echo "Authorized user missing or identity changed"
        fi
    else
        echo "No pre-login configuration"
    fi
}

# Keep the previous app until both bootstrap and the broker socket check pass.
cleanup() {
    local rc=$?
    trap - EXIT
    set +e
    if [[ $rollback == upgrade ]]; then
        echo "Upgrade failed, restoring previous build" >&2
        (stop_jobs)
        if [[ $swapped == yes ]]; then swap_dirs "$stage/macrdp.app" "$app"; fi
        mv -f "$stage/previous.conf" "$conf"
        mv -f "$stage/previous-helper.plist" "$agent"
        (start_jobs)
    elif [[ $rollback == renew ]]; then
        echo "Certificate renewal failed, restoring previous identity" >&2
        (stop_jobs)
        if [[ $swapped == yes ]]; then swap_dirs "$stage/tls" "$base/tls"; fi
        (start_jobs)
    elif [[ $rollback == install ]]; then
        echo "Install failed, disabling pre-login" >&2
        if [[ $agent_stopped == yes && ! -f $conf ]]; then
            # Before publication disable has no config to resolve this user from.
            (user_agent restore && start_user)
        fi
        (disable)
        if (( CREATED_ROLE )); then
            dscl . -delete /Users/_macrdp
            dscl . -delete /Groups/_macrdp
        fi
    fi
    if [[ -n $stage ]]; then rm -rf "$stage"; fi
    exit "$rc"
}

# Parse the desktop setting as data, including quoted values and comments.
desktop_bind() {
    as_user /usr/bin/python3 -I -S - "$support/config.env" <<'PY'
import os, re, stat, sys
try:
    fd = os.open(sys.argv[1], os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
except OSError:
    sys.exit()
if not stat.S_ISREG(os.fstat(fd).st_mode):
    sys.exit()
value = ""
with os.fdopen(fd, encoding="utf-8-sig") as config:
    for line in config:
        match = re.fullmatch(r"(?:export )?\s*BIND\s*=\s*(.*)", line.strip())
        if match:
            raw = match[1]
            quoted = re.fullmatch(r"""(["'])(.*?)\1\s*(?:#.*)?""", raw)
            value = quoted[2] if quoted else re.split(r"\s+#", raw, 1)[0]
if len(value) <= 64 and "\x00" not in value:
    print(value)
PY
}

valid_bind() {
    /usr/bin/python3 -I -S - "$1" <<'PY'
import ipaddress, sys
host, _, port = sys.argv[1].rpartition(":")
if not port.isascii() or not port.isdigit() or not 0 < int(port) <= 65535 or "%" in host:
    sys.exit(1)
try:
    if host.startswith("[") and host.endswith("]"):
        ipaddress.IPv6Address(host[1:-1])
    else:
        ipaddress.IPv4Address(host)
except ValueError:
    sys.exit(1)
PY
}

install_mode() {
    [[ ! -f $conf ]] || die "already installed, use upgrade or disable first"
    resolve_user || die "expected a non-root local short name"
    [[ ! -e $base/.restore-agent ]] || die "run disable to finish restoring the previous agent"
    if as_user test -e "$plist.pre-prelogin.bak" || as_user test -e "$plist.pre-prelogin.none"; then
        die "existing restoration marker for $plist, inspect it before installing"
    fi
    if [[ -f $settings ]]; then
        [[ $user_id == "$(field AUTHORIZED_UID)" && $uuid == "$(field AUTHORIZED_UUID)" ]] ||
            die "uninstall before changing users"
        bind=${bind:-$(field BIND)}
        login=${login:-$(field PRELOGIN_USER)}
        source_app=${source_app:-$app}
    fi
    if [[ -z $bind ]]; then
        if ! bind=$(desktop_bind) || ! valid_bind "$bind"; then
            bind=127.0.0.1:3390
        fi
    else
        valid_bind "$bind" || die "Expected --bind IP:PORT or [IPv6]:PORT"
    fi
    echo "Pre-login and desktop listener: $bind"
    login=${login:-macrdp-prelogin}
    source_app=${source_app:-/Applications/macrdp.app}
    shopt -s nocasematch
    if ! valid_name "$login" || [[ $login == "$account" ]]; then
        die "choose a separate pre-login username"
    fi
    shopt -u nocasematch
    stage_app
    stage_tls
    plutil -lint "$pkg/prelogin-broker.plist.template" "$pkg/prelogin-helper.plist.template"
    rollback=install
    create_role
    ensure_dir "$base/cred" 700
    ensure_dir "$base/run" 755
    ensure_dir "$logs" 750
    as_user mkdir -p "$support"
    if ! as_user test -f "$support/config.env"; then
        if as_user test -e "$support/config.env" || as_user test -L "$support/config.env"; then
            die "expected a regular desktop config.env"
        fi
        as_user tee "$support/config.env" < "$pkg/config.env.example" >/dev/null
    fi
    if [[ -d $app ]]; then swap_dirs "$stage/macrdp.app" "$app"
    else mv "$stage/macrdp.app" "$app"; fi
    if [[ -d $base/tls ]]; then swap_dirs "$stage/tls" "$base/tls"
    else mv "$stage/tls" "$base/tls"; fi

    # Publishing prelogin.conf tells the tray to rewrite the agent. Back up first.
    bootout "$gui/$label"
    agent_stopped=yes
    user_agent install
    write_settings
    rotate
    install -o root -g wheel -m 644 "$pkg/prelogin-broker.plist.template" "$daemon"
    install -o root -g wheel -m 644 "$pkg/prelogin-helper.plist.template" "$agent"
    start_jobs
    rollback=
    rm -f "$conf.disabled"
    cat <<EOF
Listening on $bind. Keep access restricted to your LAN or VPN.
1. Open System Settings > Privacy & Security > Screen & System Audio Recording.
   Click +, press Command-Shift-G and select $app. Enable Screen Recording.
2. Repeat under Privacy & Security > Accessibility for the same app.
3. Restart the agent and test locally. Click Allow on the one-time macOS 26
   ScreenCaptureKit bypass consent dialog at first capture before going remote.
EOF
}

command=${1:-}
[[ $# -gt 0 ]] || usage
shift
agent_stopped=no team_id='' account='' bind='' login='' source_app='' cert='' key='' purge=no allow_adhoc=no force_identity=no CREATED_ROLE=0
while (($#)); do
    if [[ $command == uninstall && $1 == --purge-user ]]; then purge=yes; shift; continue; fi
    case "$command/$1" in
        install/--allow-adhoc|upgrade/--allow-adhoc) allow_adhoc=yes; shift; continue ;;
        upgrade/--force-identity) force_identity=yes; shift; continue ;;
    esac
    [[ $# -ge 2 && -n $2 ]] || usage
    case "$command/$1" in
        install/--user) account=$2 ;;
        install/--bind) bind=$2 ;;
        install/--prelogin-user) login=$2 ;;
        install/--app|upgrade/--app) source_app=$2 ;;
        install/--team-id|upgrade/--team-id)
            [[ $2 =~ ^[A-Z0-9]{10}$ ]] || die "expected a 10-character Apple Team ID"
            team_id=$2 ;;
        install/--cert) cert=$2 ;;
        install/--key) key=$2 ;;
        *) usage ;;
    esac
    shift 2
done
case $command in
    install) [[ -n $account && ( -n $cert && -n $key || -z $cert && -z $key ) ]] || usage ;;
    status|rotate-credential|revoke-credential|renew-cert|upgrade|disable|uninstall) ;;
    *) usage ;;
esac
(( EUID == 0 )) || die "run as root with sudo"

for tool in /usr/bin/{python3,plutil,otool,openssl,codesign}; do
    [[ -x $tool ]] || die "missing $tool. Install Command Line Tools with xcode-select --install"
done
developer_dir=$(xcode-select -p 2>/dev/null) || die "Command Line Tools required. Run xcode-select --install"

trusted_dir "$developer_dir"
export DEVELOPER_DIR="$developer_dir"

for dir in /Library "/Library/Application Support" /Library/Logs /Library/LaunchDaemons /Library/LaunchAgents; do
    trusted_dir "$dir"
done
exec 9>/var/run/com.clintcan.macrdp.prelogin.lock
lockf -t 0 9 || die "another pre-login operation is running"
for dir in "$base" "$base/run" "$base/tls" "$base/cred" "$logs"; do
    if [[ -e $dir || -L $dir ]]; then trusted_dir "$dir"; fi
done
settings=$conf
if [[ ! -f $conf ]]; then settings="$conf.disabled"; fi
stage='' rollback='' swapped=no
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

case $command in
    status) status ;;
    disable|uninstall)
        disable
        if [[ $command == uninstall ]]; then
            revoke
            rm -rf "$base" "$logs"
            if [[ $purge == yes ]] && dscl . -read /Users/_macrdp >/dev/null 2>&1; then
                check_role
                dscl . -delete /Users/_macrdp
                dscl . -delete /Groups/_macrdp
            fi
        fi
        ;;
    install)
        ensure_dir "$base" 755
        stage=$(mktemp -d "$base/.install.XXXXXXXX")
        install_mode
        ;;
    upgrade)
        [[ -f $conf ]] || die "no active installation"
        installed_user || die "authorized account changed"
        source_app=${source_app:-/Applications/macrdp.app}
        stage=$(mktemp -d "$base/.upgrade.XXXXXXXX")
        stage_app
        plutil -lint "$pkg/prelogin-helper.plist.template"
        cp -p "$conf" "$stage/previous.conf"
        cp -p "$agent" "$stage/previous-helper.plist"
        rollback=upgrade
        stop_jobs
        migrate_credential
        install -o root -g wheel -m 644 "$pkg/prelogin-helper.plist.template" "$agent"
        swap_dirs "$stage/macrdp.app" "$app"
        swapped=yes
        start_jobs
        rollback=
        rm -f "$legacy"
        ;;
    renew-cert)
        [[ -f $conf ]] || die "no active installation"
        installed_user || die "authorized account changed"
        stage=$(mktemp -d "$base/.renew.XXXXXXXX")
        stage_tls
        rollback=renew
        stop_jobs
        swap_dirs "$stage/tls" "$base/tls"
        swapped=yes
        start_jobs
        rollback=
        openssl x509 -in "$base/tls/cert.pem" -noout -sha256 -fingerprint
        ;;
    rotate-credential|revoke-credential)
        [[ -f $settings ]] || die "no installed configuration"
        stage=$(mktemp -d "$base/.credential.XXXXXXXX")
        if [[ $command == rotate-credential ]]; then
            configured=$(field PRELOGIN_CRED_FILE)
            [[ $configured == "$cred" || ( -z $configured && ! -e $legacy ) ]] || die "upgrade before rotating a legacy credential"
            ensure_dir "$base/cred" 700
            rotate
        else
            revoke
        fi
        if [[ -f $conf ]] && ! launchctl kill SIGHUP "system/$broker"; then
            if loaded "system/$broker"; then
                die "credential updated but broker reload failed. Check launchctl print system/$broker"
            fi
            echo "Broker stopped. Credential change takes effect at next start." >&2
        fi
        ;;
esac
