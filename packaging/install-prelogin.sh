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
cred="$base/prelogin.cred"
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
Usage: sudo $0 install --user NAME [--bind IP:PORT] [--app PATH] [--cert PATH --key PATH] [--prelogin-user NAME]
       sudo $0 status | rotate-credential | revoke-credential | disable
       sudo $0 upgrade [--app PATH]
       sudo $0 uninstall [--purge-user]
EOF
    exit 2
}

# Never adopt a directory someone else controls, even if we could chmod it.
trusted_dir() {
    # ls -e prints a separate line for every macOS ACL entry.
    # shellcheck disable=SC2012
    [[ -d $1 && ! -L $1 && $(stat -f '%u:%Lp' "$1") =~ ^0:7[05][05]$ &&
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
    local executable="$1/Contents/MacOS/macrdp"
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
    local copy="$stage/macrdp.app"
    [[ -d $source_app && ! -L $source_app ]] || die "missing app: $source_app"
    source_app=$(cd "$source_app" && pwd -P)
    cp -RX "$source_app" "$copy"
    [[ -z $(find "$copy" ! -type f ! -type d -print) ]] || die "unsupported bundle links or devices"
    chown -R root:wheel "$copy"
    chmod -RN "$copy"
    chmod -R 'u=rwX,go=rX' "$copy"
    verify_app "$copy" || die "invalid signature or missing __CGPreLoginApp section"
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

stage_tls() {
    local tls="$stage/tls"
    mkdir "$tls"
    if [[ -n $cert ]]; then
        cat < "$cert" > "$tls/cert.pem"
        cat < "$key" > "$tls/key.pem"
    elif [[ -f $base/tls/cert.pem || -f $base/tls/key.pem ]]; then
        cat "$base/tls/cert.pem" > "$tls/cert.pem"
        cat "$base/tls/key.pem" > "$tls/key.pem"
    elif as_user test -f "$support/cert.pem" && as_user test -f "$support/key.pem"; then
        as_user cat "$support/cert.pem" > "$tls/cert.pem"
        as_user cat "$support/key.pem" > "$tls/key.pem"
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

# Match prelogin::cred (24 random bytes as 48 hex digits, no trailing LF).
# No CLI dependency, argv secret or shell variable. Publish by rename.
rotate() {
    openssl rand -hex 24 | tr -d '\n' > "$stage/secret"
    [[ $(stat -f %z "$stage/secret") == 48 ]] || die "credential generation failed"
    chown root:wheel "$stage/secret"
    chmod 600 "$stage/secret"
    mv -f "$stage/secret" "$cred"
    printf 'Pre-login user: %s\nPassword (shown once): ' "$(field PRELOGIN_USER)"
    cat "$cred"
    printf '\n'
}

revoke() {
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
TLS_CERT=$base/tls/cert.pem
TLS_KEY=$base/tls/key.pem
PRELOGIN_USER=$login
PRELOGIN_CRED_FILE=$cred
WORKER_UID=$worker_uid
WORKER_GID=$worker_gid
LOG_DIR=$logs
EOF
    chown root:wheel "$stage/config"
    chmod 644 "$stage/config"
    mv "$stage/config" "$conf"
    settings=$conf
}

# Preserve binary/XML plists and custom environment settings. If there is no
# ordinary agent yet, seed one to restore on disable, as the controller would.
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

if action == "restore" and backup.is_file():
    os.replace(backup, path)
    sys.exit()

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
    original = plistlib.dumps(job)

args = job["ProgramArguments"]
if action == "install":
    if backup.exists() or "--broker-socket" in args:
        sys.exit("Existing broker agent or backup. Run disable before installing again.")
    save(backup, original)
    args[0] = binary
    args.extend(["--broker-socket", socket])
elif "--broker-socket" in args:
    i = args.index("--broker-socket")
    del args[i:i+2]
    args[0] = "/Applications/macrdp.app/Contents/MacOS/macrdp"
else:
    sys.exit()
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
    if loaded "$gui"; then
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
            user_agent restore
            start_user
            rm -f "$base/.restore-agent"
        else
            echo "Account identity changed or missing, skipping user agent restore" >&2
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
    if ! pgrep -u 0 -f "^$bin --prelogin-helper " | sed 's/^/LoginWindow helper pid /'; then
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
    if [[ $rollback == upgrade ]]; then
        echo "Upgrade failed, restoring previous build" >&2
        stop_jobs
        if [[ $swapped == yes ]]; then swap_dirs "$stage/macrdp.app" "$app"; fi
        start_jobs
    elif [[ $rollback == install ]]; then
        echo "Install failed, disabling pre-login" >&2
        disable
    fi
    if [[ -n $stage ]]; then rm -rf "$stage"; fi
    exit "$rc"
}

install_mode() {
    [[ ! -f $conf ]] || die "already installed, use upgrade or disable first"
    resolve_user || die "expected a non-root local short name"
    [[ ! -e $base/.restore-agent ]] || die "run disable to finish restoring the previous agent"
    if as_user test -e "$plist.pre-prelogin.bak"; then
        die "existing backup at $plist.pre-prelogin.bak, inspect it before installing"
    fi
    if [[ -f $settings ]]; then
        [[ $user_id == "$(field AUTHORIZED_UID)" && $uuid == "$(field AUTHORIZED_UUID)" ]] ||
            die "uninstall before changing users"
        bind=${bind:-$(field BIND)}
        login=${login:-$(field PRELOGIN_USER)}
        source_app=${source_app:-$app}
    fi
    bind=${bind:-0.0.0.0:3390}
    login=${login:-macrdp-prelogin}
    source_app=${source_app:-/Applications/macrdp.app}
    shopt -s nocasematch
    if ! valid_name "$login" || [[ $login == "$account" ]]; then
        die "choose a separate pre-login username"
    fi
    shopt -u nocasematch
    /usr/bin/python3 -I -S - "$bind" <<'PY'
import ipaddress, sys
host, _, port = sys.argv[1].rpartition(":")
if not port.isascii() or not port.isdigit() or not 0 < int(port) <= 65535 or "%" in host:
    sys.exit("Expected IP:PORT or [IPv6]:PORT")
if host.startswith("[") and host.endswith("]"):
    ipaddress.IPv6Address(host[1:-1])
else:
    ipaddress.IPv4Address(host)
PY
    stage_app
    stage_tls
    plutil -lint "$pkg/prelogin-broker.plist.template" "$pkg/prelogin-helper.plist.template"
    create_role
    ensure_dir "$base/run" 755
    ensure_dir "$logs" 750
    as_user mkdir -p "$support"
    if ! as_user test -f "$support/config.env"; then
        as_user tee "$support/config.env" < "$pkg/config.env.example" >/dev/null
    fi
    if [[ -d $app ]]; then swap_dirs "$stage/macrdp.app" "$app"
    else mv "$stage/macrdp.app" "$app"; fi
    if [[ -d $base/tls ]]; then swap_dirs "$stage/tls" "$base/tls"
    else mv "$stage/tls" "$base/tls"; fi

    rollback=install
    write_settings
    bootout "$gui/$label"
    user_agent install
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
account='' bind='' login='' source_app='' cert='' key='' purge=no
while (($#)); do
    if [[ $command == uninstall && $1 == --purge-user ]]; then purge=yes; shift; continue; fi
    [[ $# -ge 2 && -n $2 ]] || usage
    case "$command/$1" in
        install/--user) account=$2 ;;
        install/--bind) bind=$2 ;;
        install/--prelogin-user) login=$2 ;;
        install/--app|upgrade/--app) source_app=$2 ;;
        install/--cert) cert=$2 ;;
        install/--key) key=$2 ;;
        *) usage ;;
    esac
    shift 2
done
case $command in
    install) [[ -n $account && ( -n $cert && -n $key || -z $cert && -z $key ) ]] || usage ;;
    status|rotate-credential|revoke-credential|upgrade|disable|uninstall) ;;
    *) usage ;;
esac
(( EUID == 0 )) || die "run as root with sudo"

for dir in /Library "/Library/Application Support" /Library/Logs /Library/LaunchDaemons /Library/LaunchAgents; do
    trusted_dir "$dir"
done
exec 9>/var/run/com.clintcan.macrdp.prelogin.lock
lockf -t 0 9 || die "another pre-login operation is running"
for dir in "$base" "$base/run" "$base/tls" "$logs"; do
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
        rollback=upgrade
        stop_jobs
        swap_dirs "$stage/macrdp.app" "$app"
        swapped=yes
        start_jobs
        rollback=
        ;;
    rotate-credential|revoke-credential)
        [[ -f $settings ]] || die "no installed configuration"
        user_id=$(field AUTHORIZED_UID)
        if [[ $command == rotate-credential ]]; then
            stage=$(mktemp -d "$base/.rotate.XXXXXXXX")
            rotate
        else
            revoke
        fi
        if [[ -f $conf ]]; then
            stop_broker
            start_broker
        fi
        ;;
esac
