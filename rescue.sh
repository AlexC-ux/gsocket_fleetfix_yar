#!/bin/bash -p
# Linux incident response for the supplied samples. Use a trusted console.
set -uo pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
unset CDPATH BASH_ENV ENV GLOBIGNORE
shopt -s nullglob
[[ $# == 1 && ($1 == diagnose || $1 == clean) ]] || { echo 'Usage: bash -p rescue.sh diagnose|clean' >&2; exit 2; }
(( EUID == 0 && (BASH_VERSINFO[0] > 4 || (BASH_VERSINFO[0] == 4 && BASH_VERSINFO[1] >= 4)) )) || { echo 'Requires root and Bash >=4.4' >&2; exit 2; }
mode=$1
cd / || exit 2
dir=$(mktemp -d /var/log/ir-linux.XXXXXXXX) || exit 2
logfile=$dir/run.log
exec 3>"$logfile" || exit 2
log() {
    local msg
    printf -v msg '%(%FT%T%z)T %s' -1 "$*"
    printf '%s\n' "$msg" >&3 || { echo 'Log write failed' >&2; exit 2; }
    printf '%s\n' "$msg"
}
log "START $mode   $logfile"
for tool in awk grep stat realpath sha256sum cp cmp readlink mktemp mv rm flock date sleep wc cat timeout base64 chmod; do
    command -v "$tool" >/dev/null || { log "ERROR missing $tool"; exit 2; }
done
[[ -r /proc/self/mountinfo && -r /etc/passwd && -d /proc/1 ]] || { log 'ERROR /proc or /etc/passwd unavailable'; exit 2; }
exec 8</var/log || exit 2
flock -n 8 || { log 'ERROR another run or lock unavailable'; exit 2; }
errors=0; changes=0; hits=0; reviews=0; seq=0; edit=0
fail() { log "ERROR $*"; ((++errors)); }
review() { log "REVIEW $*"; ((++reviews)); }
hit() { log "MATCH $*"; ((++hits)); }
done_one() { log "DONE $*"; ((++changes)); }
quote() { printf '%q' "$1"; }
hash() { local s; s=$(sha256sum < "$1" 2>/dev/null) || return 1; printf %s "${s%% *}"; }
known() {
    case $1 in
        1cfaba069cb35962e3e7eb5703d0108b51e024b429b235f0af1e9495d88599bd) return 0;;
        61b543a55b7f79e1e53b3c5e4370f0307b9978eb69216e578aab8774e7ea6f3f) return 0;;
        24fd2226118aa13848545d266a689f5139c80f0530956d4ddfb3aefed7da9630) return 0;;
        04e0e47e7befe1ecfcace2936b586cecf80b4d9b415cad200bf3d00a30df823e) return 0;;
        2f45a4f1769a9701b8384801aa7c13b8402964a90112a2fe64a40964bca418ae) return 0;;
        6bdfb37d95feb4084afcf0bdfbf2edbdd18d5c2e94d5df85a0298e5a8389a337) return 0;;
        afb976ea5738450c114b1872528a6ed476700ebc28544db3a516f7bb3f9053c6) return 0;;
        db3246bf744c09930450702e7887583cf54de84957c3356e566a10a209a4a19c) return 0;;
        ce75824a0e9067ae7b8fb6c45c76e1eb991e711147b7e26cfc764bcbc84404cb) return 0;;
        75625ecd2f69af784e90ba448f482ea1995f976ef6ed3b5fe202ec385688ce4c) return 0;;
        4bfc316a567a9bf641c68482276d376bca22e472f0c7fdc2d2ef5b168b791eae) return 0;;
        d50ba035bf1e89922a0a6b2126ef22d6b832d5d9acbf3e1a1ec88d198569a61b) return 0;;
        *) return 1;;
    esac
}
# Refuse non-canonical paths and hard links. /lib on usrmerged systems is scanned via /usr/lib.
regular() {
    local p=$1 n
    [[ -e $p || -L $p ]] || return 1
    if [[ ! -f $p || -L $p || $(realpath -e -- "$p") != "$p" || $(stat -c %h -- "$p") != 1 ]]; then
        review "link or special file $(quote "$p")"; return 1
    fi
    n=$(stat -c %s -- "$p") || { fail "stat $(quote "$p")"; return 1; }
    if (( n > 33554432 )); then review "oversized $(quote "$p")"; return 1; fi
}
# Backups are inert numbered blobs in a private directory. Never source the manifest.
backup() {
    local p=$1 h=$2 meta
    ((++seq)); blob=$dir/$seq.bin
    meta=$(stat -c '%u:%g %a %Y' -- "$p") &&
    cp --no-dereference -- "$p" "$blob" && [[ -f $blob && ! -L $blob && $(hash "$blob") == "$h" ]] && chmod 600 "$blob" &&
    printf '%s %s %s %q\n' "$seq" "$h" "$meta" "$p" >>"$dir/manifest" &&
    [[ $(hash "$p") == "$h" && $(realpath -e -- "$p") == "$p" ]] ||
        { fail "backup or file changed $(quote "$p")"; return 1; }
}
remove_match() {
    local p=$1 h=$2
    hit "file $(quote "$p") sha256=$h"
    (( edit )) || return 0
    backup "$p" "$h" || return 1
    # Pin the directory before unlinking. Do not follow a changed parent.
    ( cd -P -- "${p%/*}" && [[ $PWD == "${p%/*}" && ! -L ${p##*/} && $(hash "./${p##*/}") == "$h" ]] &&
        rm -- "./${p##*/}" ) && done_one "quarantined $(quote "$p")" || fail "unlink $(quote "$p")"
}
matches() {
    local p=$1
    case ${p##*/} in
        .swd) grep -Fq 'ORBFILE=/usr/bin/.ob.arm' "$p" && grep -Fq 'gs-keep' "$p" && grep -Fq STARTPART "$p";;
        .gs-keep.sh) grep -Fq '.gs-keep.state' "$p" && grep -Fq 'DFUNC=' "$p" && grep -Fq 'GS_HOST=' "$p";;
        .ob.arm) grep -Fq 'defunct.dat' "$p" && grep -Fq '213.183.54.19' "$p" && grep -Fq '/cmd' "$p";;
        .r) grep -Fq '213.183.54.19:8081/pw' "$p" && grep -Fq '.pw.offset.' "$p";;
        seed) grep -Fq THC_ORIG_SSH "$p" && grep -Fq thc_set1 "$p";;
        .gs-detach.sh) grep -Fq 'gsocket portal installer' "$p" && grep -Fq '213.183.54.19' "$p";;
        .ssit-inst.sh) grep -Fq '213.183.54.19:8081/pw' "$p" && grep -Fq 'ssit-kernel' "$p";;
        swapd.service) grep -Eq '^ExecStart=/usr/bin/\.swd[[:space:]]*$' "$p" && grep -Fq 'Restart=always' "$p";;
        *.service) grep -Eq '^ExecStart=.*GS_ARGS=.*\.dat.*exec -a .*/(defunct|gs-db|gs-dbus|acpi|gs-netcat)([^a-zA-Z0-9_-]|$)' "$p";;
        *) return 1;;
    esac
}
artifact() {
    local p=$1 h
    regular "$p" || return 1
    h=$(hash "$p") || { fail "hash $(quote "$p")"; return 1; }
    if known "$h" || matches "$p"; then
        remove_match "$p" "$h"; return
    fi
    case ${p##*/} in
        acpi) if grep -aqE 'GSOCKET|GS_ARGS' "$p"; then review "possible modified acpi $(quote "$p")"; fi;;
        *) review "unknown $(quote "$p") sha256=$h";;
    esac
    return 1
}
secret() {
    local p=$1 h
    regular "$p" || return 0
    if [[ $(stat -c %s "$p") -le 1024 ]] && h=$(hash "$p"); then remove_match "$p" "$h"
    else review "check associated data $(quote "$p")"; fi
}
# No execution or decoding of suspect profile/cron text.
filter() {
    : >"$dir/removed" || return 1
    awk -v removed="$dir/removed" '
    function bad(s) {
        return (s ~ /[|]bash/ && s ~ /#1b5b324a50524e47[ \t]*>[ \t]*\/dev\/random[ \t]*# seed prng (ssit|defunct|gs-db|gs-dbus|acpi|gs-netcat)-kernel[ \t]*$/) ||
          (s ~ /^[ \t]*source[ \t]/ && s ~ /2>\/dev\/null[ \t]+#PRNGD[ \t]*$/) ||
          (s ~ /^[ \t]*\*[ \t]+\*[ \t]+\*[ \t]+\*[ \t]+\*[ \t]+bash[ \t]+[^ ]*\/\.gs-keep\.sh[ \t]+(2>\/dev\/null[ \t]+)?#gs-keep[ \t]*$/) ||
          (s ~ /^17 3 \* \* \* .*\/\.ob\.arm .*#ob-arm[ \t]*$/) ||
          (s ~ /GS_ARGS=/ && s ~ /exec -a/ && s ~ /\/(defunct|gs-db|gs-dbus|acpi|gs-netcat)([^a-zA-Z0-9_-]|$)/)
    }
    { if (bad($0)) { print NR > removed; pending=""; next }
      if (pending!="") print pending
      pending=""
      if ($0 ~ /^# DO NOT REMOVE THIS LINE\. SEED (PRNGD\.|PRNG\. #(defunct|gs-db|gs-dbus|acpi|gs-netcat)-kernel)$/) pending=$0
      else print
    } END { if(pending!="") print pending }' "$1"
}
sus='213\.183\.54\.19|archx86\.us|holdeum\.space|#ob-arm|#gs-keep|#PRNGD|\.config/prng/seed|\.ob\.arm|\.gs-keep|/\.swd|1b5b324a50524e47|GS_ARGS=|ssit-kernel|orban-keep|ptyspy'
# Write as the file owner, with the original directory pinned. Preserve metadata.
replace_config() (
    local p=$1 h=$2 new=$3 name=${1##*/} uid gid
    cd -P -- "${p%/*}" && [[ $PWD == "${p%/*}" && $(hash "./$name") == "$h" ]] || exit 1
    uid=$(stat -c %u "./$name") && gid=$(stat -c %g "./$name") || exit 1
    local -a cmd=()
    if [[ $uid != 0 ]]; then cmd=(setpriv --reuid="$uid" --regid="$gid" --clear-groups --no-new-privs); fi
    "${cmd[@]}" /bin/bash -p -c '
        set -eu
        t=$(mktemp .ir-XXXXXXXX)
        trap "rm -f -- $t" EXIT
        cat >"$t"
        cp --attributes-only --preserve=mode,ownership,xattr -- "$1" "$t"
        if [[ -e /sys/fs/selinux/enforce ]]; then chcon --reference="$1" "$t"; fi
        [[ ! -L $1 && $(sha256sum <"$1") == "$2  -" ]]
        mv -fT -- "$t" "$1"
    ' ir "./$name" "$h" < "$new"
)
config() {
    local p=$1 user=${2-} h source new=$dir/filtered rc
    regular "$p" || return
    grep -aqE "$sus" "$p"; rc=$?
    if ((rc==1)); then return; elif ((rc)); then fail "read $(quote "$p")"; return; fi
    source=$p
    if [[ -n $user ]]; then
        source=$dir/list
        if [[ ! $user =~ ^[a-zA-Z0-9_][a-zA-Z0-9_.-]*[$]?$ ]] || ! crontab -u "$user" -l > "$source" 2>/dev/null; then
            review "crontab unavailable $(quote "$p")"; return
        fi
    fi
    h=$(hash "$source") && filter "$source" >"$new" || { fail "filter $(quote "$p")"; return; }
    if grep -aqE "$sus" "$new"; then review "remaining lines $(quote "$p")"; fi
    if [[ -s $dir/removed ]]; then
        hit "startup lines $(quote "$p")"
        ((edit)) || return
        if [[ -n $user ]]; then
            backup "$p" "$(hash "$p")" || return
            if crontab -u "$user" -l 2>/dev/null | cmp -s - "$source" && crontab -u "$user" "$new" 2>/dev/null; then
                done_one "crontab $user"
            else fail "crontab $user"; fi
        else
            backup "$p" "$h" || return
            if replace_config "$p" "$h" "$new"; then done_one "edited $(quote "$p")"
            else fail "edit $(quote "$p")"; fi
        fi
    fi
}

units() {
    local n d p link h active target props changed=0
    local -a dirs=(/etc/systemd/system /usr/lib/systemd/system /usr/bin /run/systemd/system)
    [[ -L /lib ]] || dirs+=(/lib/systemd/system)
    for n in swapd defunct gs-db gs-dbus acpi gs-netcat; do
        active=0
        for d in "${dirs[@]}"; do
            p=$d/$n.service
            [[ -L $p ]] && continue
            regular "$p" || continue
            if ! matches "$p"; then review "unverified unit $p"; continue; fi
            h=$(hash "$p") || { fail "hash $p"; continue; }
            if ((edit && !active)) && [[ -d /run/systemd/system ]]; then
                props=$(timeout 15 systemctl show -p FragmentPath -p ExecStop -p ExecStopPost -p DropInPaths "$n.service" 2>/dev/null) || { fail "systemd query $n"; continue; }
                target=$(awk -F= '$1=="FragmentPath"{print $2}' <<<"$props")
                if [[ -n $target && $(realpath -e "$target") != "$p" ]] || grep -Eq '^(ExecStop|ExecStopPost|DropInPaths)=.+' <<<"$props"; then
                    review "unexpected systemd configuration $n"; continue
                fi
                if [[ -n $target ]]; then
                    timeout 30 systemctl stop "$n.service" >/dev/null 2>&1 || { fail "stop $n"; continue; }
                    done_one "stopped $n.service"
                fi
            fi
            active=1
            for link in /etc/systemd/system/{,multi-user.target.wants/}"$n.service" /run/systemd/system/{,multi-user.target.wants/}"$n.service"; do
                [[ -L $link && $(realpath -e "$link" 2>/dev/null) == "$p" ]] || continue
                hit "unit link $link"
                if ((edit)); then
                    printf 'LINK %q %q\n' "$link" "$(readlink "$link")" >> "$dir/manifest" && rm -- "$link" && done_one "unlinked $link" || fail "$link"
                fi
            done
            remove_match "$p" "$h" && changed=1
            [[ $n == swapd ]] || secret "$d/$n.dat"
        done
        for link in /etc/systemd/system/{,multi-user.target.wants/}"$n.service"; do
            [[ ! -L $link || $(readlink "$link") == /dev/null ]] || { ((active)) || review "check unit link $link"; }
        done
    done
    if ((edit && changed)) && [[ -d /run/systemd/system ]]; then
        timeout 30 systemctl daemon-reload >/dev/null 2>&1 && done_one 'systemd reload' || fail 'systemd reload'
    fi
}
mounts() {
    local path
    while read -r path; do
        [[ $path =~ ^/proc/[1-9][0-9]*$ ]] || continue
        if [[ $path -ef /dev/shm ]]; then
            hit "hidden PID $path (same inode as /dev/shm)"
            if ((edit)); then
                [[ $path -ef /dev/shm ]] && umount -i -- "$path" && done_one "unmounted $path" || fail "unmount $path"
            fi
        else review "other PID mount $path"; fi
    done < <(awk '$5 ~ /^\/proc\/[0-9]+$/ {print $5}' /proc/self/mountinfo)
}
processes() {
    local proc pid exe base h arg sig start now comm size
    local -a args
    for proc in /proc/[0-9]*; do
        pid=${proc##*/}
        [[ $pid != 1 && $pid != $$ && $pid != "$BASHPID" ]] || continue
        IFS= read -r start 2>/dev/null <"$proc/stat" || continue
        start=${start##*) }
        exe=$(readlink "$proc/exe" 2>/dev/null) || continue
        base=${exe%" (deleted)"}; base=${base##*/}; sig=
        case $base in
            bash|sh|dash)
                args=()
                mapfile -d '' -n 3 -t args 2>/dev/null <"$proc/cmdline" || continue
                arg=${args[1]-}
                case $arg in
                    /usr/bin/.swd|/usr/bin/.ob.arm|/usr/bin/.gs-keep.sh|*/.config/htop/.ob.arm|*/.config/htop/.gs-keep.sh|/tmp/.gs-detach.sh|/dev/shm/.ssit-inst.sh)
                        if [[ $arg == /* && -f $arg && ! -L $arg ]] && matches "$arg"; then sig="script $(quote "$arg")"
                        else review "unverified script pid=$pid"; fi;;
                esac;;
            *)
                IFS= read -r comm 2>/dev/null <"$proc/comm" || continue
                case "$base:$comm" in
                    defunct:*|.ob:*|orban:*|gs-db:*|gs-dbus:*|acpi:*|ptyspy_bin.*:*|*:orban|*:exe|memfd:*|exe:*) ;;
                    gs-netcat:*)
                        if [[ $exe != */.config/gsocket/bin/gs-netcat || ! -f ${exe%/.config/*}/.config/htop/.gs-keep.sh ]] ||
                            ! matches "${exe%/.config/*}/.config/htop/.gs-keep.sh"; then
                            review "dual-use gs-netcat pid=$pid"; continue
                        fi;;
                    *) continue;;
                esac
                size=$(stat -Lc %s "$proc/exe" 2>/dev/null) || continue
                if ((size<=33554432)) && h=$(hash "$proc/exe") && known "$h"; then sig="sha256=$h"
                elif [[ $base != acpi ]]; then review "unverified pid=$pid exe=$(quote "$exe")"; fi;;
        esac
        if [[ -n $sig ]]; then
            hit "pid=$pid $sig"
            if ((edit)); then
                IFS= read -r now 2>/dev/null <"$proc/stat" || continue
                now=${now##*) }
                start=$(awk '{print $20}' <<<"$start"); now=$(awk '{print $20}' <<<"$now")
                if [[ $start =~ ^[0-9]+$ && $start == "$now" && $(readlink "$proc/exe" 2>/dev/null) == "$exe" ]]; then
                    kill -KILL "$pid" 2>/dev/null && done_one "terminated pid=$pid" || { [[ ! -d $proc ]] || fail "kill pid=$pid"; }
                else review "PID changed $pid"; fi
            fi
        fi
    done
}
spy() {
    local d=$1 p link=$1/ssh h
    [[ -d $d ]] || return 0
    [[ $(realpath -e "$d") == "$d" ]] || { review "redirected $(quote "$d")"; return; }
    if [[ -L $link && $(readlink "$link") == ptyspy_bin.* ]]; then
        hit "ssh-it link $(quote "$link")"
        if ((edit)); then
            printf 'LINK %q %q\n' "$link" "$(readlink "$link")" >>"$dir/manifest" &&
                (cd -P "$d" && [[ $PWD == "$d" && -L ssh ]] && rm -- ssh) && done_one "removed ssh-it link" || fail 'ssh-it link'
        fi
    fi
    artifact "$d/seed"
    if artifact "$d/.r"; then
        p=$d/.r.b64
        if regular "$p"; then
            if base64 -d "$p" 2>/dev/null | grep -F '213.183.54.19:8081/pw' >/dev/null; then
                h=$(hash "$p") && remove_match "$p" "$h" || fail 'reporter copy'
            else review "reporter copy $(quote "$p")"; fi
        fi
    elif [[ -e $d/.r.b64 ]]; then review "reporter copy $(quote "$d")"; fi
    for p in "$d"/ptyspy_bin.*; do artifact "$p"; done
    for p in "$d"/*.log; do review "possible captured credentials $(quote "$p")"; done
}
bins() {
    local d=$1 n
    [[ -d $d ]] || return 0
    for n in .swd .gs-keep.sh .ob.arm .ob defunct gs-dbus gs-db acpi; do
        if artifact "$d/$n"; then
            case $n in defunct|gs-dbus|gs-db|acpi) secret "$d/$n.dat"; secret "/etc/$n.dat";; esac
        elif [[ -f $d/$n.dat ]]; then review "orphan data $(quote "$d/$n.dat")"; fi
    done
}
files() {
    local p d u x uid gid info home shell
    local -a homes=(/root /home/*)
    while IFS=: read -r u x uid gid info home shell; do
        [[ $home == /* && $home != / && -d $home ]] || continue
        case $home in /root|/home/*) [[ ${home#/home/} == */* && $home != /root ]] || continue;; esac
        homes+=("$home")
    done </etc/passwd
    for p in /var/spool/cron/{*,crontabs/*,tabs/*} /etc/{crontabs,cron/crontabs}/*; do
        [[ -f $p ]] && config "$p" "${p##*/}"
    done
    for p in /etc/{profile,bash.bashrc,bashrc,zsh/zshrc,rc.local,rc.d/rc.local,crontab,anacrontab} /etc/{profile.d,cron.d}/*; do
        [[ -f $p ]] && config "$p"
    done
    for d in "${homes[@]}"; do
        [[ -d $d ]] || continue
        for p in "$d"/{.bashrc,.profile,.bash_profile,.bash_login,.zshrc,.zprofile}; do config "$p"; done
        p=$d/.config/gsocket/bin/gs-netcat
        if [[ -e $p ]]; then
            if [[ -f $d/.config/htop/.gs-keep.sh ]] && matches "$d/.config/htop/.gs-keep.sh"; then
                if artifact "$p"; then secret "$d/.config/gsocket/defunct.dat"; fi
            else review "dual-use tool $(quote "$p")"; fi
        fi
        bins "$d/.config/htop"
        spy "$d/.config/prng"
    done
    for d in /usr/bin /dev/shm /tmp/.gsusr-[0-9]*; do bins "$d"; done
    for d in /dev/shm/.prng/u-* /tmp/.prng/u-*; do spy "$d"; done
    artifact /tmp/.gs-detach.sh
    artifact /dev/shm/.ssit-inst.sh
    for p in /dev/shm/{.gs-r2.sh,.gs-install.log,.gs-keep.state,.ob-live,.creds.last,.pw.offset.*} /tmp/{.cmd.sh,.nuke.sh,.upd.sh,.cmdout.json}; do
        [[ ! -e $p ]] || log "TRACE $(quote "$p")"
    done
}
network() {
    local data
    if data=$(ss -Hnt 2>/dev/null); then
        if grep -Eq '(^|[^0-9])213\.183\.54\.19:' <<< "$data"; then review 'TCP connection 213.183.54.19'; fi
    else review 'TCP scan unavailable'; fi
}
scan() {
    hits=0; reviews=0
    mounts
    units
    processes
    files
    network
    rm -f -- "$dir/list" "$dir/filtered" "$dir/removed" || fail 'scratch cleanup'
    log "SUMMARY matches=$hits review=$reviews changes=$changes errors=$errors"
}
if [[ $mode == clean ]]; then
    edit=1
    log 'CLEAN isolate network first; active sessions may disconnect'
    scan
    edit=0
    log 'RESCAN after 65s (watchdog/cron interval)'
    sleep 65
    scan
else
    scan
fi
if ((errors)); then log 'INCOMPLETE'; exit 2; fi
if ((hits || reviews)); then log 'ATTENTION findings remain'; exit 1; fi
log 'No remaining matches in checked locations. Rebuild compromised systems.'
exit 0
