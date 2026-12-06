#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Install/uninstall the run-only cf-probe binary on Linux, macOS, FreeBSD and other POSIX systems.
set -euo pipefail

PROG=${0##*/}
ACTION=install
BINARY=${CFSM_BINARY:-./cf-probe}
PREFIX=
CONFIG_DIR=
INSTANCE=
KEEP_CONFIG=0
declare -A CFG=()

usage() {
    cat <<EOF
Usage: $PROG [install|uninstall|start|stop|restart|status] [options]

Options:
  --binary=PATH          run-only cf-probe binary (default: ./cf-probe)
  --prefix=DIR           install directory (default: /usr/local/bin or \$HOME/bin)
  --config-dir=DIR       config directory (default: /etc/config/cf-probe or \$HOME/.cf-probe)
  --instance=NAME        named instance suffix
  --keep-config          do not delete config/traffic on uninstall
  -id=ID -secret=SECRET -url=URL [other install options]
                         same KEY=value install arguments as the old Go binary
  -h|--help              show this help

Service managers: systemd, OpenRC, procd (OpenWrt), launchd (macOS), rc.d (FreeBSD).
EOF
}

die() { printf '%s: %s\n' "$PROG" "$*" >&2; exit 1; }
log() { printf '%s: %s\n' "$PROG" "$*"; }

config_key() {
    case "$1" in
        id) echo SERVER_ID ;;
        secret) echo SECRET ;;
        url) echo WORKER_URL ;;
        name) echo NAME ;;
        interval|report_interval) echo REPORT_INTERVAL ;;
        collect_interval|collect) echo COLLECT_INTERVAL ;;
        ct) echo CT_NODE ;;
        cu) echo CU_NODE ;;
        cm) echo CM_NODE ;;
        bd) echo BD_NODE ;;
        node_1|node_2|node_3|node_4) echo "$(echo "$1" | tr '[:lower:]' '[:upper:]')" ;;
        interface|iface|interfaces) echo INTERFACE ;;
        reset_day) echo RESET_DAY ;;
        connection_mode) echo CONNECTION_MODE ;;
        ping_mode) echo PING_MODE ;;
        ping_source) echo PING_SOURCE ;;
        ua) echo UA ;;
        auto_update) echo AUTO_UPDATE ;;
        *) echo "" ;;
    esac
}

set_arg() {
    local raw=$1 key value
    key=${raw%%=*}
    while [[ $key == -* ]]; do key=${key#-}; done
    value=${raw#*=}
    if [[ $raw != *=* ]]; then value=1; fi
    case "$key" in
        binary) BINARY=$value ;;
        prefix) PREFIX=$value ;;
        config-dir) CONFIG_DIR=$value ;;
        instance) INSTANCE=$value ;;
        keep-config) KEEP_CONFIG=1 ;;
        h|help) usage; exit 0 ;;
        install|uninstall|start|stop|restart|status) ACTION=$key ;;
        rx_correction|tx_correction|install-ghproxy|install-version) ;;
        *) local mapped; mapped=$(config_key "$key"); [[ -n $mapped ]] || die "unknown option: $raw"; CFG[$mapped]=$value ;;
    esac
}

while (($#)); do
    case "$1" in
        install|uninstall|start|stop|restart|status) ACTION=$1; shift ;;
        -*) set_arg "$1"; shift ;;
        *) die "unexpected argument: $1" ;;
    esac
done

SERVICE_BASE=cf-probe
[[ -n $INSTANCE ]] && SERVICE_BASE="cf-probe-$INSTANCE"
ROOT=0
[[ $(id -u) -eq 0 ]] && ROOT=1
[[ -n $PREFIX ]] || PREFIX=$([[ $ROOT -eq 1 ]] && echo /usr/local/bin || echo "$HOME/bin")
[[ -n $CONFIG_DIR ]] || CONFIG_DIR=$([[ $ROOT -eq 1 ]] && echo "/etc/config/$SERVICE_BASE" || echo "$HOME/.$SERVICE_BASE")
BINARY_PATH="$PREFIX/$SERVICE_BASE"
CONFIG_FILE="$CONFIG_DIR/config.conf"
TRAFFIC_FILE="$CONFIG_DIR/traffic.dat"

unescape_value() {
    local v=$1
    v=${v//\\\\/\\}
    v=${v//\\\"/\"}
    printf '%s' "$v"
}

escape_value() {
    local v=$1
    v=${v//\\/\\\\}
    v=${v//\"/\\\"}
    printf '%s' "$v"
}

read_config() {
    [[ -f $CONFIG_FILE ]] || return 0
    local line k v
    while IFS= read -r line; do
        [[ $line == *=* ]] || continue
        k=${line%%=*}
        v=${line#*=\"}
        v=${v%\"}
        CFG[$k]=$(unescape_value "$v")
    done < "$CONFIG_FILE"
}

write_config() {
    mkdir -p "$CONFIG_DIR"
    local tmp="$CONFIG_FILE.tmp.$$"
    : > "$tmp"
    local k
    while IFS= read -r k; do
        printf '%s="%s"\n' "$k" "$(escape_value "${CFG[$k]}")" >> "$tmp"
    done < <(printf '%s\n' "${!CFG[@]}" | sort)
    chmod 600 "$tmp"
    mv -f "$tmp" "$CONFIG_FILE"
}

service_manager() {
    local os; os=$(uname -s)
    if [[ $os == Darwin ]]; then echo launchd; return; fi
    if [[ $os == FreeBSD ]]; then echo freebsd; return; fi
    if [[ -f /etc/openwrt_release || -x /sbin/procd ]]; then echo procd; return; fi
    if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then echo systemd; return; fi
    if command -v rc-service >/dev/null 2>&1; then echo openrc; return; fi
    echo background
}

unit_path() {
    case "$(service_manager)" in
        systemd) [[ $ROOT -eq 1 ]] && echo "/etc/systemd/system/$SERVICE_BASE.service" || echo "$HOME/.config/systemd/user/$SERVICE_BASE.service" ;;
        openrc|procd) [[ $ROOT -eq 1 ]] && echo "/etc/init.d/$SERVICE_BASE" || echo "$HOME/.init.d/$SERVICE_BASE" ;;
        launchd) [[ $ROOT -eq 1 ]] && echo "/Library/LaunchDaemons/$SERVICE_BASE.plist" || echo "$HOME/Library/LaunchAgents/$SERVICE_BASE.plist" ;;
        freebsd) echo "/usr/local/etc/rc.d/$SERVICE_BASE" ;;
        *) echo "" ;;
    esac
}

write_service() {
    local mgr; mgr=$(service_manager)
    local unit; unit=$(unit_path)
    [[ -n $unit ]] || return 0
    mkdir -p "$(dirname "$unit")"
    case "$mgr" in
        systemd)
            cat > "$unit" <<EOF
[Unit]
Description=cfsm-agent-c ($SERVICE_BASE)
After=network-online.target
Wants=network-online.target
[Service]
Type=simple
ExecStart=$BINARY_PATH run -config=$CONFIG_FILE -traffic=$TRAFFIC_FILE
Restart=always
RestartSec=5
[Install]
WantedBy=multi-user.target
EOF
            ;;
        openrc)
            cat > "$unit" <<EOF
#!/bin/sh
### BEGIN INIT INFO
# Provides: $SERVICE_BASE
# Required-Start: \$network
# Default-Start: 2 3 4 5
# Default-Stop: 0 1 6
### END INIT INFO
command="$BINARY_PATH"
command_args="run -config=$CONFIG_FILE -traffic=$TRAFFIC_FILE"
pidfile="/run/$SERVICE_BASE.pid"
start() { start-stop-daemon --start --background --make-pidfile --pidfile "\$pidfile" --exec "\$command" -- \$command_args; }
stop() { start-stop-daemon --stop --pidfile "\$pidfile"; }
case "\$1" in
  start) start ;;
  stop) stop ;;
  restart) stop; start ;;
  status) start-stop-daemon --status --pidfile "\$pidfile" ;;
  *) echo "usage: \$0 {start|stop|restart|status}"; exit 2 ;;
esac
EOF
            chmod 755 "$unit"
            ;;
        procd)
            cat > "$unit" <<EOF
#!/bin/sh /etc/rc.common
START=95
start() {
  procd_open_instance
  procd_set_param command "$BINARY_PATH" run -config=$CONFIG_FILE -traffic=$TRAFFIC_FILE
  procd_set_param respawn
  procd_close_instance
}
EOF
            chmod 755 "$unit"
            ;;
        launchd)
            cat > "$unit" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>$SERVICE_BASE</string>
  <key>ProgramArguments</key><array>
    <string>$BINARY_PATH</string><string>run</string>
    <string>-config=$CONFIG_FILE</string><string>-traffic=$TRAFFIC_FILE</string>
  </array>
  <key>KeepAlive</key><true/>
  <key>RunAtLoad</key><true/>
</dict></plist>
EOF
            ;;
        freebsd)
            cat > "$unit" <<EOF
#!/bin/sh
. /etc/rc.subr
name=$SERVICE_BASE
rcvar=${SERVICE_BASE}_enable
command="$BINARY_PATH"
command_args="run -config=$CONFIG_FILE -traffic=$TRAFFIC_FILE"
load_rc_config \$name
run_rc_command "\$1"
EOF
            chmod 755 "$unit"
            ;;
    esac
}

ctl() {
    local action=$1 mgr unit
    mgr=$(service_manager)
    unit=$(unit_path)
    case "$mgr" in
        systemd)
            if [[ $ROOT -eq 1 ]]; then
                systemctl "$action" "$SERVICE_BASE.service" >/dev/null 2>&1 || true
            else
                systemctl --user "$action" "$SERVICE_BASE.service" >/dev/null 2>&1 || true
            fi
            ;;
        openrc) command -v rc-service >/dev/null 2>&1 && rc-service "$SERVICE_BASE" "$action" >/dev/null 2>&1 || true ;;
        procd) [[ -x $unit ]] && "$unit" "$action" >/dev/null 2>&1 || true ;;
        launchd)
            if [[ $action == start ]]; then launchctl bootstrap system "$unit" >/dev/null 2>&1 || launchctl bootstrap "gui/$(id -u)" "$unit" >/dev/null 2>&1 || true
            elif [[ $action == stop ]]; then launchctl bootout system "$unit" >/dev/null 2>&1 || launchctl bootout "gui/$(id -u)" "$unit" >/dev/null 2>&1 || true
            fi
            ;;
        freebsd) command -v service >/dev/null 2>&1 && service "$SERVICE_BASE" "$action" >/dev/null 2>&1 || true ;;
        background) log "service manager not detected; run manually: $BINARY_PATH run -config=$CONFIG_FILE" ;;
    esac
}

do_install() {
    [[ -x $BINARY ]] || die "binary not found or not executable: $BINARY (set CFSM_BINARY or --binary)"
    read_config
    [[ ${#CFG[@]} -gt 0 ]] || die "no configuration supplied (at least -secret and -url are required)"
    mkdir -p "$PREFIX"
    install -m 755 "$BINARY" "$BINARY_PATH"
    write_config
    write_service
    case "$(service_manager)" in
        systemd)
            if [[ $ROOT -eq 1 ]]; then systemctl daemon-reload; systemctl enable "$SERVICE_BASE.service" >/dev/null; else systemctl --user daemon-reload; systemctl --user enable "$SERVICE_BASE.service" >/dev/null; fi
            ;;
        openrc) rc-update add "$SERVICE_BASE" default >/dev/null 2>&1 || true ;;
        procd) /etc/init.d/$SERVICE_BASE enable >/dev/null 2>&1 || true ;;
        freebsd) sysrc "${SERVICE_BASE}_enable=YES" >/dev/null 2>&1 || true ;;
    esac
    ctl start
    log "installed binary=$BINARY_PATH config=$CONFIG_FILE service=$(service_manager)"
}

do_uninstall() {
    ctl stop
    case "$(service_manager)" in
        systemd) [[ $ROOT -eq 1 ]] && systemctl disable "$SERVICE_BASE.service" >/dev/null 2>&1 || systemctl --user disable "$SERVICE_BASE.service" >/dev/null 2>&1 || true ;;
        openrc) rc-update del "$SERVICE_BASE" default >/dev/null 2>&1 || true ;;
        procd) [[ -x $(unit_path) ]] && "$(unit_path)" disable >/dev/null 2>&1 || true ;;
        freebsd) sysrc "${SERVICE_BASE}_enable=NO" >/dev/null 2>&1 || true ;;
    esac
    [[ -n $(unit_path) ]] && rm -f "$(unit_path)"
    rm -f "$BINARY_PATH"
    if [[ $KEEP_CONFIG -eq 0 ]]; then
        rm -f "$CONFIG_FILE" "$TRAFFIC_FILE"
        rmdir "$CONFIG_DIR" 2>/dev/null || true
    fi
    log "uninstalled $SERVICE_BASE"
}

case "$ACTION" in
    install) do_install ;;
    uninstall) do_uninstall ;;
    start|stop|restart|status) ctl "$ACTION" ;;
    *) die "unknown action: $ACTION" ;;
esac
