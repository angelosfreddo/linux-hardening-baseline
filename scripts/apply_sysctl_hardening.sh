#!/usr/bin/env bash
# ==============================================================================
# apply_sysctl_hardening.sh - Safe Kernel Network Hardening Script
# ==============================================================================
# Backs up existing /etc/sysctl.d/ configurations and writes a hardened baseline
# drop-in file (/etc/sysctl.d/99-hardening-baseline.conf).
#
# SAFETY DEFAULTS:
#   - Runs in --dry-run mode by DEFAULT (makes zero changes).
#   - Requires --apply to actually back up, write, and reload sysctl settings.
#   - Requires root privileges only when --apply is specified.
#
# Usage:
#   ./scripts/apply_sysctl_hardening.sh [--dry-run]
#   sudo ./scripts/apply_sysctl_hardening.sh --apply [--backup-dir DIR]
# ==============================================================================

set -euo pipefail
IFS=$'\n\t'

MODE="dry-run"
TARGET_FILE="/etc/sysctl.d/99-hardening-baseline.conf"
BACKUP_ROOT="/var/backups/linux-hardening-baseline"

usage() {
    cat <<'EOF'
Usage: apply_sysctl_hardening.sh [OPTIONS]

Applies hardened kernel network parameters via /etc/sysctl.d/.
By default, runs in --dry-run mode and makes NO changes to the system.

Options:
  --dry-run             Preview planned changes without modifying the host (default)
  --apply               Back up /etc/sysctl.d/, write baseline config, and apply via sysctl
  --backup-dir DIR      Directory root for sysctl backups (default: /var/backups/linux-hardening-baseline)
  --config-file PATH    Target sysctl drop-in path (default: /etc/sysctl.d/99-hardening-baseline.conf)
  -h, --help            Show this help message and exit
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --dry-run)
            MODE="dry-run"
            shift
            ;;
        --apply)
            MODE="apply"
            shift
            ;;
        --backup-dir)
            if [[ $# -lt 2 || -z "$2" ]]; then
                printf 'Error: --backup-dir requires a directory argument.\n' >&2
                exit 2
            fi
            BACKUP_ROOT="$2"
            shift 2
            ;;
        --config-file)
            if [[ $# -lt 2 || -z "$2" ]]; then
                printf 'Error: --config-file requires a file path argument.\n' >&2
                exit 2
            fi
            TARGET_FILE="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            printf 'Error: Unknown argument: %s\n' "$1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

# Ordered list of key=value kernel network hardening parameters
readonly SYSCTL_PARAMS=(
    # Reverse Path Filtering (strict anti-spoofing)
    "net.ipv4.conf.all.rp_filter=1"
    "net.ipv4.conf.default.rp_filter=1"

    # Disable IPv4 ICMP redirect acceptance and sending (mitigates MITM routing attacks)
    "net.ipv4.conf.all.accept_redirects=0"
    "net.ipv4.conf.default.accept_redirects=0"
    "net.ipv4.conf.all.secure_redirects=0"
    "net.ipv4.conf.default.secure_redirects=0"
    "net.ipv4.conf.all.send_redirects=0"
    "net.ipv4.conf.default.send_redirects=0"

    # Disable IPv6 ICMP redirects and router advertisements on static hosts
    "net.ipv6.conf.all.accept_redirects=0"
    "net.ipv6.conf.default.accept_redirects=0"
    "net.ipv6.conf.all.accept_ra=0"
    "net.ipv6.conf.default.accept_ra=0"

    # Enable TCP SYN cookies (SYN flood mitigation) and RFC 1337 protection
    "net.ipv4.tcp_syncookies=1"
    "net.ipv4.tcp_rfc1337=1"

    # Disable source routing for IPv4 and IPv6
    "net.ipv4.conf.all.accept_source_route=0"
    "net.ipv4.conf.default.accept_source_route=0"
    "net.ipv6.conf.all.accept_source_route=0"
    "net.ipv6.conf.default.accept_source_route=0"

    # Log packets with impossible/spoofed source addresses (martians)
    "net.ipv4.conf.all.log_martians=1"
    "net.ipv4.conf.default.log_martians=1"

    # Ignore broadcast pings and bogus ICMP error responses
    "net.ipv4.icmp_echo_ignore_broadcasts=1"
    "net.ipv4.icmp_ignore_bogus_error_responses=1"
)

generate_sysctl_content() {
    cat <<'EOF'
# ==============================================================================
# Managed by linux-hardening-baseline (apply_sysctl_hardening.sh)
# Hardened Kernel Network Parameters for Debian / Ubuntu Servers
# ==============================================================================

# --- Anti-Spoofing (Reverse Path Filtering) ---
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1

# --- Disable ICMP Redirects (IPv4 & IPv6) ---
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_ra = 0
net.ipv6.conf.default.accept_ra = 0

# --- SYN Flood & TCP Hardening ---
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_rfc1337 = 1

# --- Disable Source Routing (IPv4 & IPv6) ---
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0

# --- Log Martian Packets & Harden ICMP ---
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
EOF
}

get_current_sysctl_value() {
    local key="$1"
    if command -v sysctl >/dev/null 2>&1; then
        sysctl -n "$key" 2>/dev/null || printf 'unavailable'
    else
        printf 'unavailable'
    fi
}

run_dry_run() {
    local timestamp
    timestamp="$(date -u '+%Y%m%dT%H%M%SZ')"

    printf '==============================================================\n'
    printf '  Kernel Network Hardening [DRY-RUN MODE - NO CHANGES MADE]\n'
    printf '==============================================================\n'
    printf 'Planned backup path : %s/sysctl-%s\n' "$BACKUP_ROOT" "$timestamp"
    printf 'Planned target file : %s\n\n' "$TARGET_FILE"

    printf '%-45s %-12s %-12s %s\n' "PARAMETER" "CURRENT" "DESIRED" "STATUS"
    printf '%-45s %-12s %-12s %s\n' "---------------------------------------------" "------------" "------------" "-----------"

    local pair key desired current status
    for pair in "${SYSCTL_PARAMS[@]}"; do
        key="${pair%%=*}"
        desired="${pair#*=}"
        current="$(get_current_sysctl_value "$key")"

        if [[ "$current" == "$desired" ]]; then
            status="UNCHANGED"
        elif [[ "$current" == "unavailable" ]]; then
            status="WOULD_SET"
        else
            status="WOULD_CHANGE"
        fi

        printf '%-45s %-12s %-12s %s\n' "$key" "$current" "$desired" "$status"
    done

    printf '\nDry-run complete. Re-run with `sudo %s --apply` to back up and apply.\n' "$0"
}

run_apply() {
    if [[ $EUID -ne 0 ]]; then
        printf 'Error: --apply requires root privileges. Re-run using sudo.\n' >&2
        exit 1
    fi

    if ! command -v sysctl >/dev/null 2>&1; then
        printf 'Error: sysctl command not found on this host.\n' >&2
        exit 1
    fi

    local timestamp backup_dir tmp_file
    timestamp="$(date -u '+%Y%m%dT%H%M%SZ')"
    backup_dir="${BACKUP_ROOT}/sysctl-${timestamp}"

    printf 'Creating backup directory: %s\n' "$backup_dir"
    install -d -m 0700 "$backup_dir"

    if [[ -d /etc/sysctl.d ]]; then
        cp -a /etc/sysctl.d "${backup_dir}/sysctl.d"
        printf 'Backed up /etc/sysctl.d/ -> %s/sysctl.d\n' "$backup_dir"
    fi

    if [[ -f /etc/sysctl.conf ]]; then
        cp -a /etc/sysctl.conf "${backup_dir}/sysctl.conf"
        printf 'Backed up /etc/sysctl.conf -> %s/sysctl.conf\n' "$backup_dir"
    fi

    local target_dir
    target_dir="$(dirname "$TARGET_FILE")"
    install -d -m 0755 "$target_dir"

    tmp_file="$(mktemp)"
    trap 'rm -f "${tmp_file:-}"' EXIT

    generate_sysctl_content > "$tmp_file"
    install -m 0644 -o root -g root "$tmp_file" "$TARGET_FILE"
    printf 'Wrote hardened sysctl baseline to: %s\n' "$TARGET_FILE"

    printf 'Applying sysctl parameters via sysctl --system...\n'
    sysctl --system

    printf '\nVerifying applied kernel network parameters:\n'
    local pair key desired actual mismatches=0
    for pair in "${SYSCTL_PARAMS[@]}"; do
        key="${pair%%=*}"
        desired="${pair#*=}"
        actual="$(get_current_sysctl_value "$key")"
        if [[ "$actual" == "$desired" ]]; then
            printf '  [OK]   %s = %s\n' "$key" "$actual"
        else
            printf '  [WARN] %s = %s (expected %s; verify IPv6/kernel support)\n' "$key" "$actual" "$desired"
            mismatches=$((mismatches + 1))
        fi
    done

    printf '\nHardening applied. Backup stored at: %s\n' "$backup_dir"
    if [[ "$mismatches" -gt 0 ]]; then
        printf 'Notice: %d parameter(s) did not match expected values (e.g., if IPv6 is disabled).\n' "$mismatches"
    fi
}

if [[ "$MODE" == "apply" ]]; then
    run_apply
else
    run_dry_run
fi
