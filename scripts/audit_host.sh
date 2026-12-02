#!/usr/bin/env bash
# ==============================================================================
# audit_host.sh - Read-Only Linux Security Baseline Auditor (Debian / Ubuntu)
# ==============================================================================
# Performs a safe, strictly read-only audit of host security controls and prints
# a structured report. Makes ZERO modifications to the operating system.
#
# Checks performed:
#   1. Non-root accounts with UID 0
#   2. World-writable files under /etc
#   3. Permissions and ownership on critical files (/etc/shadow, /etc/passwd, /etc/sudoers)
#   4. SUID and SGID binaries on local filesystems
#   5. /etc/fstab mount flags (noexec, nosuid, nodev) on sensitive mount points
#   6. SSH daemon settings (PermitRootLogin, PasswordAuthentication)
#   7. Active firewall status (nftables, ufw, iptables)
#
# Usage:
#   ./scripts/audit_host.sh [--no-color] [--help]
# ==============================================================================

set -euo pipefail
IFS=$'\n\t'

USE_COLOR=true
PASS_COUNT=0
WARN_COUNT=0
FAIL_COUNT=0
INFO_COUNT=0

# --- CLI Argument Parsing ---
usage() {
    cat <<'EOF'
Usage: audit_host.sh [OPTIONS]

Read-only security audit script for Debian/Ubuntu Linux servers.
Makes zero modifications to the host.

Options:
  --no-color    Disable ANSI color output
  -h, --help    Show this help message and exit
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --no-color)
            USE_COLOR=false
            shift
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

if [[ ! -t 1 ]]; then
    USE_COLOR=false
fi

if [[ "$USE_COLOR" == true ]]; then
    C_GREEN='\033[0;32m'
    C_YELLOW='\033[0;33m'
    C_RED='\033[0;31m'
    C_BLUE='\033[0;34m'
    C_BOLD='\033[1m'
    C_RESET='\033[0m'
else
    C_GREEN=''
    C_YELLOW=''
    C_RED=''
    C_BLUE=''
    C_BOLD=''
    C_RESET=''
fi

# --- Reporting Helpers ---
print_section() {
    printf '\n%b=== %s ===%b\n' "$C_BOLD" "$1" "$C_RESET"
}

log_pass() {
    PASS_COUNT=$((PASS_COUNT + 1))
    printf '  %b[PASS]%b %s\n' "$C_GREEN" "$C_RESET" "$1"
}

log_warn() {
    WARN_COUNT=$((WARN_COUNT + 1))
    printf '  %b[WARN]%b %s\n' "$C_YELLOW" "$C_RESET" "$1"
}

log_fail() {
    FAIL_COUNT=$((FAIL_COUNT + 1))
    printf '  %b[FAIL]%b %s\n' "$C_RED" "$C_RESET" "$1"
}

log_info() {
    INFO_COUNT=$((INFO_COUNT + 1))
    printf '  %b[INFO]%b %s\n' "$C_BLUE" "$C_RESET" "$1"
}

# --- Check 1: Non-Root UID 0 Accounts ---
check_uid_zero_accounts() {
    print_section "1. Non-Root UID 0 Accounts"

    if [[ ! -r /etc/passwd ]]; then
        log_warn "Cannot read /etc/passwd on this system."
        return
    fi

    local non_root_uid0
    non_root_uid0="$(awk -F: '($3 == 0 && $1 != "root") { print $1 }' /etc/passwd || true)"

    if [[ -z "$non_root_uid0" ]]; then
        log_pass "Only 'root' has UID 0 in /etc/passwd."
    else
        log_fail "Unauthorized non-root UID 0 account(s) detected: $(printf '%s' "$non_root_uid0" | tr '\n' ', ' | sed 's/, $//')"
    fi
}

# --- Check 2: World-Writable Files in /etc ---
check_world_writable_etc() {
    print_section "2. World-Writable Files in /etc"

    if [[ ! -d /etc ]]; then
        log_warn "Directory /etc not found."
        return
    fi

    local ww_files
    ww_files="$(find /etc -xdev -type f -perm -0002 2>/dev/null || true)"

    if [[ -z "$ww_files" ]]; then
        log_pass "No world-writable files found in /etc."
    else
        local count
        count="$(printf '%s\n' "$ww_files" | wc -l | tr -d ' ')"
        log_fail "Found ${count} world-writable file(s) in /etc:"
        while IFS= read -r filepath; do
            [[ -n "$filepath" ]] && printf '         - %s\n' "$filepath"
        done <<< "$ww_files"
    fi
}

# --- Check 3: Critical File Permissions ---
check_single_file_perm() {
    local filepath="$1"
    local allowed_modes_regex="$2"
    local expected_desc="$3"

    if [[ ! -e "$filepath" ]]; then
        log_info "${filepath} does not exist on this host."
        return
    fi

    local mode owner group
    if stat -c '%a %U %G' "$filepath" >/dev/null 2>&1; then
        read -r mode owner group < <(stat -c '%a %U %G' "$filepath")
    else
        log_warn "Unable to stat ${filepath} (unsupported stat format or insufficient permissions)."
        return
    fi

    if [[ "$owner" != "root" ]]; then
        log_fail "${filepath} is owned by '${owner}:${group}' (mode ${mode}); expected owner 'root'."
        return
    fi

    if [[ "$mode" =~ $allowed_modes_regex ]]; then
        log_pass "${filepath} permissions OK (mode ${mode}, owner ${owner}:${group})."
    else
        log_fail "${filepath} has insecure mode ${mode} (${owner}:${group}); expected ${expected_desc}."
    fi
}

check_critical_permissions() {
    print_section "3. Critical System File Permissions"

    check_single_file_perm "/etc/passwd"  '^(644|640|600|444)$' "0644 or stricter (root:root)"
    check_single_file_perm "/etc/shadow"  '^(0|400|600|640)$'   "0640 or stricter (root:shadow or root:root)"
    check_single_file_perm "/etc/sudoers" '^(440|400)$'         "0440 or 0400 (root:root)"
    check_single_file_perm "/etc/group"   '^(644|640|600|444)$' "0644 or stricter (root:root)"
    check_single_file_perm "/etc/gshadow" '^(0|400|600|640)$'   "0640 or stricter (root:shadow or root:root)"
}

# --- Check 4: SUID / SGID Binaries ---
check_suid_sgid_binaries() {
    print_section "4. SUID / SGID Binaries"

    if [[ $EUID -ne 0 ]]; then
        log_info "Running without root privileges; SUID/SGID scan may omit restricted directories."
    fi

    local search_dirs=()
    local candidate
    for candidate in /bin /sbin /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin /usr/lib; do
        if [[ -d "$candidate" && ! -L "$candidate" ]]; then
            search_dirs+=("$candidate")
        fi
    done

    if [[ ${#search_dirs[@]} -eq 0 ]]; then
        log_info "Standard binary directories not present; skipping SUID/SGID scan."
        return
    fi

    local suid_list sgid_list suid_count sgid_count
    suid_list="$(find "${search_dirs[@]}" -xdev -type f -perm -4000 2>/dev/null | sort || true)"
    sgid_list="$(find "${search_dirs[@]}" -xdev -type f -perm -2000 2>/dev/null | sort || true)"

    suid_count=0
    sgid_count=0
    [[ -n "$suid_list" ]] && suid_count="$(printf '%s\n' "$suid_list" | wc -l | tr -d ' ')"
    [[ -n "$sgid_list" ]] && sgid_count="$(printf '%s\n' "$sgid_list" | wc -l | tr -d ' ')"

    log_info "Detected ${suid_count} SUID binary/binaries and ${sgid_count} SGID binary/binaries in standard paths."

    if [[ "$suid_count" -gt 0 ]]; then
        printf '         SUID binaries (review against expected baseline):\n'
        while IFS= read -r bin; do
            [[ -n "$bin" ]] && printf '           - %s\n' "$bin"
        done <<< "$suid_list"
    fi

    if [[ "$sgid_count" -gt 0 ]]; then
        printf '         SGID binaries (review against expected baseline):\n'
        while IFS= read -r bin; do
            [[ -n "$bin" ]] && printf '           - %s\n' "$bin"
        done <<< "$sgid_list"
    fi
}

# --- Check 5: /etc/fstab Mount Flags ---
has_mount_option() {
    local options_csv="$1"
    local target_opt="$2"
    [[ ",${options_csv}," == *",${target_opt},"* ]]
}

check_fstab_mounts() {
    print_section "5. /etc/fstab Mount Hardening Flags (noexec, nosuid, nodev)"

    if [[ ! -r /etc/fstab ]]; then
        log_warn "Cannot read /etc/fstab on this host."
        return
    fi

    local targets=("/tmp" "/var/tmp" "/dev/shm" "/home")
    local mountpoint entry opts missing

    for mountpoint in "${targets[@]}"; do
        entry="$(awk -v mp="$mountpoint" '
            /^[[:space:]]*#/ || /^[[:space:]]*$/ { next }
            $2 == mp { print $4; exit }
        ' /etc/fstab || true)"

        if [[ -z "$entry" ]]; then
            log_warn "${mountpoint} is not explicitly configured in /etc/fstab (verify dedicated mount or systemd unit)."
            continue
        fi

        missing=()
        has_mount_option "$entry" "nodev"  || missing+=("nodev")
        has_mount_option "$entry" "nosuid" || missing+=("nosuid")

        if [[ "$mountpoint" != "/home" ]]; then
            has_mount_option "$entry" "noexec" || missing+=("noexec")
        fi

        if [[ ${#missing[@]} -eq 0 ]]; then
            log_pass "${mountpoint} in /etc/fstab includes required flags (${entry})."
        else
            local missing_str
            missing_str="$(IFS=,; printf '%s' "${missing[*]}")"
            log_fail "${mountpoint} in /etc/fstab is missing required flag(s): ${missing_str} (current: ${entry})."
        fi
    done
}

# --- Check 6: SSH Daemon Configuration ---
extract_sshd_setting_from_files() {
    local key="$1"
    local files=()
    local f val=""

    if [[ -d /etc/ssh/sshd_config.d ]]; then
        while IFS= read -r f; do
            [[ -r "$f" ]] && files+=("$f")
        done < <(find /etc/ssh/sshd_config.d -maxdepth 1 -type f -name '*.conf' 2>/dev/null | sort || true)
    fi
    [[ -r /etc/ssh/sshd_config ]] && files+=("/etc/ssh/sshd_config")

    if [[ ${#files[@]} -eq 0 ]]; then
        printf ''
        return
    fi

    # OpenSSH applies the first matching directive encountered
    for f in "${files[@]}"; do
        val="$(awk -v k="$(printf '%s' "$key" | tr '[:upper:]' '[:lower:]')" '
            /^[[:space:]]*#/ || /^[[:space:]]*$/ { next }
            tolower($1) == "match" { exit }
            tolower($1) == k { print tolower($2); exit }
        ' "$f" || true)"
        if [[ -n "$val" ]]; then
            printf '%s' "$val"
            return
        fi
    done
    printf ''
}

check_ssh_config() {
    print_section "6. SSH Daemon Security Settings"

    if [[ ! -d /etc/ssh ]]; then
        log_info "/etc/ssh directory not found; OpenSSH server may not be installed."
        return
    fi

    local permit_root="" pass_auth="" source_desc="config files"

    if [[ $EUID -eq 0 ]] && command -v sshd >/dev/null 2>&1; then
        local effective_cfg
        effective_cfg="$(sshd -T 2>/dev/null || true)"
        if [[ -n "$effective_cfg" ]]; then
            source_desc="effective sshd -T"
            permit_root="$(awk '$1 == "permitrootlogin" { print tolower($2); exit }' <<< "$effective_cfg" || true)"
            pass_auth="$(awk '$1 == "passwordauthentication" { print tolower($2); exit }' <<< "$effective_cfg" || true)"
        fi
    fi

    if [[ -z "$permit_root" ]]; then
        permit_root="$(extract_sshd_setting_from_files "PermitRootLogin")"
    fi
    if [[ -z "$pass_auth" ]]; then
        pass_auth="$(extract_sshd_setting_from_files "PasswordAuthentication")"
    fi

    if [[ "$permit_root" == "no" ]]; then
        log_pass "PermitRootLogin is disabled ('no') [${source_desc}]."
    elif [[ -z "$permit_root" ]]; then
        log_warn "PermitRootLogin is not explicitly set (relies on OpenSSH default; set 'PermitRootLogin no')."
    else
        log_fail "PermitRootLogin is set to '${permit_root}' [${source_desc}]; recommended: 'no'."
    fi

    if [[ "$pass_auth" == "no" ]]; then
        log_pass "PasswordAuthentication is disabled ('no') [${source_desc}]."
    elif [[ -z "$pass_auth" ]]; then
        log_warn "PasswordAuthentication is not explicitly set (OpenSSH default is 'yes'; set 'PasswordAuthentication no')."
    else
        log_fail "PasswordAuthentication is set to '${pass_auth}' [${source_desc}]; recommended: 'no'."
    fi
}

# --- Check 7: Active Firewall Status ---
check_firewall_status() {
    print_section "7. Active Firewall Status (nftables / ufw / iptables)"

    local active_fw=0

    # nftables
    if command -v nft >/dev/null 2>&1; then
        local nft_service="unknown"
        if command -v systemctl >/dev/null 2>&1; then
            nft_service="$(systemctl is-active nftables 2>/dev/null || true)"
            [[ -z "$nft_service" ]] && nft_service="inactive"
        fi

        if [[ $EUID -eq 0 ]]; then
            local nft_tables
            nft_tables="$(nft list tables 2>/dev/null || true)"
            if [[ -n "$nft_tables" ]]; then
                log_pass "nftables is present with active tables (service: ${nft_service})."
                active_fw=$((active_fw + 1))
            else
                log_info "nftables is installed but no active tables were detected (service: ${nft_service})."
            fi
        else
            if [[ "$nft_service" == "active" ]]; then
                log_pass "nftables systemd service is active (run as root to inspect full ruleset)."
                active_fw=$((active_fw + 1))
            else
                log_info "nftables installed (service: ${nft_service}; run as root to inspect live tables)."
            fi
        fi
    else
        log_info "nftables binary ('nft') not installed."
    fi

    # UFW
    if command -v ufw >/dev/null 2>&1; then
        if [[ $EUID -eq 0 ]]; then
            local ufw_out
            ufw_out="$(ufw status 2>/dev/null || true)"
            if grep -qi '^Status:[[:space:]]*active' <<< "$ufw_out"; then
                log_pass "UFW firewall is active."
                active_fw=$((active_fw + 1))
            else
                log_info "UFW is installed but inactive."
            fi
        else
            local ufw_svc="unknown"
            if command -v systemctl >/dev/null 2>&1; then
                ufw_svc="$(systemctl is-active ufw 2>/dev/null || true)"
            fi
            log_info "UFW is installed (service: ${ufw_svc}; run as root for 'ufw status')."
            [[ "$ufw_svc" == "active" ]] && active_fw=$((active_fw + 1))
        fi
    else
        log_info "UFW is not installed."
    fi

    # iptables
    if command -v iptables >/dev/null 2>&1; then
        if [[ $EUID -eq 0 ]]; then
            local ipt_rules
            ipt_rules="$(iptables -S 2>/dev/null | grep -cv '^-P ' || true)"
            if [[ "${ipt_rules:-0}" -gt 0 ]]; then
                log_info "iptables has ${ipt_rules} non-policy rule(s) loaded."
                active_fw=$((active_fw + 1))
            else
                log_info "iptables has no custom filter rules loaded."
            fi
        else
            log_info "iptables binary is installed (run as root to inspect active rules)."
        fi
    else
        log_info "iptables binary not installed."
    fi

    if [[ "$active_fw" -eq 0 ]]; then
        if [[ $EUID -ne 0 ]]; then
            log_warn "No active host firewall could be confirmed without root privileges. Re-run with sudo."
        else
            log_fail "No active host firewall (nftables, ufw, or iptables rules) was detected."
        fi
    fi
}

# --- Main Execution ---
main() {
    local host_name os_desc timestamp
    host_name="$(hostname 2>/dev/null || printf 'unknown')"
    timestamp="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    os_desc="Unknown OS"
    if [[ -r /etc/os-release ]]; then
        os_desc="$(awk -F= '/^PRETTY_NAME=/ { gsub(/"/, "", $2); print $2; exit }' /etc/os-release || printf 'Unknown OS')"
    fi

    printf '%b==============================================================%b\n' "$C_BOLD" "$C_RESET"
    printf '%b  Linux Hardening Baseline - Read-Only Host Security Audit%b\n' "$C_BOLD" "$C_RESET"
    printf '%b==============================================================%b\n' "$C_BOLD" "$C_RESET"
    printf 'Host      : %s\n' "$host_name"
    printf 'OS        : %s\n' "$os_desc"
    printf 'Timestamp : %s\n' "$timestamp"
    printf 'User      : %s (EUID=%s)\n' "$(id -un 2>/dev/null || printf 'unknown')" "$EUID"

    check_uid_zero_accounts
    check_world_writable_etc
    check_critical_permissions
    check_suid_sgid_binaries
    check_fstab_mounts
    check_ssh_config
    check_firewall_status

    print_section "Audit Summary"
    printf '  PASS: %d | WARN: %d | FAIL: %d | INFO: %d\n' \
        "$PASS_COUNT" "$WARN_COUNT" "$FAIL_COUNT" "$INFO_COUNT"
    printf '  Mode: Read-only (zero changes made to system).\n'
}

main "$@"
