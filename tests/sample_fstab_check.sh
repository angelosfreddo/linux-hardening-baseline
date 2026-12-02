#!/usr/bin/env bash
# ==============================================================================
# sample_fstab_check.sh - Standalone /etc/fstab Mount Hardening Validator
# ==============================================================================
# Validates /etc/fstab entries against security best practices for sensitive
# mount points (/tmp, /var/tmp, /dev/shm, /home) checking for:
#   - noexec, nosuid, nodev on /tmp, /var/tmp, and /dev/shm
#   - nosuid, nodev on /home
#
# Runs safely on any machine WITHOUT root privileges.
#
# Usage:
#   ./tests/sample_fstab_check.sh                # Run built-in fixture test suite
#   ./tests/sample_fstab_check.sh /etc/fstab     # Validate a specific fstab file
# ==============================================================================

set -euo pipefail
IFS=$'\n\t'

usage() {
    cat <<'EOF'
Usage: sample_fstab_check.sh [FSTAB_FILE]

Validates /etc/fstab mount options (noexec, nosuid, nodev) without root.

Arguments:
  FSTAB_FILE    Optional path to an fstab file to validate read-only.
                If omitted, runs the built-in self-test suite using sample fixtures.
  -h, --help    Show this help message and exit
EOF
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
    usage
    exit 0
fi

# Check whether a comma-separated option list contains a specific flag
has_option() {
    local options_csv="$1"
    local flag="$2"
    [[ ",${options_csv}," == *",${flag},"* ]]
}

# Validate an fstab file and return the number of violations via stdout/exit code
validate_fstab_file() {
    local fstab_path="$1"
    local quiet="${2:-false}"

    if [[ ! -r "$fstab_path" ]]; then
        printf 'Error: Cannot read file: %s\n' "$fstab_path" >&2
        return 2
    fi

    local mountpoints=("/tmp" "/var/tmp" "/dev/shm" "/home")
    local violations=0
    local mp opts missing missing_str

    for mp in "${mountpoints[@]}"; do
        opts="$(awk -v target="$mp" '
            /^[[:space:]]*#/ || /^[[:space:]]*$/ { next }
            $2 == target { print $4; exit }
        ' "$fstab_path")"

        if [[ -z "$opts" ]]; then
            violations=$((violations + 1))
            if [[ "$quiet" != true ]]; then
                printf '  [FAIL] %-10s : mount point not defined in %s\n' "$mp" "$fstab_path"
            fi
            continue
        fi

        missing=()
        has_option "$opts" "nodev"  || missing+=("nodev")
        has_option "$opts" "nosuid" || missing+=("nosuid")

        if [[ "$mp" != "/home" ]]; then
            has_option "$opts" "noexec" || missing+=("noexec")
        fi

        if [[ ${#missing[@]} -eq 0 ]]; then
            if [[ "$quiet" != true ]]; then
                printf '  [PASS] %-10s : compliant (%s)\n' "$mp" "$opts"
            fi
        else
            violations=$((violations + 1))
            missing_str="$(IFS=,; printf '%s' "${missing[*]}")"
            if [[ "$quiet" != true ]]; then
                printf '  [FAIL] %-10s : missing [%s] (current: %s)\n' "$mp" "$missing_str" "$opts"
            fi
        fi
    done

    return "$violations"
}

run_self_tests() {
    local tmp_dir
    tmp_dir="$(mktemp -d)"
    trap 'rm -rf "${tmp_dir:-}"' EXIT

    local compliant_file="${tmp_dir}/fstab.compliant"
    local insecure_file="${tmp_dir}/fstab.insecure"
    local partial_file="${tmp_dir}/fstab.missing_entries"

    cat > "$compliant_file" <<'EOF'
# Sample hardened /etc/fstab (Debian / Ubuntu cloud VM)
UUID=11111111-2222-3333-4444-555555555555 /        ext4   defaults,errors=remount-ro 0 1
UUID=22222222-3333-4444-5555-666666666666 /home    ext4   defaults,nodev,nosuid      0 2
tmpfs                                     /tmp     tmpfs  defaults,rw,nosuid,nodev,noexec,size=2G 0 0
/tmp                                      /var/tmp none   bind,nodev,nosuid,noexec   0 0
tmpfs                                     /dev/shm tmpfs  defaults,nodev,nosuid,noexec 0 0
EOF

    cat > "$insecure_file" <<'EOF'
# Sample non-compliant /etc/fstab (missing hardening flags)
UUID=11111111-2222-3333-4444-555555555555 /        ext4   defaults                   0 1
UUID=22222222-3333-4444-5555-666666666666 /home    ext4   defaults                   0 2
tmpfs                                     /tmp     tmpfs  defaults,nodev,nosuid      0 0
/tmp                                      /var/tmp none   bind,noexec                0 0
tmpfs                                     /dev/shm tmpfs  defaults                   0 0
EOF

    cat > "$partial_file" <<'EOF'
# Sample minimal /etc/fstab missing dedicated /tmp and /var/tmp entries
UUID=11111111-2222-3333-4444-555555555555 /        ext4   defaults                   0 1
tmpfs                                     /dev/shm tmpfs  defaults,nodev,nosuid,noexec 0 0
EOF

    local tests_passed=0
    local tests_failed=0
    local rc

    printf '==============================================================\n'
    printf '  Running Standalone fstab Security Validation Test Suite\n'
    printf '==============================================================\n\n'

    # Test Case 1: Fully compliant fstab must return 0 violations
    printf 'Test 1: Hardened sample fstab (expect 0 violations)\n'
    rc=0
    validate_fstab_file "$compliant_file" false || rc=$?
    if [[ "$rc" -eq 0 ]]; then
        printf '  => TEST 1 PASSED\n\n'
        tests_passed=$((tests_passed + 1))
    else
        printf '  => TEST 1 FAILED (expected 0 violations, got %d)\n\n' "$rc"
        tests_failed=$((tests_failed + 1))
    fi

    # Test Case 2: Non-compliant fstab must detect all 4 violations
    printf 'Test 2: Non-compliant sample fstab (expect 4 violations)\n'
    rc=0
    validate_fstab_file "$insecure_file" false || rc=$?
    if [[ "$rc" -eq 4 ]]; then
        printf '  => TEST 2 PASSED (correctly flagged all 4 insecure entries)\n\n'
        tests_passed=$((tests_passed + 1))
    else
        printf '  => TEST 2 FAILED (expected 4 violations, got %d)\n\n' "$rc"
        tests_failed=$((tests_failed + 1))
    fi

    # Test Case 3: Partial fstab missing /tmp, /var/tmp, and /home must report 3 violations
    printf 'Test 3: Partial sample fstab with missing mount entries (expect 3 violations)\n'
    rc=0
    validate_fstab_file "$partial_file" false || rc=$?
    if [[ "$rc" -eq 3 ]]; then
        printf '  => TEST 3 PASSED (correctly flagged 3 missing mount definitions)\n\n'
        tests_passed=$((tests_passed + 1))
    else
        printf '  => TEST 3 FAILED (expected 3 violations, got %d)\n\n' "$rc"
        tests_failed=$((tests_failed + 1))
    fi

    printf '==============================================================\n'
    printf '  Test Summary: %d passed, %d failed\n' "$tests_passed" "$tests_failed"
    printf '==============================================================\n'

    [[ "$tests_failed" -eq 0 ]]
}

if [[ $# -ge 1 ]]; then
    printf 'Validating fstab file: %s\n' "$1"
    rc=0
    validate_fstab_file "$1" false || rc=$?
    if [[ "$rc" -eq 0 ]]; then
        printf 'Result: All checked mount points are compliant.\n'
        exit 0
    else
        printf 'Result: Found %d non-compliant or missing mount point(s).\n' "$rc"
        exit 1
    fi
else
    run_self_tests
fi
