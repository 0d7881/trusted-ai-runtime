#!/usr/bin/env bash

CONTROL_PLANE_ASSERT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# shellcheck source=scripts/validation/lib/validator_output.sh
. "$CONTROL_PLANE_ASSERT_DIR/validator_output.sh"

control_plane_narrate() {
    # shellcheck disable=SC2153
    validation_narrate "$QUIET" "$1"
}

control_plane_pass() {
    PASSED=$((PASSED + 1))
    # shellcheck disable=SC2153
    validation_pass "$QUIET" "$1"
}

control_plane_fail() {
    FAILED=$((FAILED + 1))
    validation_fail "$1"
}

assert_eq() {
    local label="$1"
    local actual="$2"
    local expected="$3"

    if [ "$actual" = "$expected" ]; then
        control_plane_pass "$label: $actual"
    else
        control_plane_fail "$label: expected '$expected', got '$actual'"
    fi
}

assert_one_of() {
    local label="$1"
    local actual="$2"
    local candidate

    shift 2
    for candidate in "$@"; do
        if [ "$actual" = "$candidate" ]; then
            control_plane_pass "$label: $actual"
            return 0
        fi
    done
    control_plane_fail "$label: expected one of '$*', got '$actual'"
}

assert_not_empty() {
    local label="$1"
    local value="$2"

    if [ -n "$value" ] && [ "$value" != "null" ]; then
        control_plane_pass "$label: present"
    else
        control_plane_fail "$label: missing or null"
    fi
}

assert_json_present() {
    local label="$1"
    local value="$2"

    if [ -n "$value" ] && [ "$value" != "null" ]; then
        control_plane_pass "$label: present"
    else
        control_plane_fail "$label: missing or null JSON object"
    fi
}

assert_http() {
    local label="$1"
    local actual="$2"
    local expected="$3"

    if [ "$actual" = "$expected" ]; then
        control_plane_pass "$label: HTTP $actual"
    else
        control_plane_fail "$label: expected HTTP $expected, got HTTP $actual"
    fi
}
