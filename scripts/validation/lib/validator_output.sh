#!/usr/bin/env bash

validation_narrate() {
    local quiet="$1"
    local title="$2"

    if [ "$quiet" = false ]; then
        echo ""
        echo "--- $title ---"
    fi
}

validation_pass() {
    local quiet="$1"
    local message="$2"

    if [ "$quiet" = false ]; then
        echo "  [PASS] $message"
    fi
}

validation_fail() {
    echo "  [FAIL] $1" >&2
}
