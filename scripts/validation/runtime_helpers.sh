#!/usr/bin/env bash

RUNTIME_HELPERS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# shellcheck source=scripts/runtime/env_helpers.sh
. "$RUNTIME_HELPERS_DIR/../runtime/env_helpers.sh"
# shellcheck source=scripts/validation/lib/runtime_probe.sh
. "$RUNTIME_HELPERS_DIR/lib/runtime_probe.sh"
# shellcheck source=scripts/validation/lib/runtime_bootstrap.sh
. "$RUNTIME_HELPERS_DIR/lib/runtime_bootstrap.sh"
