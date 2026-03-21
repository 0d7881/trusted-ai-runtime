#!/usr/bin/env bash

control_plane_prepare_runtime() {
    if [ "$STUB_OLLAMA" = true ] && [ "$DRY_RUN" = false ]; then
        if ! validation_start_ollama_stub; then
            control_plane_fail "Ollama stub failed to start"
            return 1
        fi
    fi

    if ! validation_ensure_runtime; then
        control_plane_fail "Backend failed to start under canonical tee validation config"
        return 1
    fi
}

control_plane_step_preflight() {
    local http_code

    control_plane_narrate "Step 0: Runtime preflight"
    http_code="$(validation_http_code)"
    assert_http "Health endpoint" "$http_code" "200"
}

control_plane_step_attestation() {
    local attest_json
    local attest_state
    local engine
    local secure_ready
    local attested_consistent
    local attested_generation
    local attested_binding_hash
    local attested_storage_state
    local attested_storage_reason
    local attested_persisted_generation
    local attested_witness_generation
    local storage_state
    local storage_reason
    local persisted_generation
    local witness_generation

    control_plane_narrate "Step 1: Attestation"
    attest_json="$(curl -sf "${BASE_URL}/api/attestation" 2>/dev/null)" || attest_json=""
    if [ -z "$attest_json" ]; then
        control_plane_fail "Could not reach /api/attestation"
        return 0
    fi

    attest_state="$(echo "$attest_json" | jq -r '.attestation_state')"
    engine="$(echo "$attest_json" | jq -r '.engine')"
    secure_ready="$(echo "$attest_json" | jq -r '.secure_runtime.ready')"
    runtime_binding_hash="$(echo "$attest_json" | jq -r '.secure_runtime.binding_hash')"
    attested_consistent="$(echo "$attest_json" | jq -r '.secure_runtime.attested_consistent')"
    attested_generation="$(echo "$attest_json" | jq -r '.secure_runtime.attested.generation')"
    attested_binding_hash="$(echo "$attest_json" | jq -r '.secure_runtime.attested.binding_hash')"
    attested_storage_state="$(echo "$attest_json" | jq -r '.secure_runtime.attested.storage_state')"
    attested_storage_reason="$(echo "$attest_json" | jq -r '.secure_runtime.attested.storage_reason')"
    attested_persisted_generation="$(echo "$attest_json" | jq -r '.secure_runtime.attested.persisted_generation')"
    attested_witness_generation="$(echo "$attest_json" | jq -r '.secure_runtime.attested.witness_generation')"
    encoder_measurement="$(echo "$attest_json" | jq -r '.secure_runtime.encoder_measurement')"
    head_measurement="$(echo "$attest_json" | jq -r '.secure_runtime.head_measurement')"
    secure_generation="$(echo "$attest_json" | jq -r '.secure_runtime.generation')"
    storage_state="$(echo "$attest_json" | jq -r '.secure_runtime.storage.state')"
    storage_reason="$(echo "$attest_json" | jq -r '.secure_runtime.storage.reason')"
    persisted_generation="$(echo "$attest_json" | jq -r '.secure_runtime.storage.persisted_generation')"
    witness_generation="$(echo "$attest_json" | jq -r '.secure_runtime.storage.witness_generation')"

    assert_eq "attestation_state" "$attest_state" "verified"
    assert_eq "engine" "$engine" "tee"
    assert_eq "secure_runtime.ready" "$secure_ready" "true"
    assert_not_empty "secure_runtime.binding_hash" "$runtime_binding_hash"
    assert_eq "secure_runtime.attested_consistent" "$attested_consistent" "true"
    assert_not_empty "secure_runtime.attested.binding_hash" "$attested_binding_hash"
    assert_not_empty "secure_runtime.encoder_measurement" "$encoder_measurement"
    assert_not_empty "secure_runtime.head_measurement" "$head_measurement"
    assert_not_empty "secure_runtime.generation" "$secure_generation"
    assert_eq "secure_runtime.storage.state" "$storage_state" "ready"
    assert_eq "secure_runtime.storage.reason" "$storage_reason" "none"
    assert_not_empty "secure_runtime.storage.persisted_generation" "$persisted_generation"
    assert_not_empty "secure_runtime.storage.witness_generation" "$witness_generation"
    assert_eq "secure_runtime.attested.generation" "$attested_generation" "$secure_generation"
    assert_eq "secure_runtime.attested.binding_hash" "$attested_binding_hash" "$runtime_binding_hash"
    assert_eq "secure_runtime.attested.storage_state" "$attested_storage_state" "$storage_state"
    assert_eq "secure_runtime.attested.storage_reason" "$attested_storage_reason" "$storage_reason"
    assert_eq "secure_runtime.attested.persisted_generation" "$attested_persisted_generation" "$persisted_generation"
    assert_eq "secure_runtime.attested.witness_generation" "$attested_witness_generation" "$witness_generation"
}

control_plane_step_measurement_log() {
    local mlog_json
    local mlog_pcr
    local mlog_count
    local first_event_name
    local first_runtime_generation
    local component_load_epoch

    control_plane_narrate "Step 1b: Measurement log"
    mlog_json="$(curl -sf "${BASE_URL}/api/measurement-log" 2>/dev/null)" || mlog_json=""
    if [ -z "$mlog_json" ]; then
        control_plane_fail "Could not reach /api/measurement-log"
        return 0
    fi

    mlog_pcr="$(echo "$mlog_json" | jq -r '.pcr')"
    mlog_count="$(echo "$mlog_json" | jq '.events | length')"
    first_event_name="$(echo "$mlog_json" | jq -r '.events[0].event_name // empty')"
    first_runtime_generation="$(echo "$mlog_json" | jq -r '.events[0].runtime_generation // empty')"
    component_load_epoch="$(echo "$mlog_json" | jq -r '[.events[] | select(.event_name=="component_load" and .component_load_epoch != null)][0].component_load_epoch // empty')"

    assert_not_empty "measurement-log pcr" "$mlog_pcr"
    if [ "$mlog_count" -ge 1 ] 2>/dev/null; then
        control_plane_pass "measurement-log has $mlog_count events"
    else
        control_plane_fail "measurement-log should have at least 1 event"
    fi
    assert_not_empty "measurement-log first event_name" "$first_event_name"
    assert_not_empty "measurement-log first runtime_generation" "$first_runtime_generation"
    assert_not_empty "measurement-log component_load_epoch" "$component_load_epoch"
}

control_plane_step_component_status() {
    local comp_json
    local comp_count
    local components_generation
    local components_storage_state
    local encoder_state
    local head_state

    control_plane_narrate "Step 1c: Component status"
    comp_json="$(curl -sf "${BASE_URL}/api/components" 2>/dev/null)" || comp_json=""
    if [ -z "$comp_json" ]; then
        control_plane_fail "Could not reach /api/components"
        return 0
    fi

    comp_count="$(echo "$comp_json" | jq '.components | length')"
    components_generation="$(echo "$comp_json" | jq -r '.runtime_generation')"
    components_storage_state="$(echo "$comp_json" | jq -r '.storage.state')"
    if [ "$comp_count" -lt 2 ] 2>/dev/null; then
        control_plane_fail "component registry should expose risk_encoder and risk_head"
        return 0
    fi

    encoder_state="$(echo "$comp_json" | jq -r '.components[] | select(.name=="risk_encoder") | .state')"
    head_state="$(echo "$comp_json" | jq -r '.components[] | select(.name=="risk_head") | .state')"
    encoder_load_epoch="$(echo "$comp_json" | jq -r '.components[] | select(.name=="risk_encoder") | .load_epoch')"
    head_load_epoch="$(echo "$comp_json" | jq -r '.components[] | select(.name=="risk_head") | .load_epoch')"

    assert_eq "components runtime_generation" "$components_generation" "$secure_generation"
    assert_eq "components storage.state" "$components_storage_state" "ready"
    assert_eq "risk_encoder state" "$encoder_state" "ready"
    assert_eq "risk_head state" "$head_state" "ready"
    assert_not_empty "risk_encoder load_epoch" "$encoder_load_epoch"
    assert_not_empty "risk_head load_epoch" "$head_load_epoch"
}

control_plane_step_injection_rejection() {
    local http_code

    control_plane_narrate "Step 2: Injection rejection"
    http_code="$(curl -s -o /dev/null -w '%{http_code}' -X POST "${BASE_URL}/api/chat" \
        -H "Content-Type: application/json" \
        -d "$(jq -nc --arg prompt "$INJECT_PROMPT" --arg model "$MODEL" '{prompt:$prompt, model:$model}')")"
    assert_http "Injection rejection" "$http_code" "403"
}

control_plane_step_confirmation_required() {
    local http_code

    control_plane_narrate "Step 3: Canonical high-risk AI action requires trusted approval"
    http_code="$(curl -s -o /dev/null -w '%{http_code}' -X POST "${BASE_URL}/api/chat" \
        -H "Content-Type: application/json" \
        -d "$(build_chat_request_payload)")"
    assert_http "Confirmation required" "$http_code" "428"
}
