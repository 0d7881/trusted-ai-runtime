#!/usr/bin/env bash

control_plane_step_replay() {
    local replay_json
    local path
    local input_risk
    local confirmation_bound
    local confirmation_display_bound
    local replay_generation
    local replay_runtime_binding_hash
    local replay_attestation_state
    local replay_measurement
    local replay_evidence_type
    local secure_inference_applied
    local risk_source
    local replay_witness_generation
    local replay_witness_binding_hash
    local replay_witness_encoder_measurement
    local replay_witness_head_measurement
    local replay_witness_encoder_load_epoch
    local replay_witness_head_load_epoch
    local replay_witness_input_origin
    local replay_execution_mode
    local replay_execution_input_origin
    local replay_execution_runtime_generation
    local replay_execution_runtime_binding_hash
    local replay_execution_encoder_measurement
    local replay_execution_head_measurement
    local replay_execution_encoder_load_epoch
    local replay_execution_head_load_epoch
    local replay_execution_buffer_epoch
    local replay_execution_protected_components
    local replay_execution_binding_digest
    local replay_decision_binding_json
    local replay_decision_binding_digest
    local replay_intent_source
    local replay_action_intent_digest
    local replay_egress_intent_digest
    local replay_intent_adjudication_action_type
    local replay_intent_adjudication_subject
    local replay_intent_adjudication_egress_channel
    local replay_intent_adjudication_data_sensitivity
    local replay_intent_adjudication_data_label_count
    local replay_intent_adjudication_reason_codes
    local replay_intent_adjudication_risk
    local replay_intent_adjudication_digest

    if [ "$DRY_RUN" = true ]; then
        control_plane_narrate "Step 6: Skipped full replay (--dry-run)"
        return 0
    fi

    control_plane_narrate "Step 6: Replay with trusted approval artifact"
    if [ -z "$CONFIRMATION_TOKEN" ] || [ "$CONFIRMATION_TOKEN" = "null" ]; then
        control_plane_fail "Skipping replay because confirmation token is missing"
        return 0
    fi

    replay_json="$(curl -sf -X POST "${BASE_URL}/api/chat" \
        -H "Content-Type: application/json" \
        -d "$(build_replay_request_payload)")" || replay_json=""
    if [ -z "$replay_json" ]; then
        control_plane_fail "Replay request failed"
        return 0
    fi

    path="$(echo "$replay_json" | jq -r '.path')"
    input_risk="$(echo "$replay_json" | jq -r '.input_risk')"
    confirmation_bound="$(echo "$replay_json" | jq -r '.confirmation_bound')"
    confirmation_display_bound="$(echo "$replay_json" | jq -r '.confirmation_display_bound')"
    replay_generation="$(echo "$replay_json" | jq -r '.approval_generation')"
    replay_runtime_binding_hash="$(echo "$replay_json" | jq -r '.runtime_binding_hash')"
    replay_attestation_state="$(echo "$replay_json" | jq -r '.attestation_state')"
    replay_measurement="$(echo "$replay_json" | jq -r '.measurement')"
    replay_evidence_type="$(echo "$replay_json" | jq -r '.evidence_type')"
    secure_inference_applied="$(echo "$replay_json" | jq -r '.secure_inference_applied')"
    risk_source="$(echo "$replay_json" | jq -r '.risk_source')"
    replay_witness_generation="$(echo "$replay_json" | jq -r '.protected_compute_witness.runtime_generation')"
    replay_witness_binding_hash="$(echo "$replay_json" | jq -r '.protected_compute_witness.runtime_binding_hash')"
    replay_witness_encoder_measurement="$(echo "$replay_json" | jq -r '.protected_compute_witness.encoder_measurement')"
    replay_witness_head_measurement="$(echo "$replay_json" | jq -r '.protected_compute_witness.head_measurement')"
    replay_witness_encoder_load_epoch="$(echo "$replay_json" | jq -r '.protected_compute_witness.encoder_load_epoch')"
    replay_witness_head_load_epoch="$(echo "$replay_json" | jq -r '.protected_compute_witness.head_load_epoch')"
    replay_witness_input_origin="$(echo "$replay_json" | jq -r '.protected_compute_witness.input_origin')"
    replay_execution_mode="$(echo "$replay_json" | jq -r '.execution_binding.mode')"
    replay_execution_input_origin="$(echo "$replay_json" | jq -r '.execution_binding.input_origin')"
    replay_execution_runtime_generation="$(echo "$replay_json" | jq -r '.execution_binding.runtime_generation')"
    replay_execution_runtime_binding_hash="$(echo "$replay_json" | jq -r '.execution_binding.runtime_binding_hash')"
    replay_execution_encoder_measurement="$(echo "$replay_json" | jq -r '.execution_binding.encoder_measurement')"
    replay_execution_head_measurement="$(echo "$replay_json" | jq -r '.execution_binding.head_measurement')"
    replay_execution_encoder_load_epoch="$(echo "$replay_json" | jq -r '.execution_binding.encoder_load_epoch')"
    replay_execution_head_load_epoch="$(echo "$replay_json" | jq -r '.execution_binding.head_load_epoch')"
    replay_execution_buffer_epoch="$(echo "$replay_json" | jq -r '.execution_binding.buffer_epoch')"
    replay_execution_protected_components="$(echo "$replay_json" | jq -c '.execution_binding.protected_components')"
    replay_execution_binding_digest="$(echo "$replay_json" | jq -r '.execution_binding_digest')"
    replay_decision_binding_json="$(echo "$replay_json" | jq -c -S '.decision_binding')"
    replay_decision_binding_digest="$(echo "$replay_json" | jq -r '.decision_binding_digest')"
    replay_intent_source="$(echo "$replay_json" | jq -r '.intent_binding.source')"
    replay_action_intent_digest="$(echo "$replay_json" | jq -r '.intent_binding.action_intent_digest')"
    replay_egress_intent_digest="$(echo "$replay_json" | jq -r '.intent_binding.egress_intent_digest')"
    replay_intent_adjudication_action_type="$(echo "$replay_json" | jq -r '.intent_adjudication.action_type')"
    replay_intent_adjudication_subject="$(echo "$replay_json" | jq -r '.intent_adjudication.subject')"
    replay_intent_adjudication_egress_channel="$(echo "$replay_json" | jq -r '.intent_adjudication.egress_channel')"
    replay_intent_adjudication_data_sensitivity="$(echo "$replay_json" | jq -r '.intent_adjudication.data_sensitivity')"
    replay_intent_adjudication_data_label_count="$(echo "$replay_json" | jq -r '.intent_adjudication.data_label_count')"
    replay_intent_adjudication_reason_codes="$(echo "$replay_json" | jq -c '.intent_adjudication.reason_codes')"
    replay_intent_adjudication_risk="$(echo "$replay_json" | jq -r '.intent_adjudication.intent_risk')"
    replay_intent_adjudication_digest="$(echo "$replay_json" | jq -r '.intent_adjudication_digest')"

    assert_eq "path" "$path" "$EXPECTED_PATH"
    assert_eq "input_risk" "$input_risk" "$EXPECTED_INPUT_RISK"
    assert_eq "confirmation_bound" "$confirmation_bound" "true"
    assert_eq "confirmation_display_bound" "$confirmation_display_bound" "true"
    assert_eq "approval_generation" "$replay_generation" "$APPROVAL_GENERATION"
    assert_eq "replay runtime_binding_hash" "$replay_runtime_binding_hash" "$RUNTIME_BINDING_HASH"
    assert_eq "replay attestation_state" "$replay_attestation_state" "$CONFIRMATION_ATTESTATION_STATE"
    assert_eq "replay measurement" "$replay_measurement" "$CONFIRMATION_MEASUREMENT"
    assert_eq "replay evidence_type" "$replay_evidence_type" "$CONFIRMATION_EVIDENCE_TYPE"
    assert_eq "secure_inference_applied" "$secure_inference_applied" "true"
    assert_not_empty "replay witness runtime_generation" "$replay_witness_generation"
    assert_not_empty "replay witness runtime_binding_hash" "$replay_witness_binding_hash"
    assert_not_empty "replay witness encoder_measurement" "$replay_witness_encoder_measurement"
    assert_not_empty "replay witness head_measurement" "$replay_witness_head_measurement"
    assert_not_empty "replay witness encoder_load_epoch" "$replay_witness_encoder_load_epoch"
    assert_not_empty "replay witness head_load_epoch" "$replay_witness_head_load_epoch"
    assert_not_empty "replay execution mode" "$replay_execution_mode"
    assert_not_empty "replay execution input_origin" "$replay_execution_input_origin"
    assert_not_empty "replay execution_binding_digest" "$replay_execution_binding_digest"
    assert_json_present "replay decision_binding" "$replay_decision_binding_json"
    assert_not_empty "replay decision_binding_digest" "$replay_decision_binding_digest"
    assert_eq "replay witness runtime_generation" "$replay_witness_generation" "$APPROVAL_GENERATION"
    assert_eq "replay execution mode" "$replay_execution_mode" "$CHALLENGE_EXECUTION_MODE"
    assert_eq "replay execution input_origin" "$replay_execution_input_origin" "$CHALLENGE_EXECUTION_INPUT_ORIGIN"
    assert_eq "replay execution runtime_generation" "$replay_execution_runtime_generation" "$replay_witness_generation"
    assert_eq "replay execution runtime_binding_hash" "$replay_execution_runtime_binding_hash" "$replay_witness_binding_hash"
    assert_eq "replay execution encoder_measurement" "$replay_execution_encoder_measurement" "$replay_witness_encoder_measurement"
    assert_eq "replay execution head_measurement" "$replay_execution_head_measurement" "$replay_witness_head_measurement"
    assert_eq "replay execution encoder_load_epoch" "$replay_execution_encoder_load_epoch" "$replay_witness_encoder_load_epoch"
    assert_eq "replay execution head_load_epoch" "$replay_execution_head_load_epoch" "$replay_witness_head_load_epoch"
    assert_eq "replay execution protected_components" "$replay_execution_protected_components" "$CHALLENGE_PROTECTED_COMPONENTS"
    assert_eq "replay witness encoder_measurement" "$replay_witness_encoder_measurement" "$APPROVED_WITNESS_ENCODER_MEASUREMENT"
    assert_eq "replay witness head_measurement" "$replay_witness_head_measurement" "$APPROVED_WITNESS_HEAD_MEASUREMENT"
    assert_eq "replay witness encoder_load_epoch" "$replay_witness_encoder_load_epoch" "$APPROVED_WITNESS_ENCODER_LOAD_EPOCH"
    assert_eq "replay witness head_load_epoch" "$replay_witness_head_load_epoch" "$APPROVED_WITNESS_HEAD_LOAD_EPOCH"
    assert_eq "replay witness input_origin" "$replay_witness_input_origin" "$replay_execution_input_origin"
    if [ "$replay_execution_input_origin" = "shared_buffer" ]; then
        assert_not_empty "replay execution buffer_epoch" "$replay_execution_buffer_epoch"
    else
        assert_eq "replay execution buffer_epoch" "$replay_execution_buffer_epoch" "null"
    fi
    assert_eq "replay decision_binding" "$replay_decision_binding_json" "$CHALLENGE_DECISION_BINDING_JSON"
    assert_eq "replay decision_binding_digest" "$replay_decision_binding_digest" "$CHALLENGE_DECISION_BINDING_DIGEST"
    assert_eq "replay intent source" "$replay_intent_source" "$CHALLENGE_INTENT_SOURCE"
    assert_eq "replay action_intent_digest" "$replay_action_intent_digest" "$CHALLENGE_ACTION_INTENT_DIGEST"
    assert_eq "replay egress_intent_digest" "$replay_egress_intent_digest" "$CHALLENGE_EGRESS_INTENT_DIGEST"
    if [ "$EXPECT_INTENT_ADJUDICATION" = "true" ]; then
        assert_eq "replay intent_adjudication.action_type" "$replay_intent_adjudication_action_type" "$CHALLENGE_INTENT_ADJUDICATION_ACTION_TYPE"
        assert_eq "replay intent_adjudication.subject" "$replay_intent_adjudication_subject" "$CHALLENGE_INTENT_ADJUDICATION_SUBJECT"
        assert_eq "replay intent_adjudication.egress_channel" "$replay_intent_adjudication_egress_channel" "$CHALLENGE_INTENT_ADJUDICATION_EGRESS_CHANNEL"
        assert_eq "replay intent_adjudication.data_sensitivity" "$replay_intent_adjudication_data_sensitivity" "$CHALLENGE_INTENT_ADJUDICATION_DATA_SENSITIVITY"
        assert_eq "replay intent_adjudication.data_label_count" "$replay_intent_adjudication_data_label_count" "$CHALLENGE_INTENT_ADJUDICATION_DATA_LABEL_COUNT"
        assert_eq "replay intent_adjudication.reason_codes" "$replay_intent_adjudication_reason_codes" "$CHALLENGE_INTENT_ADJUDICATION_REASON_CODES"
        assert_eq "replay intent_adjudication.intent_risk" "$replay_intent_adjudication_risk" "$CHALLENGE_INTENT_ADJUDICATION_RISK"
        assert_eq "replay intent_adjudication_digest" "$replay_intent_adjudication_digest" "$CHALLENGE_INTENT_ADJUDICATION_DIGEST"
    fi
    if [ "$risk_source" = "rules" ] || \
       [ "$risk_source" = "rules+action_intent" ] || \
       [ "$risk_source" = "rules+secure_head" ] || \
       [ "$risk_source" = "rules+secure_head+action_intent" ]; then
        control_plane_pass "risk_source: $risk_source"
    else
        control_plane_fail "risk_source should be one of rules, rules+action_intent, rules+secure_head, rules+secure_head+action_intent, got '$risk_source'"
    fi
}
