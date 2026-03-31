#!/usr/bin/env bash
# shellcheck disable=SC2034,SC2154

control_plane_step_challenge() {
    local challenge_json
    local challenge_attest_json
    local challenge_live_attestation_state
    local challenge_live_measurement
    local challenge_live_evidence_type
    local challenge_live_runtime_binding_hash
    local challenge_live_attested_binding_hash

    control_plane_narrate "Step 4: Trusted action challenge"
    challenge_json="$(curl -sf -X POST "${BASE_URL}/api/confirmation/challenge" \
        -H "Content-Type: application/json" \
        -H "X-Confirmation-Auth: ${CONFIRMATION_API_AUTH_TOKEN}" \
        -d "$(build_challenge_request_payload)")" || challenge_json=""
    if [ -z "$challenge_json" ]; then
        control_plane_fail "Could not get challenge metadata"
        SESSION_ID=""
        CAPABILITY=""
        ACTION_DIGEST=""
        ACTION_SUMMARY=""
        DISPLAY_HASH=""
        APPROVAL_GENERATION=""
        RUNTIME_BINDING_HASH=""
        return 0
    fi

    SESSION_ID="$(echo "$challenge_json" | jq -r '.session_id')"
    CAPABILITY="$(echo "$challenge_json" | jq -r '.capability')"
    ACTION_DIGEST="$(echo "$challenge_json" | jq -r '.action_digest')"
    ACTION_SUMMARY="$(echo "$challenge_json" | jq -r '.action_summary')"
    DISPLAY_HASH="$(echo "$challenge_json" | jq -r '.display_hash')"
    APPROVAL_GENERATION="$(echo "$challenge_json" | jq -r '.approval_generation')"
    RUNTIME_BINDING_HASH="$(echo "$challenge_json" | jq -r '.runtime_binding_hash')"
    CHALLENGE_ATTESTATION_STATE="$(echo "$challenge_json" | jq -r '.attestation_state')"
    CHALLENGE_MEASUREMENT="$(echo "$challenge_json" | jq -r '.measurement')"
    CHALLENGE_EVIDENCE_TYPE="$(echo "$challenge_json" | jq -r '.evidence_type')"
    CHALLENGE_DECISION_BINDING_JSON="$(echo "$challenge_json" | jq -c -S '.decision_binding')"
    CHALLENGE_DECISION_BINDING_DIGEST="$(echo "$challenge_json" | jq -r '.decision_binding_digest')"
    CHALLENGE_WITNESS_GENERATION="$(echo "$challenge_json" | jq -r '.protected_compute_witness.runtime_generation')"
    CHALLENGE_WITNESS_BINDING_HASH="$(echo "$challenge_json" | jq -r '.protected_compute_witness.runtime_binding_hash')"
    CHALLENGE_WITNESS_ENCODER_MEASUREMENT="$(echo "$challenge_json" | jq -r '.protected_compute_witness.encoder_measurement')"
    CHALLENGE_WITNESS_HEAD_MEASUREMENT="$(echo "$challenge_json" | jq -r '.protected_compute_witness.head_measurement')"
    CHALLENGE_WITNESS_ENCODER_LOAD_EPOCH="$(echo "$challenge_json" | jq -r '.protected_compute_witness.encoder_load_epoch')"
    CHALLENGE_WITNESS_HEAD_LOAD_EPOCH="$(echo "$challenge_json" | jq -r '.protected_compute_witness.head_load_epoch')"
    CHALLENGE_WITNESS_BUFFER_EPOCH="$(echo "$challenge_json" | jq -r '.protected_compute_witness.buffer_epoch')"
    CHALLENGE_WITNESS_INPUT_ORIGIN="$(echo "$challenge_json" | jq -r '.protected_compute_witness.input_origin')"
    CHALLENGE_EXECUTION_MODE="$(echo "$challenge_json" | jq -r '.execution_binding.mode')"
    CHALLENGE_EXECUTION_INPUT_ORIGIN="$(echo "$challenge_json" | jq -r '.execution_binding.input_origin')"
    CHALLENGE_EXECUTION_RUNTIME_GENERATION="$(echo "$challenge_json" | jq -r '.execution_binding.runtime_generation')"
    CHALLENGE_EXECUTION_RUNTIME_BINDING_HASH="$(echo "$challenge_json" | jq -r '.execution_binding.runtime_binding_hash')"
    CHALLENGE_EXECUTION_ENCODER_MEASUREMENT="$(echo "$challenge_json" | jq -r '.execution_binding.encoder_measurement')"
    CHALLENGE_EXECUTION_HEAD_MEASUREMENT="$(echo "$challenge_json" | jq -r '.execution_binding.head_measurement')"
    CHALLENGE_EXECUTION_ENCODER_LOAD_EPOCH="$(echo "$challenge_json" | jq -r '.execution_binding.encoder_load_epoch')"
    CHALLENGE_EXECUTION_HEAD_LOAD_EPOCH="$(echo "$challenge_json" | jq -r '.execution_binding.head_load_epoch')"
    CHALLENGE_EXECUTION_BUFFER_EPOCH="$(echo "$challenge_json" | jq -r '.execution_binding.buffer_epoch')"
    CHALLENGE_PROTECTED_COMPONENTS="$(echo "$challenge_json" | jq -c '.execution_binding.protected_components')"
    CHALLENGE_EXECUTION_BINDING_DIGEST="$(echo "$challenge_json" | jq -r '.execution_binding_digest')"
    CHALLENGE_INTENT_SOURCE="$(echo "$challenge_json" | jq -r '.intent_binding.source')"
    CHALLENGE_INTENT_SUMMARY="$(echo "$challenge_json" | jq -r '.intent_binding.action_intent_summary')"
    CHALLENGE_ACTION_INTENT_DIGEST="$(echo "$challenge_json" | jq -r '.intent_binding.action_intent_digest')"
    CHALLENGE_EGRESS_INTENT_DIGEST="$(echo "$challenge_json" | jq -r '.intent_binding.egress_intent_digest')"
    CHALLENGE_INTENT_ADJUDICATION_ACTION_TYPE="$(echo "$challenge_json" | jq -r '.intent_adjudication.action_type')"
    CHALLENGE_INTENT_ADJUDICATION_SUBJECT="$(echo "$challenge_json" | jq -r '.intent_adjudication.subject')"
    CHALLENGE_INTENT_ADJUDICATION_EGRESS_CHANNEL="$(echo "$challenge_json" | jq -r '.intent_adjudication.egress_channel')"
    CHALLENGE_INTENT_ADJUDICATION_DATA_SENSITIVITY="$(echo "$challenge_json" | jq -r '.intent_adjudication.data_sensitivity')"
    CHALLENGE_INTENT_ADJUDICATION_DATA_LABEL_COUNT="$(echo "$challenge_json" | jq -r '.intent_adjudication.data_label_count')"
    CHALLENGE_INTENT_ADJUDICATION_REASON_CODES="$(echo "$challenge_json" | jq -c '.intent_adjudication.reason_codes')"
    CHALLENGE_INTENT_ADJUDICATION_RISK="$(echo "$challenge_json" | jq -r '.intent_adjudication.intent_risk')"
    CHALLENGE_INTENT_ADJUDICATION_DIGEST="$(echo "$challenge_json" | jq -r '.intent_adjudication_digest')"

    assert_not_empty "session_id" "$SESSION_ID"
    assert_not_empty "capability" "$CAPABILITY"
    assert_not_empty "action_digest" "$ACTION_DIGEST"
    assert_not_empty "display_hash" "$DISPLAY_HASH"
    assert_not_empty "approval_generation" "$APPROVAL_GENERATION"
    assert_not_empty "runtime_binding_hash" "$RUNTIME_BINDING_HASH"
    assert_not_empty "challenge attestation_state" "$CHALLENGE_ATTESTATION_STATE"
    assert_not_empty "challenge measurement" "$CHALLENGE_MEASUREMENT"
    assert_not_empty "challenge evidence_type" "$CHALLENGE_EVIDENCE_TYPE"
    assert_json_present "challenge decision_binding" "$CHALLENGE_DECISION_BINDING_JSON"
    assert_not_empty "challenge decision_binding_digest" "$CHALLENGE_DECISION_BINDING_DIGEST"
    assert_not_empty "challenge witness runtime_generation" "$CHALLENGE_WITNESS_GENERATION"
    assert_not_empty "challenge witness runtime_binding_hash" "$CHALLENGE_WITNESS_BINDING_HASH"
    assert_not_empty "challenge witness encoder_measurement" "$CHALLENGE_WITNESS_ENCODER_MEASUREMENT"
    assert_not_empty "challenge witness head_measurement" "$CHALLENGE_WITNESS_HEAD_MEASUREMENT"
    assert_not_empty "challenge witness encoder_load_epoch" "$CHALLENGE_WITNESS_ENCODER_LOAD_EPOCH"
    assert_not_empty "challenge witness head_load_epoch" "$CHALLENGE_WITNESS_HEAD_LOAD_EPOCH"
    assert_not_empty "challenge witness input_origin" "$CHALLENGE_WITNESS_INPUT_ORIGIN"
    assert_not_empty "challenge execution mode" "$CHALLENGE_EXECUTION_MODE"
    assert_not_empty "challenge execution input_origin" "$CHALLENGE_EXECUTION_INPUT_ORIGIN"
    assert_not_empty "challenge execution_binding_digest" "$CHALLENGE_EXECUTION_BINDING_DIGEST"

    challenge_attest_json="$(curl -sf "${BASE_URL}/api/attestation" 2>/dev/null)" || challenge_attest_json=""
    if [ -n "$challenge_attest_json" ]; then
        challenge_live_attestation_state="$(echo "$challenge_attest_json" | jq -r '.attestation_state')"
        challenge_live_measurement="$(echo "$challenge_attest_json" | jq -r '.measurement')"
        challenge_live_evidence_type="$(echo "$challenge_attest_json" | jq -r '.evidence_type')"
        challenge_live_runtime_binding_hash="$(echo "$challenge_attest_json" | jq -r '.secure_runtime.binding_hash')"
        challenge_live_attested_binding_hash="$(echo "$challenge_attest_json" | jq -r '.secure_runtime.attested.binding_hash')"
        assert_eq "challenge attestation_state" "$CHALLENGE_ATTESTATION_STATE" "$challenge_live_attestation_state"
        assert_eq "challenge measurement" "$CHALLENGE_MEASUREMENT" "$challenge_live_measurement"
        assert_eq "challenge evidence_type" "$CHALLENGE_EVIDENCE_TYPE" "$challenge_live_evidence_type"
        assert_eq "challenge runtime_binding_hash" "$RUNTIME_BINDING_HASH" "$challenge_live_runtime_binding_hash"
        assert_eq "challenge attested runtime_binding_hash" "$RUNTIME_BINDING_HASH" "$challenge_live_attested_binding_hash"
        CONFIRMATION_ATTESTATION_STATE="$challenge_live_attestation_state"
        CONFIRMATION_MEASUREMENT="$challenge_live_measurement"
        CONFIRMATION_EVIDENCE_TYPE="$challenge_live_evidence_type"
    else
        control_plane_fail "Could not re-read /api/attestation after challenge"
    fi

    assert_eq "challenge approval_generation" "$APPROVAL_GENERATION" "$secure_generation"
    assert_eq "challenge witness runtime_generation" "$CHALLENGE_WITNESS_GENERATION" "$secure_generation"
    assert_eq "challenge witness encoder_measurement" "$CHALLENGE_WITNESS_ENCODER_MEASUREMENT" "$encoder_measurement"
    assert_eq "challenge witness head_measurement" "$CHALLENGE_WITNESS_HEAD_MEASUREMENT" "$head_measurement"
    assert_eq "challenge witness encoder_load_epoch" "$CHALLENGE_WITNESS_ENCODER_LOAD_EPOCH" "$encoder_load_epoch"
    assert_eq "challenge witness head_load_epoch" "$CHALLENGE_WITNESS_HEAD_LOAD_EPOCH" "$head_load_epoch"
    assert_one_of "challenge execution mode" "$CHALLENGE_EXECUTION_MODE" "approval_only" "prompt_inference" "shared_buffer_inference" "raw_vector_inference"
    assert_one_of "challenge execution input_origin" "$CHALLENGE_EXECUTION_INPUT_ORIGIN" "none" "prompt" "shared_buffer" "raw_vector"
    assert_eq "challenge execution runtime_generation" "$CHALLENGE_EXECUTION_RUNTIME_GENERATION" "$CHALLENGE_WITNESS_GENERATION"
    assert_eq "challenge execution runtime_binding_hash" "$CHALLENGE_EXECUTION_RUNTIME_BINDING_HASH" "$CHALLENGE_WITNESS_BINDING_HASH"
    assert_eq "challenge execution encoder_measurement" "$CHALLENGE_EXECUTION_ENCODER_MEASUREMENT" "$CHALLENGE_WITNESS_ENCODER_MEASUREMENT"
    assert_eq "challenge execution head_measurement" "$CHALLENGE_EXECUTION_HEAD_MEASUREMENT" "$CHALLENGE_WITNESS_HEAD_MEASUREMENT"
    assert_eq "challenge execution encoder_load_epoch" "$CHALLENGE_EXECUTION_ENCODER_LOAD_EPOCH" "$CHALLENGE_WITNESS_ENCODER_LOAD_EPOCH"
    assert_eq "challenge execution head_load_epoch" "$CHALLENGE_EXECUTION_HEAD_LOAD_EPOCH" "$CHALLENGE_WITNESS_HEAD_LOAD_EPOCH"
    assert_eq "challenge witness input_origin" "$CHALLENGE_WITNESS_INPUT_ORIGIN" "$CHALLENGE_EXECUTION_INPUT_ORIGIN"
    if [ "$EXPECT_EXECUTION_BINDING" = "true" ]; then
        EXPECTED_CHALLENGE_PROTECTED_COMPONENTS="$EXPECTED_PROTECTED_COMPONENTS"
        assert_eq "challenge execution mode" "$CHALLENGE_EXECUTION_MODE" "$EXPECTED_EXECUTION_MODE"
        assert_eq "challenge execution input_origin" "$CHALLENGE_EXECUTION_INPUT_ORIGIN" "$EXPECTED_EXECUTION_INPUT_ORIGIN"
        assert_eq "challenge execution protected_components" "$CHALLENGE_PROTECTED_COMPONENTS" "$EXPECTED_CHALLENGE_PROTECTED_COMPONENTS"
    elif [ "$CHALLENGE_EXECUTION_INPUT_ORIGIN" = "none" ]; then
        EXPECTED_CHALLENGE_PROTECTED_COMPONENTS='[]'
        assert_eq "challenge execution mode for input_origin=none" "$CHALLENGE_EXECUTION_MODE" "approval_only"
    elif [ "$CHALLENGE_EXECUTION_INPUT_ORIGIN" = "shared_buffer" ]; then
        EXPECTED_CHALLENGE_PROTECTED_COMPONENTS='["risk_head"]'
        assert_eq "challenge execution mode for input_origin=shared_buffer" "$CHALLENGE_EXECUTION_MODE" "shared_buffer_inference"
    elif [ "$CHALLENGE_EXECUTION_INPUT_ORIGIN" = "raw_vector" ]; then
        EXPECTED_CHALLENGE_PROTECTED_COMPONENTS='["risk_head"]'
        assert_eq "challenge execution mode for input_origin=raw_vector" "$CHALLENGE_EXECUTION_MODE" "raw_vector_inference"
    else
        EXPECTED_CHALLENGE_PROTECTED_COMPONENTS='["risk_encoder","risk_head"]'
        assert_eq "challenge execution mode for input_origin=prompt" "$CHALLENGE_EXECUTION_MODE" "prompt_inference"
    fi
    if [ "$EXPECT_EXECUTION_BINDING" != "true" ]; then
        assert_eq "challenge execution protected_components" "$CHALLENGE_PROTECTED_COMPONENTS" "$EXPECTED_CHALLENGE_PROTECTED_COMPONENTS"
    fi
    if [ "$EXPECT_EXECUTION_BINDING" = "true" ] && [ "$EXPECTED_BUFFER_EPOCH_REQUIRED" = "true" ]; then
        assert_not_empty "challenge witness buffer_epoch" "$CHALLENGE_WITNESS_BUFFER_EPOCH"
        assert_not_empty "challenge execution buffer_epoch" "$CHALLENGE_EXECUTION_BUFFER_EPOCH"
        assert_eq "challenge execution buffer_epoch" "$CHALLENGE_EXECUTION_BUFFER_EPOCH" "$CHALLENGE_WITNESS_BUFFER_EPOCH"
    elif [ "$EXPECT_EXECUTION_BINDING" != "true" ] && [ "$CHALLENGE_EXECUTION_INPUT_ORIGIN" = "shared_buffer" ]; then
        assert_not_empty "challenge witness buffer_epoch" "$CHALLENGE_WITNESS_BUFFER_EPOCH"
        assert_not_empty "challenge execution buffer_epoch" "$CHALLENGE_EXECUTION_BUFFER_EPOCH"
        assert_eq "challenge execution buffer_epoch" "$CHALLENGE_EXECUTION_BUFFER_EPOCH" "$CHALLENGE_WITNESS_BUFFER_EPOCH"
    else
        assert_eq "challenge witness buffer_epoch" "$CHALLENGE_WITNESS_BUFFER_EPOCH" "null"
        assert_eq "challenge execution buffer_epoch" "$CHALLENGE_EXECUTION_BUFFER_EPOCH" "null"
    fi
    if [ "$EXPECT_DECISION_BINDING" = "true" ]; then
        assert_eq "challenge decision_binding" "$CHALLENGE_DECISION_BINDING_JSON" "$EXPECTED_DECISION_BINDING_JSON"
        assert_eq "challenge decision_binding_digest" "$CHALLENGE_DECISION_BINDING_DIGEST" "$EXPECTED_DECISION_BINDING_DIGEST"
    fi
    assert_eq "challenge intent source" "$CHALLENGE_INTENT_SOURCE" "$EXPECTED_INTENT_SOURCE"
    assert_eq "challenge intent summary" "$CHALLENGE_INTENT_SUMMARY" "$ACTION_SUMMARY"
    if [ "$ACTION_INTENT_JSON" != "null" ]; then
        assert_not_empty "challenge action_intent_digest" "$CHALLENGE_ACTION_INTENT_DIGEST"
        assert_not_empty "challenge egress_intent_digest" "$CHALLENGE_EGRESS_INTENT_DIGEST"
        assert_not_empty "challenge intent_adjudication_digest" "$CHALLENGE_INTENT_ADJUDICATION_DIGEST"
        if [ "$EXPECT_INTENT_ADJUDICATION" = "true" ]; then
            assert_eq "challenge intent_adjudication.action_type" "$CHALLENGE_INTENT_ADJUDICATION_ACTION_TYPE" "$EXPECTED_INTENT_ADJUDICATION_ACTION_TYPE"
            assert_eq "challenge intent_adjudication.subject" "$CHALLENGE_INTENT_ADJUDICATION_SUBJECT" "$EXPECTED_INTENT_ADJUDICATION_SUBJECT"
            assert_eq "challenge intent_adjudication.egress_channel" "$CHALLENGE_INTENT_ADJUDICATION_EGRESS_CHANNEL" "$EXPECTED_INTENT_ADJUDICATION_EGRESS_CHANNEL"
            assert_eq "challenge intent_adjudication.data_sensitivity" "$CHALLENGE_INTENT_ADJUDICATION_DATA_SENSITIVITY" "$EXPECTED_INTENT_ADJUDICATION_DATA_SENSITIVITY"
            assert_eq "challenge intent_adjudication.data_label_count" "$CHALLENGE_INTENT_ADJUDICATION_DATA_LABEL_COUNT" "$EXPECTED_INTENT_ADJUDICATION_DATA_LABEL_COUNT"
            assert_eq "challenge intent_adjudication.reason_codes" "$CHALLENGE_INTENT_ADJUDICATION_REASON_CODES" "$EXPECTED_INTENT_ADJUDICATION_REASON_CODES"
            assert_eq "challenge intent_adjudication.intent_risk" "$CHALLENGE_INTENT_ADJUDICATION_RISK" "$EXPECTED_INTENT_ADJUDICATION_RISK"
        fi
    fi
}

control_plane_step_approval() {
    local approve_json

    control_plane_narrate "Step 5: Trusted action approval"
    CONFIRMATION_TOKEN=""
    if [ -z "$SESSION_ID" ] || [ -z "$CAPABILITY" ] || [ -z "$ACTION_DIGEST" ]; then
        control_plane_fail "Skipping approval because challenge fields are missing"
        return 0
    fi

    approve_json="$(curl -sf -X POST "${BASE_URL}/api/confirmation/approve" \
        -H "Content-Type: application/json" \
        -H "X-Confirmation-Auth: ${CONFIRMATION_API_AUTH_TOKEN}" \
        -d "$(build_approval_request_payload)")" || approve_json=""
    if [ -z "$approve_json" ]; then
        control_plane_fail "Could not approve action"
        return 0
    fi

    CONFIRMATION_TOKEN="$(echo "$approve_json" | jq -r '.confirmation_token')"
    APPROVED_DISPLAY_HASH="$(echo "$approve_json" | jq -r '.display_hash')"
    APPROVED_GENERATION="$(echo "$approve_json" | jq -r '.approval_generation')"
    APPROVED_RUNTIME_BINDING_HASH="$(echo "$approve_json" | jq -r '.runtime_binding_hash')"
    APPROVED_ATTESTATION_STATE="$(echo "$approve_json" | jq -r '.attestation_state')"
    APPROVED_MEASUREMENT="$(echo "$approve_json" | jq -r '.measurement')"
    APPROVED_DECISION_BINDING_JSON="$(echo "$approve_json" | jq -c -S '.decision_binding')"
    APPROVED_DECISION_BINDING_DIGEST="$(echo "$approve_json" | jq -r '.decision_binding_digest')"
    APPROVED_WITNESS_GENERATION="$(echo "$approve_json" | jq -r '.protected_compute_witness.runtime_generation')"
    APPROVED_WITNESS_BINDING_HASH="$(echo "$approve_json" | jq -r '.protected_compute_witness.runtime_binding_hash')"
    APPROVED_WITNESS_ENCODER_MEASUREMENT="$(echo "$approve_json" | jq -r '.protected_compute_witness.encoder_measurement')"
    APPROVED_WITNESS_HEAD_MEASUREMENT="$(echo "$approve_json" | jq -r '.protected_compute_witness.head_measurement')"
    APPROVED_WITNESS_ENCODER_LOAD_EPOCH="$(echo "$approve_json" | jq -r '.protected_compute_witness.encoder_load_epoch')"
    APPROVED_WITNESS_HEAD_LOAD_EPOCH="$(echo "$approve_json" | jq -r '.protected_compute_witness.head_load_epoch')"
    APPROVED_WITNESS_BUFFER_EPOCH="$(echo "$approve_json" | jq -r '.protected_compute_witness.buffer_epoch')"
    APPROVED_WITNESS_INPUT_ORIGIN="$(echo "$approve_json" | jq -r '.protected_compute_witness.input_origin')"
    APPROVED_EXECUTION_MODE="$(echo "$approve_json" | jq -r '.execution_binding.mode')"
    APPROVED_EXECUTION_INPUT_ORIGIN="$(echo "$approve_json" | jq -r '.execution_binding.input_origin')"
    APPROVED_EXECUTION_RUNTIME_GENERATION="$(echo "$approve_json" | jq -r '.execution_binding.runtime_generation')"
    APPROVED_EXECUTION_RUNTIME_BINDING_HASH="$(echo "$approve_json" | jq -r '.execution_binding.runtime_binding_hash')"
    APPROVED_EXECUTION_ENCODER_MEASUREMENT="$(echo "$approve_json" | jq -r '.execution_binding.encoder_measurement')"
    APPROVED_EXECUTION_HEAD_MEASUREMENT="$(echo "$approve_json" | jq -r '.execution_binding.head_measurement')"
    APPROVED_EXECUTION_ENCODER_LOAD_EPOCH="$(echo "$approve_json" | jq -r '.execution_binding.encoder_load_epoch')"
    APPROVED_EXECUTION_HEAD_LOAD_EPOCH="$(echo "$approve_json" | jq -r '.execution_binding.head_load_epoch')"
    APPROVED_EXECUTION_BUFFER_EPOCH="$(echo "$approve_json" | jq -r '.execution_binding.buffer_epoch')"
    APPROVED_PROTECTED_COMPONENTS="$(echo "$approve_json" | jq -c '.execution_binding.protected_components')"
    APPROVED_EXECUTION_BINDING_DIGEST="$(echo "$approve_json" | jq -r '.execution_binding_digest')"
    APPROVED_INTENT_SOURCE="$(echo "$approve_json" | jq -r '.intent_binding.source')"
    APPROVED_INTENT_SUMMARY="$(echo "$approve_json" | jq -r '.intent_binding.action_intent_summary')"
    APPROVED_ACTION_INTENT_DIGEST="$(echo "$approve_json" | jq -r '.intent_binding.action_intent_digest')"
    APPROVED_EGRESS_INTENT_DIGEST="$(echo "$approve_json" | jq -r '.intent_binding.egress_intent_digest')"

    assert_not_empty "confirmation_token" "$CONFIRMATION_TOKEN"
    assert_eq "approved display_hash" "$APPROVED_DISPLAY_HASH" "$DISPLAY_HASH"
    assert_eq "approved generation" "$APPROVED_GENERATION" "$APPROVAL_GENERATION"
    assert_eq "approved attestation_state" "$APPROVED_ATTESTATION_STATE" "$CONFIRMATION_ATTESTATION_STATE"
    assert_eq "approved measurement" "$APPROVED_MEASUREMENT" "$CONFIRMATION_MEASUREMENT"
    assert_eq "approved runtime_binding_hash" "$APPROVED_RUNTIME_BINDING_HASH" "$RUNTIME_BINDING_HASH"
    assert_json_present "approved decision_binding" "$APPROVED_DECISION_BINDING_JSON"
    assert_not_empty "approved decision_binding_digest" "$APPROVED_DECISION_BINDING_DIGEST"
    assert_eq "approved decision_binding" "$APPROVED_DECISION_BINDING_JSON" "$CHALLENGE_DECISION_BINDING_JSON"
    assert_eq "approved decision_binding_digest" "$APPROVED_DECISION_BINDING_DIGEST" "$CHALLENGE_DECISION_BINDING_DIGEST"
    assert_not_empty "approved witness runtime_generation" "$APPROVED_WITNESS_GENERATION"
    assert_not_empty "approved witness runtime_binding_hash" "$APPROVED_WITNESS_BINDING_HASH"
    assert_not_empty "approved witness encoder_measurement" "$APPROVED_WITNESS_ENCODER_MEASUREMENT"
    assert_not_empty "approved witness head_measurement" "$APPROVED_WITNESS_HEAD_MEASUREMENT"
    assert_not_empty "approved witness encoder_load_epoch" "$APPROVED_WITNESS_ENCODER_LOAD_EPOCH"
    assert_not_empty "approved witness head_load_epoch" "$APPROVED_WITNESS_HEAD_LOAD_EPOCH"
    assert_not_empty "approved witness input_origin" "$APPROVED_WITNESS_INPUT_ORIGIN"
    assert_not_empty "approved execution mode" "$APPROVED_EXECUTION_MODE"
    assert_not_empty "approved execution input_origin" "$APPROVED_EXECUTION_INPUT_ORIGIN"
    assert_not_empty "approved execution_binding_digest" "$APPROVED_EXECUTION_BINDING_DIGEST"
    assert_eq "approved execution_binding_digest" "$APPROVED_EXECUTION_BINDING_DIGEST" "$CHALLENGE_EXECUTION_BINDING_DIGEST"
    assert_eq "approved witness runtime_generation" "$APPROVED_WITNESS_GENERATION" "$APPROVAL_GENERATION"
    assert_eq "approved witness runtime_binding_hash" "$APPROVED_WITNESS_BINDING_HASH" "$CHALLENGE_WITNESS_BINDING_HASH"
    assert_eq "approved witness encoder_measurement" "$APPROVED_WITNESS_ENCODER_MEASUREMENT" "$CHALLENGE_WITNESS_ENCODER_MEASUREMENT"
    assert_eq "approved witness head_measurement" "$APPROVED_WITNESS_HEAD_MEASUREMENT" "$CHALLENGE_WITNESS_HEAD_MEASUREMENT"
    assert_eq "approved witness encoder_load_epoch" "$APPROVED_WITNESS_ENCODER_LOAD_EPOCH" "$CHALLENGE_WITNESS_ENCODER_LOAD_EPOCH"
    assert_eq "approved witness head_load_epoch" "$APPROVED_WITNESS_HEAD_LOAD_EPOCH" "$CHALLENGE_WITNESS_HEAD_LOAD_EPOCH"
    assert_eq "approved witness buffer_epoch" "$APPROVED_WITNESS_BUFFER_EPOCH" "$CHALLENGE_WITNESS_BUFFER_EPOCH"
    assert_eq "approved witness input_origin" "$APPROVED_WITNESS_INPUT_ORIGIN" "$CHALLENGE_WITNESS_INPUT_ORIGIN"
    assert_eq "approved execution mode" "$APPROVED_EXECUTION_MODE" "$CHALLENGE_EXECUTION_MODE"
    assert_eq "approved execution input_origin" "$APPROVED_EXECUTION_INPUT_ORIGIN" "$CHALLENGE_EXECUTION_INPUT_ORIGIN"
    assert_eq "approved execution runtime_generation" "$APPROVED_EXECUTION_RUNTIME_GENERATION" "$APPROVED_WITNESS_GENERATION"
    assert_eq "approved execution runtime_binding_hash" "$APPROVED_EXECUTION_RUNTIME_BINDING_HASH" "$APPROVED_WITNESS_BINDING_HASH"
    assert_eq "approved execution encoder_measurement" "$APPROVED_EXECUTION_ENCODER_MEASUREMENT" "$APPROVED_WITNESS_ENCODER_MEASUREMENT"
    assert_eq "approved execution head_measurement" "$APPROVED_EXECUTION_HEAD_MEASUREMENT" "$APPROVED_WITNESS_HEAD_MEASUREMENT"
    assert_eq "approved execution encoder_load_epoch" "$APPROVED_EXECUTION_ENCODER_LOAD_EPOCH" "$APPROVED_WITNESS_ENCODER_LOAD_EPOCH"
    assert_eq "approved execution head_load_epoch" "$APPROVED_EXECUTION_HEAD_LOAD_EPOCH" "$APPROVED_WITNESS_HEAD_LOAD_EPOCH"
    assert_eq "approved execution buffer_epoch" "$APPROVED_EXECUTION_BUFFER_EPOCH" "$CHALLENGE_EXECUTION_BUFFER_EPOCH"
    assert_eq "approved execution protected_components" "$APPROVED_PROTECTED_COMPONENTS" "$EXPECTED_CHALLENGE_PROTECTED_COMPONENTS"
    assert_eq "approved intent source" "$APPROVED_INTENT_SOURCE" "$CHALLENGE_INTENT_SOURCE"
    assert_eq "approved intent summary" "$APPROVED_INTENT_SUMMARY" "$CHALLENGE_INTENT_SUMMARY"
    assert_eq "approved action_intent_digest" "$APPROVED_ACTION_INTENT_DIGEST" "$CHALLENGE_ACTION_INTENT_DIGEST"
    assert_eq "approved egress_intent_digest" "$APPROVED_EGRESS_INTENT_DIGEST" "$CHALLENGE_EGRESS_INTENT_DIGEST"
}
