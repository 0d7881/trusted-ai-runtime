#!/usr/bin/env python3
from __future__ import annotations

import ast


def _attr_chain(node: ast.AST) -> tuple[str, ...] | None:
    parts: list[str] = []
    current = node
    while isinstance(current, ast.Attribute):
        parts.append(current.attr)
        current = current.value
    if not isinstance(current, ast.Name):
        return None
    parts.append(current.id)
    return tuple(reversed(parts))


def _call_name(node: ast.Call) -> str | None:
    if isinstance(node.func, ast.Name):
        return node.func.id
    chain = _attr_chain(node.func)
    if chain is None:
        return None
    return ".".join(chain)


def _assert_create_confirmation_challenge_uses_surface_projection(
    create_confirmation_challenge: ast.FunctionDef | ast.AsyncFunctionDef,
) -> None:
    uses_surface = False

    for node in ast.walk(create_confirmation_challenge):
        if not isinstance(node, ast.Call):
            continue
        call_name = _call_name(node)
        if call_name == "confirmation_surface_from_context":
            uses_surface = True
            continue
        if call_name != "ConfirmationChallengeResult":
            continue
        if any(
            keyword.arg is None
            and isinstance(keyword.value, ast.Call)
            and _call_name(keyword.value) == "challenge_result_payload_from_surface"
            for keyword in node.keywords
        ):
            continue
        msg = (
            "create_confirmation_challenge() must project caller-visible challenge proof "
            "via challenge_result_payload_from_surface()"
        )
        raise RuntimeError(msg)

    if not uses_surface:
        msg = (
            "create_confirmation_challenge() must rebuild caller-visible challenge proof via "
            "confirmation_surface_from_context()"
        )
        raise RuntimeError(msg)


def _assert_approve_confirmation_uses_surface_projection(
    approve_confirmation: ast.FunctionDef | ast.AsyncFunctionDef,
) -> None:
    uses_material_rebuild = False
    uses_context = False
    uses_surface = False

    for node in ast.walk(approve_confirmation):
        if not isinstance(node, ast.Call):
            continue
        call_name = _call_name(node)
        if call_name == "confirmation_material_from_derived":
            uses_material_rebuild = True
            continue
        if call_name == "build_confirmation_context":
            uses_context = True
            continue
        if call_name == "confirmation_surface_from_context":
            uses_surface = True
            continue
        if call_name != "ConfirmationApproveResult":
            continue
        if any(
            keyword.arg is None
            and isinstance(keyword.value, ast.Call)
            and _call_name(keyword.value) == "approve_result_payload_from_surface"
            for keyword in node.keywords
        ):
            continue
        msg = (
            "approve_confirmation() must project caller-visible approval proof via "
            "approve_result_payload_from_surface()"
        )
        raise RuntimeError(msg)

    if not uses_material_rebuild:
        msg = (
            "approve_confirmation() must rebuild canonical approval material via "
            "confirmation_material_from_derived()"
        )
        raise RuntimeError(msg)
    if not uses_context:
        msg = (
            "approve_confirmation() must rebuild caller-visible approval proof via "
            "build_confirmation_context()"
        )
        raise RuntimeError(msg)
    if not uses_surface:
        msg = (
            "approve_confirmation() must project caller-visible approval proof via "
            "confirmation_surface_from_context()"
        )
        raise RuntimeError(msg)


def _assert_chat_audit_validates_shared_buffer_lineage(
    validate_execution_lineage_evidence: ast.FunctionDef | ast.AsyncFunctionDef,
) -> None:
    required_calls = {
        "validate_execution_binding_contract": False,
        "build_execution_binding_digest": False,
        "validate_intent_adjudication_digest": False,
    }

    for node in ast.walk(validate_execution_lineage_evidence):
        if not isinstance(node, ast.Call):
            continue
        call_name = _call_name(node)
        if call_name in required_calls:
            required_calls[call_name] = True

    for call_name, present in required_calls.items():
        if present:
            continue
        msg = (
            "_validate_execution_lineage_evidence() must enforce shared-buffer lineage "
            f"via {call_name}()"
        )
        raise RuntimeError(msg)


def _assert_log_chat_event_uses_lineage_validator(
    log_chat_event: ast.FunctionDef | ast.AsyncFunctionDef,
) -> None:
    for node in ast.walk(log_chat_event):
        if (
            isinstance(node, ast.Call)
            and _call_name(node) == "_validate_execution_lineage_evidence"
        ):
            return
    msg = "log_chat_event() must validate shared-buffer execution lineage before audit signing"
    raise RuntimeError(msg)
