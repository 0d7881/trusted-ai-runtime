#!/usr/bin/env python3
"""Enforce narrow proof-path contracts for caller-visible confirmation evidence."""

from __future__ import annotations

import ast
import sys
from dataclasses import dataclass
from pathlib import Path

from proof_path_contract_rules import (
    _assert_approve_confirmation_uses_surface_projection,
    _assert_chat_audit_validates_shared_buffer_lineage,
    _assert_create_confirmation_challenge_uses_surface_projection,
    _assert_log_chat_event_uses_lineage_validator,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
CHAT_CONFIRMATION = REPO_ROOT / "backend/app/service/chat_confirmation.py"
CONFIRMATION = REPO_ROOT / "backend/app/service/confirmation.py"
CONFIRMATION_MATERIAL = REPO_ROOT / "backend/app/service/confirmation_material.py"
CONFIRMATION_POLICY = REPO_ROOT / "backend/app/service/confirmation_policy.py"
PIPELINE = REPO_ROOT / "backend/app/service/pipeline.py"
ROUTES_CHAT = REPO_ROOT / "backend/app/api/routes_chat.py"
CHAT_AUDIT = REPO_ROOT / "backend/app/service/chat_audit.py"

_FunctionLike = ast.FunctionDef | ast.AsyncFunctionDef
# Keep these contract names in the entry script; validation hooks assert this file continues
# to cover the public proof-surface helpers and lineage validators.
PROOF_PATH_PUBLIC_CONTRACT_SYMBOLS = (
    "challenge_result_payload_from_surface",
    "approve_result_payload_from_surface",
    "validate_execution_binding_contract",
    "validate_intent_adjudication_digest",
)


@dataclass(frozen=True)
class _ProofPathTargets:
    resolve_confirmation: ast.FunctionDef
    approve_confirmation: _FunctionLike
    create_confirmation_challenge: _FunctionLike
    open_confirmation_context: _FunctionLike
    build_confirmation_context: _FunctionLike
    confirmation_material_from_context: _FunctionLike
    session_bound_confirmation_material: _FunctionLike
    resolve_audit_material: _FunctionLike
    chat_route: _FunctionLike
    validate_execution_lineage_evidence: _FunctionLike
    log_chat_event: _FunctionLike
    apply_secure_decision: _FunctionLike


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


def _find_function(
    module: ast.Module,
    name: str,
    path: Path,
) -> ast.FunctionDef | ast.AsyncFunctionDef:
    for node in module.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name:
            return node
    msg = f"{path.relative_to(REPO_ROOT)} is missing {name}()"
    raise RuntimeError(msg)


def _find_nested_function(
    function: ast.FunctionDef | ast.AsyncFunctionDef,
    name: str,
    path: Path,
) -> ast.FunctionDef | ast.AsyncFunctionDef:
    for node in function.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name:
            return node
    msg = f"{path.relative_to(REPO_ROOT)} is missing nested {name}()"
    raise RuntimeError(msg)


def _call_name(node: ast.Call) -> str | None:
    if isinstance(node.func, ast.Name):
        return node.func.id
    chain = _attr_chain(node.func)
    if chain is None:
        return None
    return ".".join(chain)


def _assert_no_direct_attestation_report(resolve_confirmation: ast.FunctionDef) -> None:
    for node in ast.walk(resolve_confirmation):
        if not isinstance(node, ast.Call):
            continue
        chain = _attr_chain(node.func)
        if chain and chain[-1] == "get_attestation_report":
            msg = (
                "resolve_confirmation() must not read top-level replay runtime proof from "
                "get_attestation_report()"
            )
            raise RuntimeError(msg)


def _assert_runtime_evidence_fetch(resolve_confirmation: ast.FunctionDef) -> None:
    for node in ast.walk(resolve_confirmation):
        if not isinstance(node, ast.Call):
            continue
        chain = _attr_chain(node.func)
        if chain == ("engine", "get_confirmation_runtime_evidence"):
            return
    msg = (
        "resolve_confirmation() must fetch replay top-level proof via "
        "get_confirmation_runtime_evidence()"
    )
    raise RuntimeError(msg)


def _assert_build_context_uses_runtime_evidence(resolve_confirmation: ast.FunctionDef) -> None:
    for node in ast.walk(resolve_confirmation):
        if not isinstance(node, ast.Call):
            continue
        if not isinstance(node.func, ast.Name) or node.func.id != "build_confirmation_context":
            continue
        keyword_values = {keyword.arg: keyword.value for keyword in node.keywords if keyword.arg}
        runtime_evidence = keyword_values.get("runtime_evidence")
        if runtime_evidence is None or _attr_chain(runtime_evidence) != ("runtime_evidence",):
            msg = (
                "resolve_confirmation() must build caller-visible replay runtime proof "
                "from runtime_evidence"
            )
            raise RuntimeError(msg)
        for forbidden_keyword in (
            "attestation_state",
            "measurement",
            "evidence_type",
            "runtime_binding_hash",
        ):
            if forbidden_keyword in keyword_values:
                msg = (
                    "resolve_confirmation() must not pass top-level replay proof "
                    f"via keyword '{forbidden_keyword}'"
                )
                raise RuntimeError(msg)
        return
    msg = "resolve_confirmation() is missing build_confirmation_context()"
    raise RuntimeError(msg)


def _assert_approve_confirmation_uses_runtime_evidence(
    approve_confirmation: ast.FunctionDef,
) -> None:
    fetched_runtime_evidence = False
    for node in ast.walk(approve_confirmation):
        if not isinstance(node, ast.Call):
            continue
        chain = _attr_chain(node.func)
        if chain == ("engine", "get_attestation_report"):
            msg = (
                "approve_confirmation() must not read caller-visible confirmation proof "
                "from get_attestation_report()"
            )
            raise RuntimeError(msg)
        if chain == ("engine", "get_confirmation_runtime_evidence"):
            fetched_runtime_evidence = True
    if not fetched_runtime_evidence:
        msg = (
            "approve_confirmation() must fetch caller-visible confirmation proof via "
            "get_confirmation_runtime_evidence()"
        )
        raise RuntimeError(msg)


def _assert_open_context_uses_session_runtime_evidence(
    open_confirmation_context: ast.FunctionDef,
) -> None:
    built_runtime_evidence = False
    for node in ast.walk(open_confirmation_context):
        if not isinstance(node, ast.Call):
            continue
        if (
            isinstance(node.func, ast.Name)
            and node.func.id == "_confirmation_runtime_evidence_from_session"
        ):
            built_runtime_evidence = True
            continue
        if not isinstance(node.func, ast.Name) or node.func.id != "build_confirmation_context":
            continue
        keyword_values = {keyword.arg: keyword.value for keyword in node.keywords if keyword.arg}
        runtime_evidence = keyword_values.get("runtime_evidence")
        if runtime_evidence is None or _attr_chain(runtime_evidence) != ("runtime_evidence",):
            msg = (
                "open_confirmation_context() must pass caller-visible challenge proof "
                "via session-derived runtime_evidence"
            )
            raise RuntimeError(msg)
        for forbidden_keyword in (
            "attestation_state",
            "measurement",
            "evidence_type",
            "runtime_binding_hash",
        ):
            if forbidden_keyword in keyword_values:
                msg = (
                    "open_confirmation_context() must not pass top-level challenge proof "
                    f"via keyword '{forbidden_keyword}'"
                )
                raise RuntimeError(msg)
    if not built_runtime_evidence:
        msg = (
            "open_confirmation_context() must derive caller-visible challenge proof via "
            "_confirmation_runtime_evidence_from_session()"
        )
        raise RuntimeError(msg)


def _assert_build_context_preserves_execution_lineage(
    build_confirmation_context: ast.FunctionDef,
) -> None:
    validated_material = False
    preserved_execution_lineage = False

    for node in ast.walk(build_confirmation_context):
        if not isinstance(node, ast.Call):
            continue
        call_name = _call_name(node)
        if call_name == "_validated_confirmation_material":
            validated_material = True
            continue
        if call_name != "ConfirmationContext":
            continue
        keyword_values = {keyword.arg: keyword.value for keyword in node.keywords if keyword.arg}
        execution_lineage_digest = keyword_values.get("execution_lineage_digest")
        if _attr_chain(execution_lineage_digest) == (
            "validated_material",
            "execution_lineage_digest",
        ):
            preserved_execution_lineage = True

    if not validated_material:
        msg = "build_confirmation_context() must revalidate canonical confirmation material"
        raise RuntimeError(msg)
    if not preserved_execution_lineage:
        msg = (
            "build_confirmation_context() must preserve execution_lineage_digest from "
            "validated_material"
        )
        raise RuntimeError(msg)


def _assert_context_material_revalidation(
    confirmation_material_from_context: ast.FunctionDef,
) -> None:
    for node in ast.walk(confirmation_material_from_context):
        if isinstance(node, ast.Call) and _call_name(node) == "_validated_confirmation_material":
            return
    msg = "confirmation_material_from_context() must revalidate canonical confirmation material"
    raise RuntimeError(msg)


def _assert_session_bound_material_resolves_lineage(
    session_bound_confirmation_material: ast.FunctionDef,
) -> None:
    for node in ast.walk(session_bound_confirmation_material):
        if (
            isinstance(node, ast.Call)
            and _call_name(node) == "_resolve_session_bound_execution_lineage_digest"
        ):
            return
    msg = (
        "_session_bound_confirmation_material() must resolve session-bound execution lineage "
        "through _resolve_session_bound_execution_lineage_digest()"
    )
    raise RuntimeError(msg)


def _assert_pipeline_uses_context_material_helper(
    resolve_audit_material: ast.FunctionDef,
) -> None:
    uses_helper = False
    for node in ast.walk(resolve_audit_material):
        if not isinstance(node, ast.Call):
            continue
        call_name = _call_name(node)
        if call_name == "ConfirmationMaterial":
            msg = (
                "_resolve_audit_material() must not rebuild ConfirmationMaterial manually; "
                "use confirmation_material_from_context()"
            )
            raise RuntimeError(msg)
        if call_name == "confirmation_material_from_context":
            uses_helper = True
    if not uses_helper:
        msg = (
            "_resolve_audit_material() must rebuild context material via "
            "confirmation_material_from_context()"
        )
        raise RuntimeError(msg)


def _assert_chat_route_uses_confirmation_surface(
    chat_route: ast.FunctionDef | ast.AsyncFunctionDef,
) -> None:
    uses_surface_helper = False

    for node in ast.walk(chat_route):
        if isinstance(node, ast.Call) and _call_name(node) == "confirmation_surface_from_context":
            uses_surface_helper = True
            continue
        chain = _attr_chain(node)
        if chain is None:
            continue
        if len(chain) > 2 and chain[:2] == ("result", "confirmation_context"):
            msg = (
                "routes_chat.chat() must not hand-pick caller-visible confirmation evidence "
                "from result.confirmation_context; use confirmation_surface_from_context()"
            )
            raise RuntimeError(msg)
    if not uses_surface_helper:
        msg = (
            "routes_chat.chat() must project caller-visible confirmation evidence via "
            "confirmation_surface_from_context()"
        )
        raise RuntimeError(msg)


def _assert_secure_decision_uses_authoritative_execution_binding(
    apply_secure_decision: ast.FunctionDef | ast.AsyncFunctionDef,
) -> None:
    uses_authoritative_binding = False
    reconstructs_binding = False

    for node in ast.walk(apply_secure_decision):
        chain = _attr_chain(node)
        if chain == ("decision", "execution_binding"):
            uses_authoritative_binding = True
        if isinstance(node, ast.Call) and _call_name(node) == "_execution_binding":
            reconstructs_binding = True

    if not uses_authoritative_binding:
        msg = "apply_secure_decision() must consume decision.execution_binding as authoritative"
        raise RuntimeError(msg)
    if reconstructs_binding:
        msg = (
            "apply_secure_decision() must not rebuild execution binding from preflight "
            "runtime status"
        )
        raise RuntimeError(msg)


def _resolve_proof_path_targets() -> _ProofPathTargets:
    chat_confirmation = ast.parse(CHAT_CONFIRMATION.read_text(encoding="utf-8"))
    confirmation = ast.parse(CONFIRMATION.read_text(encoding="utf-8"))
    confirmation_material = ast.parse(CONFIRMATION_MATERIAL.read_text(encoding="utf-8"))
    confirmation_policy = ast.parse(CONFIRMATION_POLICY.read_text(encoding="utf-8"))
    pipeline = ast.parse(PIPELINE.read_text(encoding="utf-8"))
    routes_chat = ast.parse(ROUTES_CHAT.read_text(encoding="utf-8"))
    chat_audit = ast.parse(CHAT_AUDIT.read_text(encoding="utf-8"))
    resolve_confirmation = _find_function(
        chat_confirmation,
        "resolve_confirmation",
        CHAT_CONFIRMATION,
    )
    approve_confirmation = _find_function(
        confirmation,
        "approve_confirmation",
        CONFIRMATION,
    )
    create_confirmation_challenge = _find_function(
        confirmation,
        "create_confirmation_challenge",
        CONFIRMATION,
    )
    evaluate_policy = _find_function(
        confirmation_policy,
        "evaluate_policy",
        CONFIRMATION_POLICY,
    )
    return _ProofPathTargets(
        resolve_confirmation=resolve_confirmation,
        approve_confirmation=approve_confirmation,
        create_confirmation_challenge=create_confirmation_challenge,
        open_confirmation_context=_find_function(
            confirmation_material,
            "open_confirmation_context",
            CONFIRMATION_MATERIAL,
        ),
        build_confirmation_context=_find_function(
            confirmation_material,
            "build_confirmation_context",
            CONFIRMATION_MATERIAL,
        ),
        confirmation_material_from_context=_find_function(
            confirmation_material,
            "confirmation_material_from_context",
            CONFIRMATION_MATERIAL,
        ),
        session_bound_confirmation_material=_find_function(
            confirmation_material,
            "_session_bound_confirmation_material",
            CONFIRMATION_MATERIAL,
        ),
        resolve_audit_material=_find_function(
            pipeline,
            "_resolve_audit_material",
            PIPELINE,
        ),
        chat_route=_find_function(
            routes_chat,
            "chat",
            ROUTES_CHAT,
        ),
        validate_execution_lineage_evidence=_find_function(
            chat_audit,
            "_validate_execution_lineage_evidence",
            CHAT_AUDIT,
        ),
        log_chat_event=_find_function(
            chat_audit,
            "log_chat_event",
            CHAT_AUDIT,
        ),
        apply_secure_decision=_find_nested_function(
            evaluate_policy,
            "apply_secure_decision",
            CONFIRMATION_POLICY,
        ),
    )


def _assert_proof_path_contracts(targets: _ProofPathTargets) -> None:
    _assert_no_direct_attestation_report(targets.resolve_confirmation)
    _assert_runtime_evidence_fetch(targets.resolve_confirmation)
    _assert_build_context_uses_runtime_evidence(targets.resolve_confirmation)
    _assert_approve_confirmation_uses_runtime_evidence(targets.approve_confirmation)
    _assert_create_confirmation_challenge_uses_surface_projection(
        targets.create_confirmation_challenge
    )
    _assert_approve_confirmation_uses_surface_projection(targets.approve_confirmation)
    _assert_open_context_uses_session_runtime_evidence(targets.open_confirmation_context)
    _assert_build_context_preserves_execution_lineage(targets.build_confirmation_context)
    _assert_context_material_revalidation(targets.confirmation_material_from_context)
    _assert_session_bound_material_resolves_lineage(targets.session_bound_confirmation_material)
    _assert_pipeline_uses_context_material_helper(targets.resolve_audit_material)
    _assert_chat_route_uses_confirmation_surface(targets.chat_route)
    _assert_chat_audit_validates_shared_buffer_lineage(targets.validate_execution_lineage_evidence)
    _assert_log_chat_event_uses_lineage_validator(targets.log_chat_event)
    _assert_secure_decision_uses_authoritative_execution_binding(targets.apply_secure_decision)


def main() -> int:
    _assert_proof_path_contracts(_resolve_proof_path_targets())
    sys.stdout.write("proof-path contracts: OK\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
