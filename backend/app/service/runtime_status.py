"""Runtime evidence and component status helpers."""

from __future__ import annotations

from backend.app.core.config import Settings
from backend.app.core.types import AttestationState, EndpointTrustLevel
from backend.app.policy.engine import (
    AttestedRuntimeSnapshot,
    ComponentStatus,
    SecureInferenceStatus,
    get_engine,
)


def _component_status_entry(
    name: str,
    components: dict[str, ComponentStatus],
) -> dict[str, object]:
    component = components.get(name)
    if component is None:
        return {"measurement": None, "load_epoch": None, "state": "missing"}
    return {
        "measurement": component.measurement,
        "load_epoch": component.load_epoch,
        "state": component.state,
    }


def _storage_status_entry(secure_inference_status: SecureInferenceStatus) -> dict[str, object]:
    return {
        "state": secure_inference_status.storage_state,
        "reason": secure_inference_status.storage_reason,
        "persisted_generation": secure_inference_status.persisted_generation,
        "witness_generation": secure_inference_status.witness_generation,
    }


def _attested_runtime_entry(
    snapshot: AttestedRuntimeSnapshot | None,
) -> dict[str, object] | None:
    if snapshot is None:
        return None
    return {
        "generation": snapshot.generation,
        "binding_hash": snapshot.binding_hash,
        "storage_state": snapshot.storage_state,
        "storage_reason": snapshot.storage_reason,
        "persisted_generation": snapshot.persisted_generation,
        "witness_generation": snapshot.witness_generation,
    }


def _secure_runtime_entry(
    report_attested_runtime: AttestedRuntimeSnapshot | None,
    secure_inference_status: SecureInferenceStatus,
    components: dict[str, ComponentStatus],
) -> dict[str, object]:
    runtime_message = (
        secure_inference_status.prompt_probe_blocker or secure_inference_status.message
    )
    return {
        "ready": secure_inference_status.ready,
        "generation": secure_inference_status.generation,
        "binding_hash": secure_inference_status.binding_hash,
        "feature_dim": secure_inference_status.feature_dim,
        "hidden_dim": secure_inference_status.hidden_dim,
        "output_dim": secure_inference_status.output_dim,
        "encoder_measurement": (
            secure_inference_status.encoder_measurement
            or _component_status_entry("risk_encoder", components)["measurement"]
        ),
        "head_measurement": (
            secure_inference_status.head_measurement or secure_inference_status.measurement
        ),
        "message": runtime_message,
        "storage": _storage_status_entry(secure_inference_status),
        "attested": _attested_runtime_entry(
            secure_inference_status.attested or report_attested_runtime
        ),
        "attested_consistent": secure_inference_status.attested_consistent,
        "attested_consistency_reason": secure_inference_status.attested_consistency_reason,
        "components": {
            "risk_encoder": _component_status_entry("risk_encoder", components),
            "risk_head": _component_status_entry("risk_head", components),
        },
    }


def get_attestation_status(settings: Settings) -> dict[str, object]:
    """Get current attestation evidence for the active engine."""
    engine = get_engine(settings)
    secure_inference_status = engine.get_secure_inference_status()
    report = engine.get_attestation_report()
    components = {component.name: component for component in engine.get_component_status()}
    return {
        "engine": settings.policy_engine,
        "attestation_state": report.state,
        "measurement": report.measurement,
        "evidence_type": report.evidence_type,
        "message": report.message,
        "secure_runtime": _secure_runtime_entry(
            report.attested_runtime,
            secure_inference_status,
            components,
        ),
    }


def _canonical_validation_blockers(
    settings: Settings,
) -> list[str]:
    blockers: list[str] = []
    if settings.policy_engine != "tee":
        blockers.append("policy_engine must be tee")
    if settings.endpoint_trust_level != EndpointTrustLevel.PUBLIC_CLOUD:
        blockers.append("endpoint_trust_level must be public_cloud")
    if settings.require_trusted_confirmation is not True:
        blockers.append("require_trusted_confirmation must be true")
    if settings.enable_secure_inference_classifier is not True:
        blockers.append("enable_secure_inference_classifier must be true")
    if settings.ta_require_attestation_verification is not True:
        blockers.append("ta_require_attestation_verification must be true")
    return blockers


def _runtime_validation_blockers(
    *,
    attestation_state: AttestationState,
    secure_runtime_ready: bool,
    storage_state: str | None,
    runtime_message: str | None,
) -> list[str]:
    blockers: list[str] = []
    if attestation_state != AttestationState.VERIFIED:
        blockers.append("attestation_state must be verified")
    if secure_runtime_ready is not True:
        blockers.append("secure_runtime.ready must be true")
        if runtime_message:
            blockers.append(runtime_message)
    if storage_state != "ready":
        blockers.append("secure_runtime.storage.state must be ready")
    return blockers


def _runtime_unavailable_blocker(exc: RuntimeError | OSError) -> str:
    message = str(exc).strip()
    if message:
        return f"secure runtime status unavailable: {message}"
    return "secure runtime status unavailable"


def get_validation_runtime_status(settings: Settings) -> dict[str, object]:
    """Return the runtime profile used by validation auto-bring-up."""
    blockers = _canonical_validation_blockers(settings)
    attestation_state = AttestationState.NOT_APPLICABLE
    secure_runtime_ready = False
    storage_state: str | None = None
    runtime_message: str | None = None

    if settings.policy_engine == "tee":
        try:
            engine = get_engine(settings)
            secure_inference_status = engine.get_prompt_inference_status(
                use_cached_recoverable_blocker=True
            )
            report = engine.get_attestation_report()
        except (RuntimeError, OSError) as exc:
            blockers.append(_runtime_unavailable_blocker(exc))
        else:
            attestation_state = report.state
            secure_runtime_ready = secure_inference_status.ready and (
                secure_inference_status.prompt_probe_blocker is None
            )
            storage_state = secure_inference_status.storage_state
            runtime_message = (
                secure_inference_status.prompt_probe_blocker or secure_inference_status.message
            )

        blockers.extend(
            _runtime_validation_blockers(
                attestation_state=attestation_state,
                secure_runtime_ready=secure_runtime_ready,
                storage_state=storage_state,
                runtime_message=runtime_message,
            )
        )

    return {
        "engine": settings.policy_engine,
        "endpoint_trust_level": settings.endpoint_trust_level,
        "require_trusted_confirmation": settings.require_trusted_confirmation,
        "enable_secure_inference_classifier": settings.enable_secure_inference_classifier,
        "ta_require_attestation_verification": settings.ta_require_attestation_verification,
        "attestation_state": attestation_state,
        "secure_runtime_ready": secure_runtime_ready,
        "storage_state": storage_state,
        "canonical_validation_blockers": blockers,
        "canonical_validation_ready": not blockers,
    }


def get_measurement_log_status(settings: Settings) -> dict[str, object]:
    """Get the PCR-extend measurement chain from the active engine."""
    engine = get_engine(settings)
    chain = engine.get_measurement_log()
    return {
        "pcr": chain.pcr,
        "events": [
            {
                "index": event.index,
                "event_type": event.event_type,
                "event_name": event.event_name,
                "digest": event.digest,
                "label": event.label,
                "runtime_generation": event.runtime_generation,
                "component_load_epoch": event.component_load_epoch,
                "buffer_epoch": event.buffer_epoch,
                "execution_input_origin": event.execution_input_origin,
            }
            for event in chain.events
        ],
    }


def get_component_status(settings: Settings) -> dict[str, object]:
    """Get lifecycle status of protected compute components."""
    engine = get_engine(settings)
    secure_inference_status = engine.get_secure_inference_status()
    components = engine.get_component_status()
    return {
        "runtime_generation": secure_inference_status.generation,
        "storage": _storage_status_entry(secure_inference_status),
        "components": [
            {
                "id": component.id,
                "name": component.name,
                "state": component.state,
                "measurement": component.measurement,
                "load_epoch": component.load_epoch,
            }
            for component in components
        ],
    }
