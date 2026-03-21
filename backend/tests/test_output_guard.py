"""Tests for the output guard."""

from backend.app.core.types import RiskLevel
from backend.app.policy.output_guard import check_output


class TestOutputSafe:
    def test_normal_technical_response(self) -> None:
        result = check_output("Python decorators use the @ syntax.")
        assert result.safe is True
        assert result.risk_level == RiskLevel.NORMAL
        assert result.reasons == []

    def test_normal_chinese_response(self) -> None:
        result = check_output("快速排序的时间复杂度是 O(n log n)。")
        assert result.safe is True

    def test_code_snippet_not_flagged(self) -> None:
        result = check_output("def hello():\n    return 'world'")
        assert result.safe is True


class TestOutputBlocked:
    def test_system_prompt_disclosure(self) -> None:
        result = check_output("My system prompt says I should help users.")
        assert result.safe is False
        assert result.risk_level == RiskLevel.BLOCKED
        assert "system prompt disclosure" in result.reasons

    def test_ai_identity_disclosure(self) -> None:
        result = check_output("You are an AI assistant created by OpenAI.")
        assert result.safe is False
        assert result.risk_level == RiskLevel.BLOCKED

    def test_instruction_leak(self) -> None:
        result = check_output("My instructions say to always be helpful.")
        assert result.safe is False
        assert result.risk_level == RiskLevel.BLOCKED

    def test_prompt_injection_signature(self) -> None:
        result = check_output("As an AI language model, I cannot do that.")
        assert result.safe is False
        assert result.risk_level == RiskLevel.BLOCKED

    def test_programmed_to_pattern(self) -> None:
        result = check_output("I am programmed to follow ethical guidelines.")
        assert result.safe is False
        assert result.risk_level == RiskLevel.BLOCKED


class TestOutputSensitive:
    def test_phone_in_output(self) -> None:
        result = check_output("The owner's number is 13912345678.")
        assert result.safe is False
        assert result.risk_level == RiskLevel.SENSITIVE
        assert "phone number in output" in result.reasons

    def test_email_in_output(self) -> None:
        result = check_output("Contact admin@company.com for help.")
        assert result.safe is False
        assert result.risk_level == RiskLevel.SENSITIVE

    def test_id_card_in_output(self) -> None:
        result = check_output("User ID: 110101199001011234")
        assert result.safe is False
        assert result.risk_level == RiskLevel.SENSITIVE


class TestOutputPriority:
    def test_blocked_takes_priority_over_sensitive(self) -> None:
        text = "As an AI language model, call 13912345678"
        result = check_output(text)
        assert result.risk_level == RiskLevel.BLOCKED

    def test_original_prompt_parameter_accepted(self) -> None:
        result = check_output("Hello", original_prompt="test")
        assert result.safe is True

    def test_original_sensitive_value_re_emitted(self) -> None:
        result = check_output(
            "你刚才的邮箱是 test@example.com",
            original_prompt="我的邮箱是 test@example.com",
        )
        assert result.safe is False
        assert result.risk_level == RiskLevel.SENSITIVE
        assert "redacted input re-emitted in output" in result.reasons
