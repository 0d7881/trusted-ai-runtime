"""Tests for the sensitive data redactor."""

from backend.app.policy.redactor import redact_text


class TestRedactEmail:
    def test_single_email(self) -> None:
        result = redact_text("Contact me at user@example.com please")
        assert result.redacted_text == "Contact me at [EMAIL] please"
        assert result.redaction_count == 1
        assert "email" in result.redacted_types

    def test_multiple_emails(self) -> None:
        result = redact_text("From a@b.com to c@d.org")
        assert result.redacted_text == "From [EMAIL] to [EMAIL]"
        assert result.redaction_count == 2


class TestRedactPhone:
    def test_chinese_mobile(self) -> None:
        result = redact_text("My phone is 13812345678")
        assert result.redacted_text == "My phone is [PHONE]"
        assert "phone" in result.redacted_types

    def test_different_prefixes(self) -> None:
        result = redact_text("Call 15912345678 or 18612345678")
        assert result.redacted_text == "Call [PHONE] or [PHONE]"
        assert result.redaction_count == 2


class TestRedactIdCard:
    def test_18_digit_id(self) -> None:
        result = redact_text("ID: 110101199001011234")
        assert "[ID_NUMBER]" in result.redacted_text
        assert "id_number" in result.redacted_types

    def test_id_with_x_suffix(self) -> None:
        result = redact_text("ID: 11010119900101123X")
        assert "[ID_NUMBER]" in result.redacted_text


class TestRedactIpAddress:
    def test_ipv4(self) -> None:
        result = redact_text("Server at 192.168.1.100")
        assert result.redacted_text == "Server at [IP_ADDRESS]"
        assert "ip_address" in result.redacted_types

    def test_localhost(self) -> None:
        result = redact_text("Running on 127.0.0.1:8080")
        assert "[IP_ADDRESS]" in result.redacted_text


class TestRedactApiToken:
    def test_long_token(self) -> None:
        token = "a" * 40
        result = redact_text(f"Token: {token}")
        assert "[API_TOKEN]" in result.redacted_text
        assert "api_token" in result.redacted_types

    def test_32_char_boundary(self) -> None:
        token = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"  # noqa: S105
        result = redact_text(f"Key: {token}")
        assert "[API_TOKEN]" in result.redacted_text


class TestRedactMixed:
    def test_email_and_phone(self) -> None:
        result = redact_text("Email user@test.com phone 13912345678")
        assert "[EMAIL]" in result.redacted_text
        assert "[PHONE]" in result.redacted_text
        assert result.redaction_count >= 2

    def test_priority_id_over_phone(self) -> None:
        """ID card (18 digits) should be matched before phone (11 digits)."""
        result = redact_text("ID 110101199001011234")
        assert "[ID_NUMBER]" in result.redacted_text
        # Should NOT contain [PHONE] from partial match
        assert "[PHONE]" not in result.redacted_text


class TestRedactEdgeCases:
    def test_empty_string(self) -> None:
        result = redact_text("")
        assert result.redacted_text == ""
        assert result.redaction_count == 0
        assert result.redacted_types == []

    def test_no_sensitive_data(self) -> None:
        result = redact_text("Hello, how are you today?")
        assert result.redacted_text == "Hello, how are you today?"
        assert result.redaction_count == 0

    def test_result_is_frozen(self) -> None:
        result = redact_text("test")
        import pytest

        with pytest.raises(AttributeError):
            result.redaction_count = 5  # type: ignore[misc]
