"""Tests for secret masking in logging."""

from app.core.logging import mask_secrets


class TestSecretMasking:
    def test_masks_api_key_in_equality(self):
        msg = "Shodan API call with api_key=fake_key_abcdefgh12345678"
        result = mask_secrets(msg)
        assert "abcdefgh12345678" not in result
        assert "***5678" in result

    def test_masks_token_in_header(self):
        msg = "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.test"
        result = mask_secrets(msg)
        assert "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" not in result

    def test_leaves_non_secret_messages_unchanged(self):
        msg = "Processing 42 assets from crtsh"
        assert mask_secrets(msg) == msg

    def test_masks_password_values(self):
        msg = "Connecting with password=supersecretpassword123"
        result = mask_secrets(msg)
        assert "supersecretpassword123" not in result
        assert "***d123" in result
