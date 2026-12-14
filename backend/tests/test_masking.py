"""Unit tests verifying secret masking across templates, defaults, AWS keys, and evidence."""

from pathlib import Path

import pytest

from app.schemas import Finding
from app.security import (
    SecretRestorationError,
    mask_template_and_findings,
    mask_text,
    restore_secrets,
)

SAMPLES_DIR = Path(__file__).resolve().parents[2] / "samples"


def test_fake_password_in_sample_is_masked_in_template_and_findings() -> None:
    raw = (SAMPLES_DIR / "vuln_hardcoded_password.yaml").read_text(encoding="utf-8")
    assert "FakeTestPassword123!DoNotUse" in raw

    finding = Finding(
        id="f-1",
        scan_id="s-1",
        sources=["cfn-lint"],
        confirmed=True,
        rule_id="W2501",
        category="hardcoded_secret",
        title="Hardcoded password FakeTestPassword123!DoNotUse",
        severity="CRITICAL",
        resource_id="AnalyticsDatabase",
        resource_type="AWS::RDS::DBInstance",
        evidence="MasterUserPassword: FakeTestPassword123!DoNotUse",
    )

    res = mask_template_and_findings(raw, [finding])

    assert "FakeTestPassword123!DoNotUse" not in res.masked_template
    assert "FakeTestPassword123!DoNotUse" not in (res.masked_findings[0].evidence or "")
    assert "FakeTestPassword123!DoNotUse" not in res.masked_findings[0].title
    assert "<REDACTED_SECRET_1>" in res.masked_template
    assert res.secret_map["<REDACTED_SECRET_1>"] == "FakeTestPassword123!DoNotUse"


def test_masks_secret_token_key_parameter_defaults_and_aws_access_keys() -> None:
    template = """AWSTemplateFormatVersion: '2010-09-09'
Parameters:
  AdminPassword:
    Type: String
    NoEcho: true
    Default: SuperSecretDefaultPass99!
  ApiToken:
    Type: String
    Default: tok_live_fake_99887766
Resources:
  AppConfig:
    Type: AWS::SSM::Parameter
    Properties:
      ApiKey: sk_fake_api_key_123456
      SecretString: my-super-secret-value
      AccessKeyId: AKIAIOSFODNN7EXAMPLE
      SafeRefPassword: !Ref AdminPassword
      DynamicSecret: '{{resolve:secretsmanager:my-db:SecretString:password}}'
"""
    masked, secret_map = mask_text(template)

    for raw_secret in (
        "SuperSecretDefaultPass99!",
        "tok_live_fake_99887766",
        "sk_fake_api_key_123456",
        "my-super-secret-value",
        "AKIAIOSFODNN7EXAMPLE",
    ):
        assert raw_secret not in masked
        assert raw_secret in secret_map.values()

    # CloudFormation references and dynamic references must remain intact
    assert "!Ref AdminPassword" in masked
    assert "{{resolve:secretsmanager:my-db:SecretString:password}}" in masked


def test_restore_secrets_happy_path_and_missing_placeholder_fails() -> None:
    smap = {"<REDACTED_SECRET_1>": "MyOriginalValue123"}
    ok = restore_secrets("ApiKey: <REDACTED_SECRET_1>\n", smap, fixing_hardcoded_secret=False)
    assert ok == "ApiKey: MyOriginalValue123\n"

    # Dropped or altered placeholder must fail safely
    with pytest.raises(SecretRestorationError, match="dropped or altered"):
        restore_secrets("ApiKey: <REDACTED_1>\n", smap, fixing_hardcoded_secret=False)

    # Unknown leftover placeholder must fail safely
    with pytest.raises(SecretRestorationError, match="unknown secret placeholder"):
        restore_secrets(
            "ApiKey: <REDACTED_SECRET_1>\nOther: <REDACTED_SECRET_9>\n",
            smap,
            fixing_hardcoded_secret=False,
        )


def test_hardcoded_secret_fix_requires_dynamic_ref_and_never_restores_password() -> None:
    smap = {"<REDACTED_SECRET_1>": "FakeTestPassword123!DoNotUse"}
    good_patch = "MasterUserPassword: '{{resolve:secretsmanager:analytics-db:SecretString:password}}'\n"
    out = restore_secrets(good_patch, smap, fixing_hardcoded_secret=True)
    assert "FakeTestPassword123!DoNotUse" not in out
    assert "{{resolve:secretsmanager:analytics-db:SecretString:password}}" in out

    # Leaving placeholder instead of dynamic reference must fail
    with pytest.raises(SecretRestorationError, match="dynamic reference"):
        restore_secrets("MasterUserPassword: <REDACTED_SECRET_1>\n", smap, fixing_hardcoded_secret=True)
