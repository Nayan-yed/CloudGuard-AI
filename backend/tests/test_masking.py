"""Unit tests verifying secret masking across templates, defaults, AWS keys, and evidence."""

from pathlib import Path

from app.schemas import Finding
from app.security import mask_template_and_findings, mask_text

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
