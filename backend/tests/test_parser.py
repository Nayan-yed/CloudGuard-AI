from pathlib import Path

import pytest

from app.parsers import CloudFormationParser, TemplateParseError

SAMPLES_DIR = Path(__file__).resolve().parents[2] / "samples"


def test_parse_valid_yaml_with_ref_and_sub_tags() -> None:
    content = (SAMPLES_DIR / "clean_s3_private.yaml").read_text(encoding="utf-8")
    parser = CloudFormationParser()
    result = parser.parse(content, filename="clean_s3_private.yaml")

    assert result.iac_type == "cloudformation"
    by_id = {r.logical_id: r for r in result.resources}
    assert set(by_id.keys()) == {"AccessLogsBucket", "AppDataBucket"}
    assert by_id["AccessLogsBucket"].resource_type == "AWS::S3::Bucket"
    assert by_id["AppDataBucket"].resource_type == "AWS::S3::Bucket"
    assert by_id["AccessLogsBucket"].line is not None and by_id["AccessLogsBucket"].line > 1
    assert by_id["AppDataBucket"].line is not None and by_id["AppDataBucket"].line > by_id["AccessLogsBucket"].line
    # AppDataBucket references AccessLogsBucket via !Ref
    assert by_id["AppDataBucket"].references == ["AccessLogsBucket"]


def test_parse_valid_json_template() -> None:
    content = """{
  "AWSTemplateFormatVersion": "2010-09-09",
  "Description": "JSON test template",
  "Resources": {
    "LogBucket": {
      "Type": "AWS::S3::Bucket"
    },
    "AppRole": {
      "Type": "AWS::IAM::Role",
      "DependsOn": "LogBucket",
      "Properties": {
        "RoleName": { "Fn::Sub": "${LogBucket}-role" }
      }
    }
  }
}"""
    parser = CloudFormationParser()
    result = parser.parse(content, filename="template.json")

    assert result.iac_type == "cloudformation"
    by_id = {r.logical_id: r for r in result.resources}
    assert set(by_id.keys()) == {"LogBucket", "AppRole"}
    assert by_id["LogBucket"].resource_type == "AWS::S3::Bucket"
    assert by_id["AppRole"].resource_type == "AWS::IAM::Role"
    assert by_id["LogBucket"].line is not None
    assert by_id["AppRole"].references == ["LogBucket"]


def test_parse_malformed_yaml_raises_with_line_number() -> None:
    bad_yaml = "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  Broken: [\n"
    parser = CloudFormationParser()
    with pytest.raises(TemplateParseError) as exc_info:
        parser.parse(bad_yaml, filename="broken.yaml")

    assert "syntax error" in exc_info.value.message.lower()
    assert exc_info.value.line is not None
    assert f"line {exc_info.value.line}" in exc_info.value.message.lower()


def test_parse_missing_resources_section_raises() -> None:
    no_resources = "AWSTemplateFormatVersion: '2010-09-09'\nDescription: Missing resources\n"
    parser = CloudFormationParser()
    with pytest.raises(TemplateParseError) as exc_info:
        parser.parse(no_resources, filename="no_resources.yaml")

    assert "Resources" in exc_info.value.message


def test_parse_empty_file_raises() -> None:
    parser = CloudFormationParser()
    with pytest.raises(TemplateParseError) as exc_info:
        parser.parse("   \n\t ", filename="empty.yaml")

    assert "empty" in exc_info.value.message.lower()
