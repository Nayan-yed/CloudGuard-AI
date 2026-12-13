"""AWS CloudFormation parser built on cfn-lint's decoder.

Preserves YAML intrinsic tags (!Ref, !Sub, !GetAtt, etc.), 1-based line numbers,
and inter-resource references.
"""

from __future__ import annotations

import re
from typing import Any

from cfnlint.decode import decode_str

from app.parsers.base import ParseResult, TemplateParseError, TemplateParser
from app.schemas.contracts import IacType, ParsedResource

_SUB_VAR_PATTERN = re.compile(r"\$\{([A-Za-z0-9]+)(?:\.[^}]+)?\}")


def _extract_line(node: Any) -> int | None:
    start_mark = getattr(node, "start_mark", None)
    if start_mark is not None and hasattr(start_mark, "line"):
        return int(start_mark.line) + 1
    return None


def _format_decode_error(err: Any) -> tuple[str, int | None]:
    line = getattr(err, "linenumber", None)
    if line is not None:
        try:
            line = int(line)
        except (TypeError, ValueError):
            line = None
    msg = getattr(err, "message", None) or str(err)
    if line is not None:
        return f"Template syntax error at line {line}: {msg}", line
    return f"Template syntax error: {msg}", None


def _collect_references(
    node: Any,
    resource_ids: set[str],
    current_id: str,
    found: set[str],
) -> None:
    if isinstance(node, dict):
        for raw_key, value in node.items():
            key = str(raw_key)
            if key == "Ref" and isinstance(value, str):
                target = str(value)
                if target in resource_ids and target != current_id:
                    found.add(target)
            elif key == "Fn::GetAtt":
                if isinstance(value, list) and value and isinstance(value[0], str):
                    target = str(value[0])
                    if target in resource_ids and target != current_id:
                        found.add(target)
                elif isinstance(value, str) and "." in value:
                    target = value.split(".", 1)[0]
                    if target in resource_ids and target != current_id:
                        found.add(target)
            elif key == "Fn::Sub":
                sub_str = None
                if isinstance(value, str):
                    sub_str = value
                elif isinstance(value, list) and value and isinstance(value[0], str):
                    sub_str = value[0]
                    if len(value) > 1:
                        _collect_references(value[1], resource_ids, current_id, found)
                if sub_str is not None:
                    for match in _SUB_VAR_PATTERN.finditer(sub_str):
                        target = match.group(1)
                        if target in resource_ids and target != current_id:
                            found.add(target)
            elif key == "DependsOn":
                if isinstance(value, str):
                    target = str(value)
                    if target in resource_ids and target != current_id:
                        found.add(target)
                elif isinstance(value, list):
                    for item in value:
                        if isinstance(item, str):
                            target = str(item)
                            if target in resource_ids and target != current_id:
                                found.add(target)
            else:
                _collect_references(value, resource_ids, current_id, found)
    elif isinstance(node, list):
        for item in node:
            _collect_references(item, resource_ids, current_id, found)


class CloudFormationParser(TemplateParser):
    iac_type: IacType = "cloudformation"

    def parse(self, content: str, filename: str = "") -> ParseResult:
        if not content or not content.strip():
            raise TemplateParseError("Uploaded template is empty.")

        try:
            template, decode_errors = decode_str(content)
        except Exception as exc:  # pragma: no cover - defensive guard
            raise TemplateParseError(f"Failed to decode template: {exc}") from exc

        if decode_errors:
            message, line = _format_decode_error(decode_errors[0])
            raise TemplateParseError(message, line=line)

        if not isinstance(template, dict):
            raise TemplateParseError(
                "Not a valid CloudFormation template: root document must be a YAML or JSON mapping."
            )

        resources_section = template.get("Resources")
        if not isinstance(resources_section, dict) or len(resources_section) == 0:
            raise TemplateParseError(
                "Not a valid CloudFormation template: missing non-empty 'Resources' section."
            )

        all_resource_ids = {str(logical_id) for logical_id in resources_section.keys()}
        parsed_resources: list[ParsedResource] = []

        for raw_logical_id, body in resources_section.items():
            logical_id = str(raw_logical_id)
            line = _extract_line(raw_logical_id)

            if not isinstance(body, dict):
                raise TemplateParseError(
                    f"Resource '{logical_id}' must be a mapping.",
                    line=line,
                )

            resource_type = body.get("Type")
            if not isinstance(resource_type, str) or not resource_type.strip():
                raise TemplateParseError(
                    f"Resource '{logical_id}' is missing a valid string 'Type' field.",
                    line=line,
                )

            refs: set[str] = set()
            _collect_references(body, all_resource_ids, logical_id, refs)

            parsed_resources.append(
                ParsedResource(
                    logical_id=logical_id,
                    resource_type=str(resource_type),
                    line=line,
                    references=sorted(refs),
                )
            )

        return ParseResult(
            iac_type=self.iac_type,
            resources=parsed_resources,
            raw_tree=template,
        )
