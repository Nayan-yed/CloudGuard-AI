"""Secret masking before any template, evidence, or snippet reaches the LLM.

Masks:
- Properties whose names contain password, secret, token, or key (YAML and JSON)
- CloudFormation Parameter Default values (for sensitive or NoEcho parameters)
- AWS access key IDs (AKIA..., ASIA..., A3T...)
- Any masked secret values appearing inside finding evidence, titles, or snippets

Original values remain only in the local secret_map / gitignored SQLite database.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from app.schemas.contracts import Finding

# Property keys that hold secret material (case-insensitive)
_SENSITIVE_KEY_RE = re.compile(
    r"(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|auth[_-]?key|signing[_-]?key|master[_-]?key|encryption[_-]?key|key[_-]?material)",
    re.IGNORECASE,
)

# AWS access key IDs (long-term AKIA, temporary ASIA, etc.)
_AWS_ACCESS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA|A3T[A-Z0-9])[0-9A-Z]{16}\b")

# YAML line:  SomePassword: 'value'  or  SomePassword: value
_YAML_KV_RE = re.compile(
    r"^(?P<prefix>\s*-?\s*(?P<key>[A-Za-z0-9_.-]+)\s*:\s*)(?P<value>.+?)\s*$"
)

# JSON key-value:  "MasterUserPassword": "value"
_JSON_KV_RE = re.compile(
    r'(?P<prefix>"(?P<key>[^"]+)"\s*:\s*")(?P<value>(?:\\.|[^"\\])+)(?P<suffix>")'
)

# Safe CloudFormation intrinsic or dynamic reference values that are not plaintext secrets
_SAFE_VALUE_PREFIXES = (
    "!Ref",
    "!Sub",
    "!GetAtt",
    "!ImportValue",
    "!FindInMap",
    "!Join",
    "{{resolve:secretsmanager:",
    "{{resolve:ssm-secure:",
    "{{resolve:ssm:",
    "arn:aws:kms:",
    "alias/",
)

_SAFE_LITERALS = {"true", "false", "null", "none", "~", "{}", "[]", ""}

_PLACEHOLDER_RE = re.compile(r"<REDACTED_SECRET_\d+>")
_DYNAMIC_REF_RE = re.compile(r"\{\{resolve:(?:secretsmanager|ssm-secure):[^}]+\}\}")


class SecretRestorationError(ValueError):
    """Raised when masked secret placeholders cannot be safely restored."""


@dataclass
class MaskResult:
    masked_template: str
    masked_findings: list[Finding] = field(default_factory=list)
    secret_map: dict[str, str] = field(default_factory=dict)


class _SecretRegistry:
    def __init__(self) -> None:
        self._value_to_token: dict[str, str] = {}
        self.secret_map: dict[str, str] = {}

    def register(self, raw_value: str) -> str:
        clean = raw_value.strip()
        if not clean:
            return raw_value
        if clean in self._value_to_token:
            return self._value_to_token[clean]
        placeholder = f"<REDACTED_SECRET_{len(self._value_to_token) + 1}>"
        self._value_to_token[clean] = placeholder
        self.secret_map[placeholder] = clean
        return placeholder


def _is_safe_non_secret_value(raw_val: str) -> bool:
    unquoted = raw_val.strip().strip('"').strip("'").strip()
    if not unquoted or unquoted.lower() in _SAFE_LITERALS:
        return True
    if unquoted.startswith("<REDACTED_SECRET_"):
        return True
    for prefix in _SAFE_VALUE_PREFIXES:
        if unquoted.startswith(prefix):
            return True
    if unquoted.startswith("{") or unquoted.startswith("["):
        return True
    return False


def _mask_yaml_parameter_defaults(lines: list[str], reg: _SecretRegistry) -> list[str]:
    """Mask Default values under Parameters when the parameter is sensitive or NoEcho."""
    in_parameters = False
    param_indent: int | None = None
    current_param_name: str | None = None
    current_param_lines: list[tuple[int, str]] = []
    out_lines = list(lines)

    def flush_param() -> None:
        nonlocal current_param_lines, current_param_name
        if not current_param_name or not current_param_lines:
            current_param_lines = []
            current_param_name = None
            return

        is_sensitive_param = bool(_SENSITIVE_KEY_RE.search(current_param_name))
        is_no_echo = any(
            re.match(r"^\s*NoEcho\s*:\s*true\s*$", ln, re.IGNORECASE)
            for _, ln in current_param_lines
        )
        if is_sensitive_param or is_no_echo:
            for idx, ln in current_param_lines:
                m = re.match(r"^(\s*Default\s*:\s*)(.+?)\s*$", ln)
                if m and not _is_safe_non_secret_value(m.group(2)):
                    raw_val = m.group(2).strip()
                    quote = raw_val[0] if len(raw_val) >= 2 and raw_val[0] in ("'", '"') and raw_val[-1] == raw_val[0] else ""
                    inner = raw_val[1:-1] if quote else raw_val
                    token = reg.register(inner)
                    out_lines[idx] = f"{m.group(1)}{quote}{token}{quote}"

        current_param_lines = []
        current_param_name = None

    for idx, line in enumerate(lines):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            if current_param_name is not None:
                current_param_lines.append((idx, line))
            continue

        indent = len(line) - len(line.lstrip(" "))
        if indent == 0:
            flush_param()
            in_parameters = bool(re.match(r"^Parameters\s*:\s*$", stripped))
            param_indent = None
            continue

        if not in_parameters:
            continue

        if param_indent is None:
            param_indent = indent

        if indent == param_indent and stripped.endswith(":"):
            flush_param()
            current_param_name = stripped[:-1].strip()
            current_param_lines = [(idx, line)]
        elif current_param_name is not None:
            current_param_lines.append((idx, line))

    flush_param()
    return out_lines


def _mask_text_with_registry(text: str, reg: _SecretRegistry) -> str:
    # 1. Mask AWS Access Key IDs anywhere
    text = _AWS_ACCESS_KEY_RE.sub(lambda m: reg.register(m.group(0)), text)

    # 2. Mask JSON key-value pairs for sensitive keys & Default values on sensitive blocks
    def _json_repl(match: re.Match[str]) -> str:
        key = match.group("key")
        val = match.group("value")
        if _SENSITIVE_KEY_RE.search(key) and not _is_safe_non_secret_value(val):
            token = reg.register(val)
            return f'{match.group("prefix")}{token}{match.group("suffix")}'
        return match.group(0)

    text = _JSON_KV_RE.sub(_json_repl, text)

    # 3. Mask YAML parameter defaults + sensitive YAML key-value lines
    lines = text.splitlines()
    lines = _mask_yaml_parameter_defaults(lines, reg)

    masked_lines: list[str] = []
    for line in lines:
        m = _YAML_KV_RE.match(line)
        if m:
            key = m.group("key")
            raw_val = m.group("value").strip()
            if _SENSITIVE_KEY_RE.search(key) and not _is_safe_non_secret_value(raw_val):
                quote = (
                    raw_val[0]
                    if len(raw_val) >= 2 and raw_val[0] in ("'", '"') and raw_val[-1] == raw_val[0]
                    else ""
                )
                inner = raw_val[1:-1] if quote else raw_val
                token = reg.register(inner)
                masked_lines.append(f'{m.group("prefix")}{quote}{token}{quote}')
                continue
        masked_lines.append(line)

    result = "\n".join(masked_lines)

    # 4. Also mask any remaining occurrences of already-captured secrets anywhere in text
    for placeholder, original in sorted(reg.secret_map.items(), key=lambda kv: -len(kv[1])):
        if original and original in result:
            result = result.replace(original, placeholder)

    return result


def mask_text(text: str) -> tuple[str, dict[str, str]]:
    reg = _SecretRegistry()
    masked = _mask_text_with_registry(text, reg)
    return masked, reg.secret_map


def mask_findings(findings: list[Finding], secret_map: dict[str, str]) -> list[Finding]:
    reg = _SecretRegistry()
    for placeholder, original in secret_map.items():
        reg._value_to_token[original] = placeholder
        reg.secret_map[placeholder] = original

    def scrub(value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = _AWS_ACCESS_KEY_RE.sub(lambda m: reg.register(m.group(0)), value)
        for placeholder, original in sorted(reg.secret_map.items(), key=lambda kv: -len(kv[1])):
            if original and original in cleaned:
                cleaned = cleaned.replace(original, placeholder)
        return cleaned

    return [
        f.model_copy(
            update={
                "title": scrub(f.title) or f.title,
                "evidence": scrub(f.evidence),
                "explanation": scrub(f.explanation),
            }
        )
        for f in findings
    ]


def mask_template_and_findings(template: str, findings: list[Finding]) -> MaskResult:
    reg = _SecretRegistry()
    masked_template = _mask_text_with_registry(template, reg)
    masked_findings = mask_findings(findings, reg.secret_map)
    return MaskResult(
        masked_template=masked_template,
        masked_findings=masked_findings,
        secret_map=reg.secret_map,
    )


def restore_secrets(
    proposed_template: str,
    secret_map: dict[str, str],
    fixing_hardcoded_secret: bool = False,
) -> str:
    """Restore masked secret placeholders locally after LLM remediation.

    - If fixing_hardcoded_secret is True: the proposed template must use a
      CloudFormation dynamic reference ({{resolve:secretsmanager:...}} or
      {{resolve:ssm-secure:...}}) and must NOT restore any hard-coded secret.
    - If fixing_hardcoded_secret is False: every placeholder in secret_map must
      still be present verbatim; missing or altered placeholders fail safely.
    - Always rejects any leftover or unknown <REDACTED_SECRET_N> tokens.
    """
    if fixing_hardcoded_secret:
        if not _DYNAMIC_REF_RE.search(proposed_template):
            raise SecretRestorationError(
                "Hard-coded secret remediation must use a CloudFormation dynamic reference "
                "({{resolve:secretsmanager:...}} or {{resolve:ssm-secure:...}}) instead of a plaintext value."
            )
        remaining = _PLACEHOLDER_RE.findall(proposed_template)
        if remaining:
            raise SecretRestorationError(
                f"Proposed template still contains masked secret placeholder(s) ({', '.join(sorted(set(remaining)))}) "
                "instead of replacing them with a dynamic reference."
            )
        return proposed_template

    restored = proposed_template
    missing = [token for token in secret_map if token not in restored]
    if missing:
        raise SecretRestorationError(
            f"Proposed template dropped or altered masked placeholder(s): {', '.join(missing)}."
        )

    for token, original in secret_map.items():
        restored = restored.replace(token, original)

    stray = _PLACEHOLDER_RE.findall(restored)
    if stray:
        raise SecretRestorationError(
            f"Proposed template contains unknown secret placeholder(s): {', '.join(sorted(set(stray)))}."
        )

    return restored
