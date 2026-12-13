"""Parser interface for Infrastructure-as-Code templates.

Kept independent of FastAPI so scan/parse logic can be reused by CLI,
workflows, and future IaC formats.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from app.schemas.contracts import IacType, ParsedResource


class TemplateParseError(ValueError):
    """Raised when an uploaded template cannot be parsed or is not valid IaC."""

    def __init__(self, message: str, line: int | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.line = line


@dataclass
class ParseResult:
    iac_type: IacType
    resources: list[ParsedResource] = field(default_factory=list)
    raw_tree: dict[str, Any] = field(default_factory=dict)


class TemplateParser(ABC):
    iac_type: IacType

    @abstractmethod
    def parse(self, content: str, filename: str = "") -> ParseResult:
        """Parse template text and return resources with line numbers and references."""
