"""Input argument validation and output sanitization/bounding for MCP tools."""

from __future__ import annotations

import json
from typing import Any

from pydantic import BaseModel, ValidationError

from app.config import Settings
from app.logging_config import sanitize_structure, sanitize_text
from app.mcp.registry import RegisteredToolSpec, ToolRegistry


class ToolArgumentValidationError(ValueError):
    """Raised when tool arguments fail schema, type, or bounds validation."""


class ToolResultValidationError(ValueError):
    """Raised when a tool result is malformed or non-JSON-serializable."""


class ToolSchemaValidator:
    """Validates tool names and arguments strictly against registered Pydantic schemas."""

    def validate(
        self,
        tool_name: str,
        raw_arguments: Any,
        registry: ToolRegistry,
    ) -> tuple[RegisteredToolSpec, BaseModel]:
        """Validate tool_name against registry and raw_arguments against its schema."""
        spec = registry.get(tool_name)  # raises UnknownToolError if unregistered

        if raw_arguments is None:
            args_dict: dict[str, Any] = {}
        elif isinstance(raw_arguments, dict):
            args_dict = raw_arguments
        else:
            raise ToolArgumentValidationError(
                f"Tool '{tool_name}' arguments must be a JSON object"
            )

        try:
            validated = spec.args_model.model_validate(args_dict)
        except ValidationError as exc:
            raise ToolArgumentValidationError(
                f"Invalid arguments for tool '{tool_name}': {exc.error_count()} validation error(s)"
            ) from exc

        return spec, validated


class ToolResultValidator:
    """Sanitizes secrets and bounds output size on all MCP tool results."""

    def validate_and_sanitize(
        self,
        settings: Settings,
        tool_name: str,
        raw_result: Any,
    ) -> dict[str, Any]:
        """Ensure result is a JSON-safe dict, redact secrets, and bound total size."""
        if not isinstance(raw_result, dict):
            raise ToolResultValidationError(
                f"Tool '{tool_name}' returned non-dict result ({type(raw_result).__name__})"
            )

        secrets = settings.get_all_secrets()
        cleaned = sanitize_structure(raw_result, secrets=secrets)

        try:
            serialized = json.dumps(cleaned, default=str, ensure_ascii=True)
        except TypeError as exc:
            raise ToolResultValidationError(
                f"Tool '{tool_name}' result is not JSON serializable"
            ) from exc

        max_chars = settings.investigation_max_output_chars
        if len(serialized) <= max_chars:
            return json.loads(serialized)

        # Bound oversized output safely without losing structural validity.
        bounded_preview = sanitize_text(serialized[: max(256, max_chars - 128)], secrets=secrets)
        return {
            "tool": tool_name,
            "truncated": True,
            "original_chars": len(serialized),
            "max_chars": max_chars,
            "preview": bounded_preview,
        }
