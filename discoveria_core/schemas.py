"""Registre hors-ligne des 5 schemas JSON Draft 2020-12 de DiscoverIA V1."""

from __future__ import annotations

import json
import pathlib
from typing import Any

from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

DEFAULT_SCHEMA_DIR = pathlib.Path(__file__).resolve().parent.parent / "schemas"


class SchemaRegistry:
    """Charge et met en cache les 5 validateurs JSON Schema Draft 2020-12 sans acces reseau."""

    def __init__(self, schema_dir: pathlib.Path | str = DEFAULT_SCHEMA_DIR) -> None:
        self.schema_dir = pathlib.Path(schema_dir)
        self.schemas: dict[str, dict[str, Any]] = {}
        reg = Registry()
        for path in sorted(self.schema_dir.glob("*.schema.json")):
            content = json.loads(path.read_text(encoding="utf-8"))
            Draft202012Validator.check_schema(content)
            schema_id = content.get("$id", "")
            name = (
                schema_id.rsplit("/", 1)[-1].replace(".schema.json", "")
                if schema_id.endswith(".schema.json")
                else path.stem.replace(".schema", "")
            )
            self.schemas[name] = content
            reg = reg.with_resource(
                content["$id"],
                Resource.from_contents(content, default_specification=DRAFT202012),
            )
        self.registry = reg
        self.validators: dict[str, Draft202012Validator] = {
            name: Draft202012Validator(schema, registry=reg)
            for name, schema in self.schemas.items()
        }

    def iter_errors(self, schema_name: str, instance: Any):
        return self.validators[schema_name].iter_errors(instance)

    def validate_error_code(self, schema_name: str, instance: Any) -> str | None:
        for _ in self.validators[schema_name].iter_errors(instance):
            return "schema_invalid"
        return None

    def validate_details(self, schema_name: str, instance: Any) -> list[str]:
        errs = sorted(
            self.validators[schema_name].iter_errors(instance),
            key=lambda e: list(e.path),
        )
        return [f"{list(e.path)}: {e.message[:160]}" for e in errs]


_CACHED_REGISTRY: SchemaRegistry | None = None


def get_registry() -> SchemaRegistry:
    global _CACHED_REGISTRY
    if _CACHED_REGISTRY is None:
        _CACHED_REGISTRY = SchemaRegistry()
    return _CACHED_REGISTRY
