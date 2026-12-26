"""The part of JSON Schema that findings/1 and the model's reply use.

Hermes checks a reply only when `jsonschema` is installed, so the plugin checks itself."""

import re

_TYPES = {
    "object": dict, "array": list, "string": str, "integer": int, "boolean": bool,
    "null": type(None),
}


def problems(value, schema, where="$"):
    """Every way `value` breaks `schema`; empty when it fits."""
    if "anyOf" in schema:
        if any(not problems(value, choice, where) for choice in schema["anyOf"]):
            return []
        return [f"{where}: fits none of the allowed forms"]
    expected = schema.get("type")
    if expected and (not isinstance(value, _TYPES[expected])
                     or (expected == "integer" and isinstance(value, bool))):
        return [f"{where}: is not of type {expected}"]
    found = []
    if "const" in schema and value != schema["const"]:
        found.append(f"{where}: must be {schema['const']!r}")
    if "enum" in schema and value not in schema["enum"]:
        found.append(f"{where}: is not an allowed value")
    if isinstance(value, str):
        if "pattern" in schema and not re.search(schema["pattern"], value):
            found.append(f"{where}: has the wrong form")
        if len(value) > schema.get("maxLength", len(value)) or len(value) < schema.get("minLength", 0):
            found.append(f"{where}: has the wrong length")
    if isinstance(value, int) and "minimum" in schema and value < schema["minimum"]:
        found.append(f"{where}: is too small")
    if isinstance(value, list):
        if len(value) > schema.get("maxItems", len(value)) or len(value) < schema.get("minItems", 0):
            found.append(f"{where}: has the wrong number of items")
        for index, item in enumerate(value):
            found += problems(item, schema.get("items", {}), f"{where}[{index}]")
    if isinstance(value, dict):
        found += [f"{where}: has no {key}" for key in schema.get("required", []) if key not in value]
        for key, inner in schema.get("properties", {}).items():
            if key in value:
                found += problems(value[key], inner, f"{where}.{key}")
    return found
