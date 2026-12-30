"""Shared structural schema checks; no transport or prototype dependency."""
import json


def constant_diagnostic(expected, submitted):
    """Explain a rejected constant without normalizing either original value."""
    detail = {"diagnostic": "exact_constant_mismatch", "expected": expected,
              "submitted": submitted, "expected_type": type(expected).__name__,
              "submitted_type": type(submitted).__name__}
    if isinstance(expected, str) and isinstance(submitted, str):
        index = next((i for i, (a, b) in enumerate(zip(expected, submitted))
                      if a != b), min(len(expected), len(submitted)))
        detail.update(first_difference_index=index,
            expected_character=expected[index:index+1],
            submitted_character=submitted[index:index+1],
            expected_codepoint=f"U+{ord(expected[index]):04X}" if index < len(expected) else "END",
            submitted_codepoint=f"U+{ord(submitted[index]):04X}" if index < len(submitted) else "END")
    return json.dumps(detail, ensure_ascii=False)



def check_schema(value, schema, path="$", root=None):
    """Small dependency-free validator for the schema keywords used by this file."""
    root = root or schema
    errors = []
    if "$ref" in schema:
        target = root
        for key in schema["$ref"].removeprefix("#/").split("/"):
            target = target[key]
        return check_schema(value, target, path, root)
    kind = schema.get("type")
    types = kind if isinstance(kind, list) else [kind] if kind else []
    predicates = {"object": lambda v: isinstance(v, dict), "array": lambda v: isinstance(v, list),
                  "string": lambda v: isinstance(v, str), "boolean": lambda v: type(v) is bool,
                  "integer": lambda v: type(v) is int, "number": lambda v: type(v) in (int, float),
                  "null": lambda v: v is None}
    if types and not any(predicates[t](value) for t in types):
        return [f"{path}: expected {kind}"]
    if "const" in schema and (value != schema["const"] or type(value) is not type(schema["const"])):
        errors.append(f"{path}: expected constant {schema['const']!r}; "
                      + constant_diagnostic(schema["const"], value))
    if "enum" in schema and value not in schema["enum"]:
        errors.append(f"{path}: not an allowed value")
    # File payloads are literal content: a newline is a real character, not missing prose.
    file_content = path.startswith("$.files[") and path.endswith("].content") and path[len("$.files["):-len("].content")].isdigit()
    if isinstance(value, str) and len(value if file_content else value.strip()) < schema.get("minLength", 0):
        errors.append(f"{path}: empty string")
    if isinstance(value, list):
        if len(value) < schema.get("minItems", 0):
            errors.append(f"{path}: too few items")
        for i, item in enumerate(value):
            errors.extend(check_schema(item, schema.get("items", {}), f"{path}[{i}]", root))
    if isinstance(value, dict):
        for key in schema.get("required", []):
            if key not in value:
                errors.append(f"{path}: missing {key}")
        for key, sub in schema.get("properties", {}).items():
            if key in value:
                errors.extend(check_schema(value[key], sub, f"{path}.{key}", root))
        if schema.get("additionalProperties") is False:
            for key in value.keys() - schema.get("properties", {}).keys():
                errors.append(f"{path}: unexpected field {key}")
    return errors



