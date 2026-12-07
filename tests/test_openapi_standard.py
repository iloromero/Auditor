"""Enforce the api-endpoint-standard on a FastAPI app.

Copy into the app's tests/ folder, set APP_IMPORT, and keep EXEMPT minimal and commented.
Works whether or not /docs is enabled because it reads app.openapi() in-process.
"""

import importlib
import re

import pytest

APP_IMPORT = "auditor.web:app"  # or "package.module:create_app()" for factories

# (method, path) pairs that are generated or vendored and documented elsewhere. Say why.
EXEMPT_OPERATIONS: set[tuple[str, str]] = set()
# Schema names (components.schemas keys) whose properties need not be described. Say why.
EXEMPT_SCHEMAS: set[str] = {"HTTPValidationError", "ValidationError"}

METHODS = {"get", "post", "put", "patch", "delete"}
# FastAPI's auto id looks like name_path_segments_method; explicit ids should not end in _get/_post etc.
AUTO_ID = re.compile(r".+_(get|post|put|patch|delete)$")


def _load_schema() -> dict:
    module_name, _, attr = APP_IMPORT.partition(":")
    module = importlib.import_module(module_name)
    if attr.endswith("()"):
        app = getattr(module, attr[:-2])()
    else:
        app = getattr(module, attr)
    return app.openapi()


SCHEMA = _load_schema()
OPERATIONS = [
    (method, path, op)
    for path, ops in SCHEMA.get("paths", {}).items()
    for method, op in ops.items()
    if method in METHODS and (method, path) not in EXEMPT_OPERATIONS
]


def test_app_metadata():
    info = SCHEMA["info"]
    assert info.get("title") and info["title"] != "FastAPI", "set FastAPI(title=...)"
    assert info.get("description"), "set FastAPI(description=...)"


@pytest.mark.parametrize("method,path,op", OPERATIONS, ids=[f"{m.upper()} {p}" for m, p, _ in OPERATIONS])
def test_operation_documented(method, path, op):
    assert op.get("summary"), "missing summary"
    assert op.get("description"), "missing description"
    assert op.get("tags"), "missing tags"
    op_id = op.get("operationId", "")
    assert op_id and not AUTO_ID.match(op_id), f"operation_id looks auto-generated: {op_id!r}"
    for param in op.get("parameters", []):
        assert param.get("description"), f"parameter {param.get('name')!r} has no description"


def test_operation_ids_unique():
    ids = [op.get("operationId") for _, _, op in OPERATIONS]
    dupes = {i for i in ids if ids.count(i) > 1}
    assert not dupes, f"duplicate operation ids: {sorted(dupes)}"


def test_schema_fields_described():
    missing = []
    for name, schema in SCHEMA.get("components", {}).get("schemas", {}).items():
        if name in EXEMPT_SCHEMAS:
            continue
        for prop, spec in schema.get("properties", {}).items():
            if not spec.get("description"):
                missing.append(f"{name}.{prop}")
    assert not missing, f"fields without description: {missing}"


def test_helpers_present():
    paths = SCHEMA.get("paths", {})
    assert "/api/info" in paths, "add GET /api/info"
    assert any(p == "/health" or p.startswith("/health") or p == "/healthz" for p in paths), "add a health route"
