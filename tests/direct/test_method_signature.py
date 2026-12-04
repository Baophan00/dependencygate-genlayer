"""AST regressions for the DependencyGate contract shape.

These catch the diagnostics direct execution cannot see: a helper that forgot
``self``, a method without a return annotation, a storage dataclass that drifted
to a plain ``int``, or an ``Address`` inside storage.
"""

import ast
from pathlib import Path

CONTRACT = Path(__file__).resolve().parents[2] / "contracts" / "dependency_gate.py"
HEADER = '# { "Depends": "py-genlayer:1jb45aa8ynh2a9c9xn3b7qqh8sm5q93hwfp7jqmwsfhh8jpz09h6" }'

EXPECTED_FIELDS = {
    "Project": [
        "project_id",
        "owner",
        "name",
        "license",
        "allowed_json",
        "denied_json",
        "active",
        "created_at",
        "last_clean_at",
        "scan_count",
    ],
    "Scan": [
        "scan_id",
        "project_id",
        "status",
        "packages_json",
        "findings_json",
        "created_at",
        "finished_at",
        "error",
    ],
    "Waiver": ["project_id", "package", "reason", "expires_at", "created_at"],
}


def tree():
    return ast.parse(CONTRACT.read_text(encoding="utf-8"))


def class_named(name):
    for node in tree().body:
        if isinstance(node, ast.ClassDef) and node.name == name:
            return node
    raise AssertionError(f"{name} class is missing")


def test_header_is_exact():
    assert CONTRACT.read_text(encoding="utf-8").splitlines()[0] == HEADER


def test_storage_dataclasses_have_the_expected_fields_and_no_address():
    problems = []
    for name, expected in EXPECTED_FIELDS.items():
        node = class_named(name)
        fields = [
            item.target.id
            for item in node.body
            if isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name)
        ]
        if fields != expected:
            problems.append(f"{name}: {fields}")
        decorators = []
        for dec in node.decorator_list:
            if isinstance(dec, ast.Name):
                decorators.append(dec.id)
            elif isinstance(dec, ast.Attribute):
                decorators.append(dec.attr)
        if "allow_storage" not in decorators or "dataclass" not in decorators:
            problems.append(f"{name}: missing allow_storage/dataclass")
        for item in node.body:
            if not isinstance(item, ast.AnnAssign):
                continue
            annotation = ast.unparse(item.annotation)
            if "Address" in annotation:
                problems.append(f"{name}.{item.target.id}: Address is not storable")
            if annotation == "int":
                problems.append(f"{name}.{item.target.id}: plain int is not storable")
    assert problems == []


def test_every_stored_integer_is_u256():
    numeric = {
        "Project": {"project_id", "active", "created_at", "last_clean_at", "scan_count"},
        "Scan": {"project_id", "created_at", "finished_at"},
        "Waiver": {"project_id", "expires_at", "created_at"},
    }
    problems = []
    for name, fields in numeric.items():
        node = class_named(name)
        seen = {}
        for item in node.body:
            if isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name):
                seen[item.target.id] = ast.unparse(item.annotation)
        for field in fields:
            if seen.get(field) != "u256":
                problems.append(f"{name}.{field}: {seen.get(field)}")
    assert problems == []


def test_every_contract_method_takes_self_first_and_returns_an_annotation():
    problems = []
    for item in class_named("DependencyGate").body:
        if not isinstance(item, ast.FunctionDef):
            continue
        args = [arg.arg for arg in item.args.args]
        if not args or args[0] != "self":
            problems.append(f"{item.name}: self is not first ({args})")
        if item.returns is None:
            problems.append(f"{item.name}: no return annotation")
    assert problems == []


def test_no_static_methods_on_the_contract():
    names = []
    for item in class_named("DependencyGate").body:
        if not isinstance(item, ast.FunctionDef):
            continue
        for dec in item.decorator_list:
            if isinstance(dec, ast.Name) and dec.id == "staticmethod":
                names.append(item.name)
            elif isinstance(dec, ast.Attribute) and dec.attr == "staticmethod":
                names.append(item.name)
    assert names == []


def test_storage_containers_are_tree_maps_and_dynamic_arrays():
    fields = {}
    for item in class_named("DependencyGate").body:
        if isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name):
            fields[item.target.id] = ast.unparse(item.annotation)
    assert fields["projects"] == "TreeMap[str, Project]"
    assert fields["scans"] == "TreeMap[str, Scan]"
    assert fields["waivers"] == "TreeMap[str, Waiver]"
    assert fields["project_ids"] == "DynArray[str]"
    assert fields["scan_ids"] == "DynArray[str]"
    assert fields["waiver_ids"] == "DynArray[str]"
    assert fields["next_project_id"] == "u256"


def test_public_method_surface_is_exact():
    expected = {
        "register_project": ["self", "name", "license", "allowed_json", "denied_json"],
        "set_active": ["self", "project_id", "active"],
        "start_scan": ["self", "project_id", "scan_id", "packages_json"],
        "run_scan": ["self", "scan_id"],
        "waive": ["self", "project_id", "package", "reason", "expires_at"],
        "get_project": ["self", "project_id"],
        "get_scan": ["self", "scan_id"],
        "findings_of": ["self", "scan_id"],
        "is_clear": ["self", "project_id"],
        "stats": ["self"],
    }

    def is_public(item):
        for dec in item.decorator_list:
            if isinstance(dec, ast.Attribute) and dec.attr in ("write", "view"):
                return True
            if isinstance(dec, ast.Attribute) and isinstance(dec.value, ast.Attribute):
                if dec.value.attr == "public" and dec.attr in ("write", "view"):
                    return True
        return False

    seen = {}
    for item in class_named("DependencyGate").body:
        if isinstance(item, ast.FunctionDef) and is_public(item):
            seen[item.name] = [arg.arg for arg in item.args.args]
    assert seen == expected
