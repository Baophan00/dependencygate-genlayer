# { "Depends": "py-genlayer:1jb45aa8ynh2a9c9xn3b7qqh8sm5q93hwfp7jqmwsfhh8jpz09h6" }
"""DependencyGate — a license-compliance gate for an npm dependency set.

A project owner registers a project with its own SPDX license, an allowlist and
a denylist. The owner then starts a scan over one to ten npm package names. A
single consensus round makes every validator fetch the public npm registry
entry for each package itself, parse the JSON, extract the license field and
normalise it to an uppercase SPDX-ish token. Validators must agree on the same
canonical, sorted JSON mapping of package to license. No model is involved.

The policy is then applied deterministically, in the contract:

    blocked       the license is on the denylist, or an allowlist exists and
                  the license is neither allowed nor covered by a live waiver
    needs_review  the registry answered UNKNOWN, UNLICENSED or SEE LICENSE
    clean         everything else

A fetch failure, a non-JSON body, a missing license or an unsupported license
expression returns a deterministic error code and the round fails closed: no
finding is stored and the scan stays pending.

A waiver is per package, carries a reason and an expiry, and never hides the
finding. It only excuses a package from the allowlist; a denied license stays
blocked. One clean scan makes is_clear(project_id) true for 90 days, until a
later scan ends clean, or the project is deactivated.
"""

import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone

from genlayer import *

PENDING = "pending"
CLEAN = "clean"
BLOCKED = "blocked"
NEEDS_REVIEW = "needs_review"

ERR_FETCH = "FETCH_ERROR"
ERR_NON_JSON = "NON_JSON"
ERR_MISSING = "MISSING_LICENSE"
ERR_UNSUPPORTED = "UNSUPPORTED_LICENSE"

CLEAR_FOR_SECONDS = 90 * 24 * 3600
MAX_PACKAGES = 10
MAX_LICENSE_LIST = 32
MAX_PACKAGE_NAME = 214
MAX_PROJECT_NAME = 80
MAX_SCAN_ID = 64
MAX_LICENSE_TOKEN = 64
MAX_REASON = 200
MAX_REGISTRY_BODY = 2_000_000

_NAME_PART = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
_SEMVER = re.compile(
    r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?"
    r"(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$"
)
_SPDX_TOKEN = re.compile(r"^[A-Z0-9][A-Z0-9.+-]*$")
_SCAN_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")

SPECIAL_LICENSES = ("UNKNOWN", "UNLICENSED", "SEE LICENSE")


def _license_token(raw: object) -> str:
    """Normalise a registry license value to an uppercase SPDX-ish token.

    Returns ``""`` when the value is missing or is an expression rather than a
    single token. ``NONE`` and ``NOASSERTION`` are reported as UNKNOWN because
    the registry uses them for "not stated".
    """
    if not isinstance(raw, str):
        return ""
    text = " ".join(raw.strip().upper().split())
    if len(text) == 0:
        return ""
    if text.startswith("SEE LICENSE IN"):
        return "SEE LICENSE"
    if text in ("NONE", "NOASSERTION"):
        return "UNKNOWN"
    if text in SPECIAL_LICENSES:
        return text
    if len(text) > MAX_LICENSE_TOKEN:
        return ""
    if _SPDX_TOKEN.fullmatch(text) is None:
        return ""
    return text


def _valid_package_name(name: str) -> bool:
    """Conservative npm name check. Rejects URLs, paths and uppercase names."""
    if not isinstance(name, str):
        return False
    if len(name) == 0 or len(name) > MAX_PACKAGE_NAME:
        return False
    if "://" in name or "\\" in name or " " in name:
        return False
    if name in ("node_modules", "favicon.ico"):
        return False
    if name.startswith("@"):
        if name.count("/") != 1:
            return False
        scope, base = name[1:].split("/")
        if len(scope) == 0 or len(base) == 0:
            return False
        return _NAME_PART.fullmatch(scope) is not None and _NAME_PART.fullmatch(base) is not None
    if "/" in name:
        return False
    return _NAME_PART.fullmatch(name) is not None


def _registry_url(name: str, version: str) -> str:
    encoded = name.replace("/", "%2F")
    suffix = "latest" if version == "latest" else version.replace("+", "%2B")
    return f"https://registry.npmjs.org/{encoded}/{suffix}"


def _error_canonical(code: str, package: str) -> str:
    return f"ERR {code} {package}"


@allow_storage
@dataclass
class Project:
    project_id: u256
    owner: str
    name: str
    license: str
    allowed_json: str
    denied_json: str
    active: u256
    created_at: u256
    last_clean_at: u256
    scan_count: u256


@allow_storage
@dataclass
class Scan:
    scan_id: str
    project_id: u256
    status: str
    packages_json: str
    findings_json: str
    created_at: u256
    finished_at: u256
    error: str


@allow_storage
@dataclass
class Waiver:
    project_id: u256
    package: str
    reason: str
    expires_at: u256
    created_at: u256


class DependencyGate(gl.Contract):
    projects: TreeMap[str, Project]
    project_ids: DynArray[str]
    scans: TreeMap[str, Scan]
    scan_ids: DynArray[str]
    waivers: TreeMap[str, Waiver]
    waiver_ids: DynArray[str]
    next_project_id: u256

    def __init__(self) -> None:
        pass

    # ---------------------------------------------------------------- helpers

    def _now(self) -> u256:
        return u256(int(datetime.now(timezone.utc).timestamp()))

    def _sender(self) -> str:
        return str(gl.message.sender_address).lower()

    def _project_key(self, project_id: str) -> str:
        key = str(project_id or "").strip()
        if len(key) == 0:
            raise gl.vm.UserError("project id is required")
        return key

    def _scan_key(self, scan_id: str) -> str:
        key = str(scan_id or "").strip()
        if len(key) == 0 or len(key) > MAX_SCAN_ID:
            raise gl.vm.UserError(f"scan id must be 1-{MAX_SCAN_ID} characters")
        if _SCAN_ID.fullmatch(key) is None:
            raise gl.vm.UserError(
                "scan id may contain only letters, digits, dot, colon, underscore and hyphen")
        return key

    def _load_project(self, project_id: str) -> Project:
        key = self._project_key(project_id)
        found = self.projects.get(key)
        if found is None:
            raise gl.vm.UserError("no project with that id")
        return found

    def _load_scan(self, scan_id: str) -> Scan:
        key = self._scan_key(scan_id)
        found = self.scans.get(key)
        if found is None:
            raise gl.vm.UserError("no scan with that id")
        return found

    def _owner_only(self, project: Project, action: str) -> None:
        if project.owner != self._sender():
            raise gl.vm.UserError(f"only the project owner may {action}")

    def _parse_license_list(self, raw_json: str, label: str) -> list[str]:
        try:
            raw = json.loads(raw_json)
        except Exception:
            raise gl.vm.UserError(f"{label} must be a JSON array of SPDX strings")
        if not isinstance(raw, list):
            raise gl.vm.UserError(f"{label} must be a JSON array of SPDX strings")
        if len(raw) > MAX_LICENSE_LIST:
            raise gl.vm.UserError(f"{label} may hold at most {MAX_LICENSE_LIST} entries")
        out = []
        for item in raw:
            if not isinstance(item, str):
                raise gl.vm.UserError(f"{label} entries must be strings")
            token = _license_token(item)
            if len(token) == 0:
                raise gl.vm.UserError(f"{label} entry {item!r} is not a single SPDX token")
            if token not in out:
                out.append(token)
        return out

    def _parse_packages(self, packages_json: str) -> list[dict]:
        try:
            raw = json.loads(packages_json)
        except Exception:
            raise gl.vm.UserError("packages must be a JSON array of {name, version?} objects")
        if not isinstance(raw, list):
            raise gl.vm.UserError("packages must be a JSON array of {name, version?} objects")
        if len(raw) < 1 or len(raw) > MAX_PACKAGES:
            raise gl.vm.UserError(f"a scan takes 1 to {MAX_PACKAGES} packages")
        out = []
        seen = []
        for item in raw:
            if not isinstance(item, dict):
                raise gl.vm.UserError("every package must be an object with a name")
            name = item.get("name")
            if not isinstance(name, str):
                raise gl.vm.UserError("every package must have a text name")
            clean = name.strip()
            if not _valid_package_name(clean):
                raise gl.vm.UserError(f"package name {name!r} is not valid npm syntax")
            clean = clean.lower()
            if clean in seen:
                raise gl.vm.UserError(f"duplicate package {clean!r} in scan")
            version = item.get("version")
            if version is None or version == "":
                version = "latest"
            elif not isinstance(version, str):
                raise gl.vm.UserError("package version must be an exact semver string")
            else:
                version = version.strip()
                if _SEMVER.fullmatch(version) is None:
                    raise gl.vm.UserError(
                        f"package version {version!r} must be an exact semver such as 1.2.3")
            seen.append(clean)
            out.append({"name": clean, "version": version})
        out.sort(key=lambda p: p["name"])
        return out

    def _waiver_for(self, project_id: int, package: str, now: int) -> dict:
        key = f"{project_id}#{package}"
        found = self.waivers.get(key)
        if found is None:
            return {}
        if int(found.expires_at) <= now:
            return {}
        return {
            "reason": found.reason,
            "expires_at": str(found.expires_at),
        }

    def _clear_until(self, project: Project, now: int) -> int:
        if int(project.active) == 0:
            return 0
        last = int(project.last_clean_at)
        if last == 0:
            return 0
        expiry = last + CLEAR_FOR_SECONDS
        if now >= expiry:
            return 0
        return expiry

    def _project_dict(self, project: Project) -> dict:
        now = int(self._now())
        return {
            "project_id": str(project.project_id),
            "owner": project.owner,
            "name": project.name,
            "license": project.license,
            "allowed": json.loads(project.allowed_json),
            "denied": json.loads(project.denied_json),
            "active": int(project.active) == 1,
            "created_at": str(project.created_at),
            "last_clean_at": str(project.last_clean_at),
            "clear_until": str(self._clear_until(project, now)),
            "is_clear": self._clear_until(project, now) > 0,
            "scan_count": str(project.scan_count),
        }

    def _scan_dict(self, scan: Scan) -> dict:
        return {
            "scan_id": scan.scan_id,
            "project_id": str(scan.project_id),
            "status": scan.status,
            "packages": json.loads(scan.packages_json),
            "findings": json.loads(scan.findings_json),
            "findings_json": scan.findings_json,
            "created_at": str(scan.created_at),
            "finished_at": str(scan.finished_at),
            "error": scan.error,
        }

    def _finding(
        self,
        package: str,
        version: str,
        license_token: str,
        status: str,
        reason: str,
        waiver: dict,
    ) -> dict:
        row = {
            "package": package,
            "version": version,
            "license": license_token,
            "status": status,
            "reason": reason,
            "waived": len(waiver) > 0,
            "waiver_reason": waiver.get("reason", ""),
            "waiver_expires_at": waiver.get("expires_at", ""),
        }
        return row

    # ----------------------------------------------------------------- writes

    @gl.public.write
    def register_project(
        self,
        name: str,
        license: str,
        allowed_json: str,
        denied_json: str,
    ) -> dict:
        clean_name = str(name or "").strip()
        if len(clean_name) == 0 or len(clean_name) > MAX_PROJECT_NAME:
            raise gl.vm.UserError(f"project name must be 1-{MAX_PROJECT_NAME} characters")
        own_license = _license_token(license)
        if len(own_license) == 0:
            raise gl.vm.UserError("project license must be a single SPDX token")
        allowed = self._parse_license_list(allowed_json, "allowed licenses")
        denied = self._parse_license_list(denied_json, "denied licenses")
        for token in allowed:
            if token in denied:
                raise gl.vm.UserError(
                    f"license {token} is in both the allowlist and the denylist")

        number = int(self.next_project_id) + 1
        project_id = str(number)
        project = Project(
            project_id=u256(number),
            owner=self._sender(),
            name=clean_name,
            license=own_license,
            allowed_json=json.dumps(allowed, separators=(",", ":")),
            denied_json=json.dumps(denied, separators=(",", ":")),
            active=u256(1),
            created_at=self._now(),
            last_clean_at=u256(0),
            scan_count=u256(0),
        )
        self.projects[project_id] = project
        self.project_ids.append(project_id)
        self.next_project_id = u256(number)
        return self._project_dict(project)

    @gl.public.write
    def set_active(self, project_id: str, active: bool) -> dict:
        project = self._load_project(project_id)
        self._owner_only(project, "change the project state")
        project.active = u256(1) if active else u256(0)
        self.projects[self._project_key(project_id)] = project
        return self._project_dict(project)

    @gl.public.write
    def start_scan(self, project_id: str, scan_id: str, packages_json: str) -> dict:
        project = self._load_project(project_id)
        self._owner_only(project, "start a scan")
        if int(project.active) == 0:
            raise gl.vm.UserError("this project is inactive")
        key = self._scan_key(scan_id)
        if self.scans.get(key) is not None:
            raise gl.vm.UserError(f"scan id {key!r} is already used")
        packages = self._parse_packages(packages_json)
        stored = []
        for spec in packages:
            entry = {"name": spec["name"]}
            if spec["version"] != "latest":
                entry["version"] = spec["version"]
            stored.append(entry)
        scan = Scan(
            scan_id=key,
            project_id=project.project_id,
            status=PENDING,
            packages_json=json.dumps(stored, separators=(",", ":")),
            findings_json="[]",
            created_at=self._now(),
            finished_at=u256(0),
            error="",
        )
        self.scans[key] = scan
        self.scan_ids.append(key)
        return self._scan_dict(scan)

    @gl.public.write
    def run_scan(self, scan_id: str) -> dict:
        scan = self._load_scan(scan_id)
        project = self._load_project(str(scan.project_id))
        self._owner_only(project, "run a scan")
        if int(project.active) == 0:
            raise gl.vm.UserError("this project is inactive")
        if scan.status != PENDING:
            raise gl.vm.UserError(f"scan {scan.scan_id!r} is already {scan.status}")
        packages = self._parse_packages(scan.packages_json)
        project_id = int(project.project_id)

        def read() -> str:
            # Every validator runs this callback itself. It returns one
            # canonical string: either a sorted package -> license map, or a
            # deterministic error for the first package (by name) that failed.
            # strict_eq compares those strings exactly, so a validator that
            # read different registry data cannot settle the round.
            result = {}
            for spec in packages:
                name = spec["name"]
                version = spec["version"]
                url = _registry_url(name, version)
                try:
                    body = gl.nondet.web.render(url, mode="text")
                except Exception:
                    return _error_canonical(ERR_FETCH, name)
                if body is None:
                    return _error_canonical(ERR_FETCH, name)
                if isinstance(body, (bytes, bytearray)):
                    try:
                        body = bytes(body).decode("utf-8", errors="replace")
                    except Exception:
                        return _error_canonical(ERR_FETCH, name)
                if not isinstance(body, str):
                    return _error_canonical(ERR_FETCH, name)
                if len(body) > MAX_REGISTRY_BODY:
                    return _error_canonical(ERR_NON_JSON, name)
                text = body.strip()
                if len(text) == 0:
                    return _error_canonical(ERR_FETCH, name)
                if text[0] != "{":
                    return _error_canonical(ERR_NON_JSON, name)
                try:
                    data = json.loads(text)
                except Exception:
                    return _error_canonical(ERR_NON_JSON, name)
                if not isinstance(data, dict):
                    return _error_canonical(ERR_NON_JSON, name)
                raw_license = data.get("license")
                if isinstance(raw_license, dict):
                    raw_license = raw_license.get("type")
                if not isinstance(raw_license, str):
                    return _error_canonical(ERR_MISSING, name)
                token = _license_token(raw_license)
                if len(token) == 0:
                    return _error_canonical(ERR_UNSUPPORTED, name)
                result[name] = token
            return json.dumps(result, sort_keys=True, separators=(",", ":"))

        canonical = gl.eq_principle.strict_eq(read)

        if not isinstance(canonical, str):
            raise gl.vm.UserError("the validators did not return a license reading")
        if canonical.startswith("ERR "):
            parts = canonical.split(" ", 2)
            code = parts[1] if len(parts) > 1 else ERR_FETCH
            failed = parts[2] if len(parts) > 2 else "unknown"
            if code not in (ERR_FETCH, ERR_NON_JSON, ERR_MISSING, ERR_UNSUPPORTED):
                code = ERR_FETCH
            # Fail closed: nothing is written, so the scan stays pending and a
            # later run can try again when the registry is readable.
            raise gl.vm.UserError(
                f"scan failed with {code} for {failed}; no findings were stored")
        try:
            reading = json.loads(canonical)
        except Exception:
            raise gl.vm.UserError("the validators returned an unreadable license reading")
        if not isinstance(reading, dict):
            raise gl.vm.UserError("the validators returned an unreadable license reading")
        expected = [spec["name"] for spec in packages]
        if sorted(reading.keys()) != sorted(expected):
            raise gl.vm.UserError("the validators returned an incomplete license reading")

        allowed = self._parse_license_list(project.allowed_json, "allowed licenses")
        denied = self._parse_license_list(project.denied_json, "denied licenses")
        now = int(self._now())
        findings = []
        any_blocked = False
        any_review = False
        for spec in packages:
            name = spec["name"]
            token = reading[name]
            waiver = self._waiver_for(project_id, name, now)
            if token in denied:
                status = BLOCKED
                reason = "license is on the denylist"
            elif token in SPECIAL_LICENSES:
                status = NEEDS_REVIEW
                reason = "license needs a manual review"
            elif len(allowed) > 0 and token not in allowed:
                if len(waiver) > 0:
                    status = CLEAN
                    reason = f"allowlist miss waived until {waiver['expires_at']}"
                else:
                    status = BLOCKED
                    reason = "license is not on the allowlist"
            else:
                status = CLEAN
                reason = "license is allowed" if len(allowed) > 0 else "no allowlist configured"
            if status == BLOCKED:
                any_blocked = True
            elif status == NEEDS_REVIEW:
                any_review = True
            findings.append(self._finding(name, spec["version"], token, status, reason, waiver))

        if any_blocked:
            scan_status = BLOCKED
        elif any_review:
            scan_status = NEEDS_REVIEW
        else:
            scan_status = CLEAN

        scan.status = scan_status
        scan.findings_json = json.dumps(findings, sort_keys=True, separators=(",", ":"))
        scan.finished_at = u256(now)
        scan.error = ""
        self.scans[scan.scan_id] = scan

        project.last_clean_at = u256(now) if scan_status == CLEAN else u256(0)
        project.scan_count = project.scan_count + u256(1)
        self.projects[str(project.project_id)] = project
        return self._scan_dict(scan)

    @gl.public.write
    def waive(self, project_id: str, package: str, reason: str, expires_at: int) -> dict:
        project = self._load_project(project_id)
        self._owner_only(project, "waive a package")
        name = str(package or "").strip()
        if not _valid_package_name(name):
            raise gl.vm.UserError(f"package name {package!r} is not valid npm syntax")
        name = name.lower()
        clean_reason = str(reason or "").strip()
        if len(clean_reason) == 0 or len(clean_reason) > MAX_REASON:
            raise gl.vm.UserError(f"waiver reason must be 1-{MAX_REASON} characters")
        now = int(self._now())
        if int(expires_at) <= now:
            raise gl.vm.UserError("waiver expiry must be in the future")
        key = f"{project.project_id}#{name}"
        existing = self.waivers.get(key)
        waiver = Waiver(
            project_id=project.project_id,
            package=name,
            reason=clean_reason,
            expires_at=u256(int(expires_at)),
            created_at=u256(now) if existing is None else existing.created_at,
        )
        self.waivers[key] = waiver
        if existing is None:
            self.waiver_ids.append(key)
        return {
            "project_id": str(project.project_id),
            "package": name,
            "reason": clean_reason,
            "expires_at": str(expires_at),
            "created_at": str(waiver.created_at),
        }

    # ------------------------------------------------------------------ views

    @gl.public.view
    def get_project(self, project_id: str) -> dict:
        return self._project_dict(self._load_project(project_id))

    @gl.public.view
    def get_scan(self, scan_id: str) -> dict:
        return self._scan_dict(self._load_scan(scan_id))

    @gl.public.view
    def findings_of(self, scan_id: str) -> list:
        scan = self._load_scan(scan_id)
        return json.loads(scan.findings_json)

    @gl.public.view
    def is_clear(self, project_id: str) -> bool:
        project = self._load_project(project_id)
        return self._clear_until(project, int(self._now())) > 0

    @gl.public.view
    def stats(self) -> dict:
        counts = {PENDING: 0, CLEAN: 0, BLOCKED: 0, NEEDS_REVIEW: 0}
        for scan_id in self.scan_ids:
            scan = self.scans.get(scan_id)
            if scan is None:
                continue
            counts[scan.status] = counts.get(scan.status, 0) + 1
        clear = 0
        now = int(self._now())
        for project_id in self.project_ids:
            project = self.projects.get(project_id)
            if project is None:
                continue
            if self._clear_until(project, now) > 0:
                clear += 1
        return {
            "projects": len(self.project_ids),
            "scans": len(self.scan_ids),
            "pending": counts.get(PENDING, 0),
            "clean": counts.get(CLEAN, 0),
            "blocked": counts.get(BLOCKED, 0),
            "needs_review": counts.get(NEEDS_REVIEW, 0),
            "waivers": len(self.waiver_ids),
            "clear_projects": clear,
        }
