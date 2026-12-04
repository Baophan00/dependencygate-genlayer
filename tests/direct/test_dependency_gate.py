"""Direct-mode tests for DependencyGate.

    /Users/baophan/agent-escrow-genlayer/.venv/bin/python -m pytest tests/direct -q

The npm registry is mocked through the SDK's nondeterministic harness. The
contract itself is not mocked, so validation, registry JSON parsing, license
normalisation, the consensus callback and the stored findings are all real.
"""

import json
import re
import time
from datetime import datetime, timezone

CONTRACT = "contracts/dependency_gate.py"
REGISTRY = "https://registry.npmjs.org"


def who(addr):
    from genlayer import Address

    return str(Address(bytes(addr))).lower()


def iso(ts):
    return datetime.fromtimestamp(int(ts), timezone.utc).isoformat()


def deploy(direct_deploy):
    return direct_deploy(CONTRACT)


def registry_url(name, version="latest"):
    encoded = name.replace("/", "%2F")
    return f"{REGISTRY}/{encoded}/{version}"


def mock_pkg(vm, name="lodash", version="latest", license_value=None, **extra):
    if license_value is None:
        license_value = "MIT"
    body = {"name": name, "version": "1.0.0", "license": license_value}
    body.update(extra)
    vm.mock_web(
        re.escape(registry_url(name, version)),
        {"status": 200, "body": json.dumps(body)},
    )


def new_project(contract, vm, sender, allowed='["MIT"]', denied="[]", name="Demo"):
    vm.sender = sender
    return contract.register_project(name, "MIT", allowed, denied)


def start(contract, vm, sender, scan_id="s1", packages=None, project_id="1"):
    if packages is None:
        packages = [{"name": "lodash"}]
    vm.sender = sender
    return contract.start_scan(project_id, scan_id, json.dumps(packages))


def run(contract, vm, sender, scan_id="s1"):
    vm.sender = sender
    return contract.run_scan(scan_id)


class TestRegister:
    def test_register_stores_the_policy_and_owner(self, direct_vm, direct_deploy, direct_alice):
        contract = deploy(direct_deploy)
        out = new_project(contract, direct_vm, direct_alice, '["MIT"]', '["GPL-3.0"]')

        assert out["project_id"] == "1"
        assert out["owner"] == who(direct_alice)
        assert out["name"] == "Demo"
        assert out["license"] == "MIT"
        assert out["allowed"] == ["MIT"]
        assert out["denied"] == ["GPL-3.0"]
        assert out["active"] is True
        assert out["is_clear"] is False
        assert out["scan_count"] == "0"
        assert contract.get_project("1")["owner"] == who(direct_alice)

    def test_license_lists_are_normalised_and_deduped(self, direct_vm, direct_deploy, direct_alice):
        contract = deploy(direct_deploy)
        out = new_project(
            contract, direct_vm, direct_alice, '["mit", "Apache-2.0", "MIT"]', "[]"
        )
        assert out["allowed"] == ["MIT", "APACHE-2.0"]
        assert contract.get_project(" 1 ")["allowed"] == ["MIT", "APACHE-2.0"]

    def test_allow_and_deny_cannot_overlap(self, direct_vm, direct_deploy, direct_alice):
        contract = deploy(direct_deploy)
        direct_vm.sender = direct_alice
        with direct_vm.expect_revert("both the allowlist and the denylist"):
            contract.register_project("Demo", "MIT", '["Apache-2.0"]', '["apache-2.0"]')

    def test_bad_license_json_is_refused(self, direct_vm, direct_deploy, direct_alice):
        contract = deploy(direct_deploy)
        direct_vm.sender = direct_alice
        with direct_vm.expect_revert("JSON array"):
            contract.register_project("Demo", "MIT", "not json", "[]")
        with direct_vm.expect_revert("JSON array"):
            contract.register_project("Demo", "MIT", '{"MIT": true}', "[]")
        with direct_vm.expect_revert("entries must be strings"):
            contract.register_project("Demo", "MIT", "[1, 2]", "[]")
        with direct_vm.expect_revert("single SPDX token"):
            contract.register_project("Demo", "MIT", '["MIT OR Apache-2.0"]', "[]")
        with direct_vm.expect_revert("single SPDX token"):
            contract.register_project("Demo", "not a license", "[]", "[]")

    def test_project_name_is_required(self, direct_vm, direct_deploy, direct_alice):
        contract = deploy(direct_deploy)
        direct_vm.sender = direct_alice
        with direct_vm.expect_revert("project name"):
            contract.register_project("   ", "MIT", "[]", "[]")


class TestScanInput:
    def test_a_duplicate_package_is_refused(self, direct_vm, direct_deploy, direct_alice):
        contract = deploy(direct_deploy)
        new_project(contract, direct_vm, direct_alice)
        with direct_vm.expect_revert("duplicate package"):
            start(
                contract,
                direct_vm,
                direct_alice,
                packages=[{"name": "lodash"}, {"name": "lodash"}],
            )

    def test_more_than_ten_packages_is_refused(self, direct_vm, direct_deploy, direct_alice):
        contract = deploy(direct_deploy)
        new_project(contract, direct_vm, direct_alice)
        packages = [{"name": f"pkg{i}"} for i in range(11)]
        with direct_vm.expect_revert("1 to 10 packages"):
            start(contract, direct_vm, direct_alice, packages=packages)
        assert contract.stats()["scans"] == 0

    def test_bad_package_names_and_urls_are_refused(self, direct_vm, direct_deploy, direct_alice):
        contract = deploy(direct_deploy)
        new_project(contract, direct_vm, direct_alice)
        for bad in (
            "https://evil.example/lodash",
            "http://registry.npmjs.org/lodash",
            "Lodash",
            "../escape",
            "lodash/pkg",
            "lodash pkg",
            "node_modules",
            "favicon.ico",
            "",
            "@scope",
            "@scope/pkg/extra",
        ):
            with direct_vm.expect_revert("not valid npm syntax"):
                start(contract, direct_vm, direct_alice, packages=[{"name": bad}])

    def test_version_must_be_exact_semver(self, direct_vm, direct_deploy, direct_alice):
        contract = deploy(direct_deploy)
        new_project(contract, direct_vm, direct_alice)
        for bad in ("1.2", "^1.2.3", "latest", "1.2.3 beta", "../1.2.3"):
            with direct_vm.expect_revert("exact semver"):
                start(
                    contract,
                    direct_vm,
                    direct_alice,
                    packages=[{"name": "lodash", "version": bad}],
                )

    def test_a_scan_id_cannot_be_reused(self, direct_vm, direct_deploy, direct_alice):
        contract = deploy(direct_deploy)
        new_project(contract, direct_vm, direct_alice)
        start(contract, direct_vm, direct_alice)
        with direct_vm.expect_revert("already used"):
            start(contract, direct_vm, direct_alice)
        assert contract.stats()["scans"] == 1

    def test_a_stranger_cannot_start_run_or_waive(self, direct_vm, direct_deploy, direct_alice, direct_bob):
        contract = deploy(direct_deploy)
        new_project(contract, direct_vm, direct_alice)
        direct_vm.sender = direct_bob
        with direct_vm.expect_revert("only the project owner"):
            contract.start_scan("1", "s1", json.dumps([{"name": "lodash"}]))
        # Alice starts it, Bob cannot run it.
        start(contract, direct_vm, direct_alice)
        direct_vm.sender = direct_bob
        with direct_vm.expect_revert("only the project owner"):
            contract.run_scan("s1")
        with direct_vm.expect_revert("only the project owner"):
            contract.waive("1", "lodash", "because", int(time.time()) + 3600)
        with direct_vm.expect_revert("only the project owner"):
            contract.set_active("1", False)
        assert contract.get_scan("s1")["status"] == "pending"


class TestRegistryReading:
    def test_version_lookup_uses_the_exact_version_endpoint(
        self, direct_vm, direct_deploy, direct_alice
    ):
        contract = deploy(direct_deploy)
        new_project(contract, direct_vm, direct_alice, '["GPL-3.0"]')
        # latest is MIT, the pinned version is GPL-3.0. If the contract used
        # /latest the package would be blocked; the exact endpoint is clean.
        mock_pkg(direct_vm, "lodash", "latest", "MIT")
        mock_pkg(direct_vm, "lodash", "1.0.0", "GPL-3.0")
        start(
            contract,
            direct_vm,
            direct_alice,
            packages=[{"name": "lodash", "version": "1.0.0"}],
        )
        out = run(contract, direct_vm, direct_alice)

        assert out["status"] == "clean"
        finding = out["findings"][0]
        assert finding["version"] == "1.0.0"
        assert finding["license"] == "GPL-3.0"

    def test_a_scoped_package_is_url_encoded(self, direct_vm, direct_deploy, direct_alice):
        contract = deploy(direct_deploy)
        new_project(contract, direct_vm, direct_alice)
        mock_pkg(direct_vm, "@scope/pkg", "latest", "MIT")
        start(contract, direct_vm, direct_alice, packages=[{"name": "@scope/pkg"}])
        out = run(contract, direct_vm, direct_alice)
        assert out["status"] == "clean"
        assert out["findings"][0]["package"] == "@scope/pkg"

    def test_license_string_and_license_object_are_both_read(
        self, direct_vm, direct_deploy, direct_alice
    ):
        contract = deploy(direct_deploy)
        new_project(contract, direct_vm, direct_alice)
        mock_pkg(direct_vm, "alpha", "latest", "MIT")
        mock_pkg(direct_vm, "beta", "latest", {"type": "Apache-2.0", "url": "x"})
        start(
            contract,
            direct_vm,
            direct_alice,
            packages=[{"name": "alpha"}, {"name": "beta"}],
        )
        out = run(contract, direct_vm, direct_alice)
        found = {row["package"]: row for row in out["findings"]}
        assert found["alpha"]["license"] == "MIT"
        assert found["beta"]["license"] == "APACHE-2.0"
        assert out["status"] == "blocked"  # allowlist is [MIT]

    def test_missing_license_fails_closed_and_stays_pending(
        self, direct_vm, direct_deploy, direct_alice
    ):
        contract = deploy(direct_deploy)
        new_project(contract, direct_vm, direct_alice)
        direct_vm.mock_web(
            re.escape(registry_url("lodash")),
            {"status": 200, "body": json.dumps({"name": "lodash", "version": "1.0.0"})},
        )
        start(contract, direct_vm, direct_alice)
        with direct_vm.expect_revert("MISSING_LICENSE"):
            run(contract, direct_vm, direct_alice)
        scan = contract.get_scan("s1")
        assert scan["status"] == "pending"
        assert scan["findings"] == []
        assert contract.stats()["scans"] == 1
        assert contract.stats()["pending"] == 1

    def test_non_json_fails_closed(self, direct_vm, direct_deploy, direct_alice):
        contract = deploy(direct_deploy)
        new_project(contract, direct_vm, direct_alice)
        direct_vm.mock_web(
            re.escape(registry_url("lodash")),
            {"status": 200, "body": "<html>502 Bad Gateway</html>"},
        )
        start(contract, direct_vm, direct_alice)
        with direct_vm.expect_revert("NON_JSON"):
            run(contract, direct_vm, direct_alice)
        assert contract.get_scan("s1")["status"] == "pending"
        assert contract.get_scan("s1")["findings"] == []

    def test_a_fetch_error_fails_closed(self, direct_vm, direct_deploy, direct_alice):
        contract = deploy(direct_deploy)
        new_project(contract, direct_vm, direct_alice)
        # No mock at all: the fetch raises, which is a registry outage.
        start(contract, direct_vm, direct_alice)
        with direct_vm.expect_revert("FETCH_ERROR"):
            run(contract, direct_vm, direct_alice)
        assert contract.get_scan("s1")["status"] == "pending"
        assert contract.get_scan("s1")["findings"] == []

    def test_an_unsupported_expression_fails_closed(
        self, direct_vm, direct_deploy, direct_alice
    ):
        contract = deploy(direct_deploy)
        new_project(contract, direct_vm, direct_alice)
        mock_pkg(direct_vm, "lodash", "latest", "(MIT OR Apache-2.0)")
        start(contract, direct_vm, direct_alice)
        with direct_vm.expect_revert("UNSUPPORTED_LICENSE"):
            run(contract, direct_vm, direct_alice)
        assert contract.get_scan("s1")["status"] == "pending"


class TestPolicy:
    def test_allowlist_pass_is_clean_and_clear(self, direct_vm, direct_deploy, direct_alice):
        contract = deploy(direct_deploy)
        new_project(contract, direct_vm, direct_alice, '["MIT"]', "[]")
        mock_pkg(direct_vm, "lodash", "latest", "MIT")
        start(contract, direct_vm, direct_alice)
        out = run(contract, direct_vm, direct_alice)

        assert out["status"] == "clean"
        assert out["findings"][0]["status"] == "clean"
        assert out["findings"][0]["reason"] == "license is allowed"
        assert contract.is_clear("1") is True
        assert contract.get_project("1")["clear_until"] != "0"
        stats = contract.stats()
        assert stats["clean"] == 1 and stats["clear_projects"] == 1

    def test_an_allowlist_miss_is_blocked(self, direct_vm, direct_deploy, direct_alice):
        contract = deploy(direct_deploy)
        new_project(contract, direct_vm, direct_alice, '["MIT"]', "[]")
        mock_pkg(direct_vm, "rxjs", "latest", "Apache-2.0")
        start(contract, direct_vm, direct_alice, packages=[{"name": "rxjs"}])
        out = run(contract, direct_vm, direct_alice)

        assert out["status"] == "blocked"
        finding = out["findings"][0]
        assert finding["license"] == "APACHE-2.0"
        assert finding["status"] == "blocked"
        assert finding["reason"] == "license is not on the allowlist"
        assert contract.is_clear("1") is False

    def test_a_denylisted_license_is_blocked_even_with_an_allowlist(
        self, direct_vm, direct_deploy, direct_alice
    ):
        contract = deploy(direct_deploy)
        new_project(
            contract, direct_vm, direct_alice, '["MIT"]', '["APACHE-2.0"]'
        )
        mock_pkg(direct_vm, "rxjs", "latest", "Apache-2.0")
        start(contract, direct_vm, direct_alice, packages=[{"name": "rxjs"}])
        out = run(contract, direct_vm, direct_alice)

        assert out["status"] == "blocked"
        assert out["findings"][0]["reason"] == "license is on the denylist"

    def test_no_allowlist_accepts_a_concrete_license(
        self, direct_vm, direct_deploy, direct_alice
    ):
        contract = deploy(direct_deploy)
        new_project(contract, direct_vm, direct_alice, "[]", "[]")
        mock_pkg(direct_vm, "express", "latest", "BSD-3-Clause")
        start(contract, direct_vm, direct_alice, packages=[{"name": "express"}])
        out = run(contract, direct_vm, direct_alice)
        assert out["status"] == "clean"
        assert out["findings"][0]["reason"] == "no allowlist configured"

    def test_unknown_policies_go_to_review(self, direct_vm, direct_deploy, direct_alice):
        contract = deploy(direct_deploy)
        new_project(contract, direct_vm, direct_alice, '["MIT"]', "[]")
        for index, token in enumerate(("UNKNOWN", "UNLICENSED", "SEE LICENSE IN LICENSE")):
            mock_pkg(direct_vm, f"pkg{index}", "latest", token)
            start(
                contract,
                direct_vm,
                direct_alice,
                scan_id=f"s{index}",
                packages=[{"name": f"pkg{index}"}],
            )
            out = run(contract, direct_vm, direct_alice, scan_id=f"s{index}")
            assert out["status"] == "needs_review"
            finding = out["findings"][0]
            assert finding["status"] == "needs_review"
            assert finding["license"] in ("UNKNOWN", "UNLICENSED", "SEE LICENSE")


class TestWaivers:
    def test_a_waiver_rescues_a_package_until_it_expires(
        self, direct_vm, direct_deploy, direct_alice
    ):
        contract = deploy(direct_deploy)
        new_project(contract, direct_vm, direct_alice, '["MIT"]', "[]")
        mock_pkg(direct_vm, "rxjs", "latest", "Apache-2.0")
        start(contract, direct_vm, direct_alice, "before", packages=[{"name": "rxjs"}])
        blocked = run(contract, direct_vm, direct_alice, "before")
        assert blocked["status"] == "blocked"

        expiry = int(time.time()) + 3600
        waiver = contract.waive("1", "rxjs", "approved by legal for this release", expiry)
        assert waiver["package"] == "rxjs"
        assert waiver["expires_at"] == str(expiry)

        start(contract, direct_vm, direct_alice, "during", packages=[{"name": "rxjs"}])
        waived = run(contract, direct_vm, direct_alice, "during")
        assert waived["status"] == "clean"
        finding = waived["findings"][0]
        assert finding["license"] == "APACHE-2.0"
        assert finding["waived"] is True
        assert finding["waiver_reason"] == "approved by legal for this release"
        assert finding["waiver_expires_at"] == str(expiry)
        assert contract.is_clear("1") is True

        direct_vm.warp(iso(expiry + 5))
        start(contract, direct_vm, direct_alice, "after", packages=[{"name": "rxjs"}])
        expired = run(contract, direct_vm, direct_alice, "after")
        assert expired["status"] == "blocked"
        assert expired["findings"][0]["waived"] is False
        assert contract.is_clear("1") is False

    def test_a_waiver_covers_only_its_package(self, direct_vm, direct_deploy, direct_alice):
        contract = deploy(direct_deploy)
        new_project(contract, direct_vm, direct_alice, '["MIT"]', "[]")
        mock_pkg(direct_vm, "rxjs", "latest", "Apache-2.0")
        mock_pkg(direct_vm, "express", "latest", "Apache-2.0")
        contract.waive("1", "rxjs", "legal exception", int(time.time()) + 3600)
        start(
            contract,
            direct_vm,
            direct_alice,
            packages=[{"name": "rxjs"}, {"name": "express"}],
        )
        out = run(contract, direct_vm, direct_alice)

        found = {row["package"]: row for row in out["findings"]}
        assert found["rxjs"]["status"] == "clean"
        assert found["rxjs"]["waived"] is True
        assert found["express"]["status"] == "blocked"
        assert found["express"]["waived"] is False
        assert out["status"] == "blocked"

    def test_a_waiver_does_not_hide_a_denied_license(
        self, direct_vm, direct_deploy, direct_alice
    ):
        contract = deploy(direct_deploy)
        new_project(contract, direct_vm, direct_alice, '["MIT"]', '["APACHE-2.0"]')
        mock_pkg(direct_vm, "rxjs", "latest", "Apache-2.0")
        contract.waive("1", "rxjs", "legal exception", int(time.time()) + 3600)
        start(contract, direct_vm, direct_alice, packages=[{"name": "rxjs"}])
        out = run(contract, direct_vm, direct_alice)

        finding = out["findings"][0]
        assert out["status"] == "blocked"
        assert finding["status"] == "blocked"
        assert finding["license"] == "APACHE-2.0"
        assert finding["waived"] is True
        assert finding["waiver_reason"] == "legal exception"

    def test_a_waiver_expiry_must_be_in_the_future(self, direct_vm, direct_deploy, direct_alice):
        contract = deploy(direct_deploy)
        new_project(contract, direct_vm, direct_alice)
        direct_vm.sender = direct_alice
        with direct_vm.expect_revert("expiry must be in the future"):
            contract.waive("1", "lodash", "expired already", int(time.time()) - 10)


class TestClearance:
    def test_clearance_lasts_ninety_days(self, direct_vm, direct_deploy, direct_alice):
        contract = deploy(direct_deploy)
        new_project(contract, direct_vm, direct_alice)
        mock_pkg(direct_vm, "lodash", "latest", "MIT")
        start(contract, direct_vm, direct_alice)
        run(contract, direct_vm, direct_alice)

        project = contract.get_project("1")
        clear_until = int(project["clear_until"])
        assert clear_until - int(project["last_clean_at"]) == 90 * 24 * 3600
        assert contract.is_clear("1") is True

        direct_vm.warp(iso(clear_until - 1))
        assert contract.is_clear("1") is True
        direct_vm.warp(iso(clear_until))
        assert contract.is_clear("1") is False
        assert contract.get_project("1")["clear_until"] == "0"

    def test_a_later_blocked_scan_ends_clearance(self, direct_vm, direct_deploy, direct_alice):
        contract = deploy(direct_deploy)
        new_project(contract, direct_vm, direct_alice, '["MIT"]', "[]")
        mock_pkg(direct_vm, "lodash", "latest", "MIT")
        start(contract, direct_vm, direct_alice, "clean", packages=[{"name": "lodash"}])
        run(contract, direct_vm, direct_alice, "clean")
        assert contract.is_clear("1") is True

        mock_pkg(direct_vm, "rxjs", "latest", "Apache-2.0")
        start(contract, direct_vm, direct_alice, "blocked", packages=[{"name": "rxjs"}])
        run(contract, direct_vm, direct_alice, "blocked")

        assert contract.is_clear("1") is False
        assert contract.get_scan("blocked")["status"] == "blocked"
        stats = contract.stats()
        assert stats["clean"] == 1 and stats["blocked"] == 1
        assert stats["clear_projects"] == 0

    def test_an_inactive_project_is_never_clear(self, direct_vm, direct_deploy, direct_alice):
        contract = deploy(direct_deploy)
        new_project(contract, direct_vm, direct_alice)
        mock_pkg(direct_vm, "lodash", "latest", "MIT")
        start(contract, direct_vm, direct_alice)
        run(contract, direct_vm, direct_alice)
        assert contract.is_clear("1") is True

        direct_vm.sender = direct_alice
        out = contract.set_active("1", False)
        assert out["active"] is False
        assert contract.is_clear("1") is False
        with direct_vm.expect_revert("inactive"):
            contract.start_scan("1", "s2", json.dumps([{"name": "lodash"}]))


class TestReadViews:
    def test_findings_of_a_clean_scan_keeps_the_evidence(
        self, direct_vm, direct_deploy, direct_alice
    ):
        contract = deploy(direct_deploy)
        new_project(contract, direct_vm, direct_alice)
        mock_pkg(direct_vm, "lodash", "latest", "MIT")
        start(contract, direct_vm, direct_alice)
        run(contract, direct_vm, direct_alice)

        findings = contract.findings_of("s1")
        assert len(findings) == 1
        assert findings[0]["package"] == "lodash"
        assert findings[0]["version"] == "latest"
        assert findings[0]["license"] == "MIT"
        assert findings[0]["status"] == "clean"
        assert findings[0]["waived"] is False

    def test_unknown_scan_ids_are_refused(self, direct_vm, direct_deploy, direct_alice):
        contract = deploy(direct_deploy)
        new_project(contract, direct_vm, direct_alice)
        with direct_vm.expect_revert("no scan with that id"):
            contract.get_scan("missing")
        with direct_vm.expect_revert("no scan with that id"):
            contract.findings_of("missing")
        with direct_vm.expect_revert("no project with that id"):
            contract.get_project("99")

    def test_stats_counts_every_state(self, direct_vm, direct_deploy, direct_alice):
        contract = deploy(direct_deploy)
        new_project(contract, direct_vm, direct_alice, '["MIT"]', "[]")
        mock_pkg(direct_vm, "lodash", "latest", "MIT")
        start(contract, direct_vm, direct_alice, "s1", packages=[{"name": "lodash"}])
        run(contract, direct_vm, direct_alice, "s1")
        mock_pkg(direct_vm, "rxjs", "latest", "Apache-2.0")
        start(contract, direct_vm, direct_alice, "s2", packages=[{"name": "rxjs"}])
        run(contract, direct_vm, direct_alice, "s2")
        mock_pkg(direct_vm, "left-pad", "latest", "UNLICENSED")
        start(contract, direct_vm, direct_alice, "s3", packages=[{"name": "left-pad"}])
        run(contract, direct_vm, direct_alice, "s3")

        stats = contract.stats()
        assert stats["projects"] == 1
        assert stats["scans"] == 3
        assert stats["clean"] == 1
        assert stats["blocked"] == 1
        assert stats["needs_review"] == 1
        assert stats["pending"] == 0
        assert stats["clear_projects"] == 0
