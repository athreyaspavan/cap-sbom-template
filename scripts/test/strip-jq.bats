#!/usr/bin/env bats
#
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2025,2026 ndaal Gesellschaft für Sicherheit in der Informationstechnik mbH & Co KG, Cologne
# SPDX-FileCopyrightText: Author: Pierre Gronau <Pierre.Gronau@ndaal.eu>
#
# Functional tests for scripts/strip.jq (offline, fixtures only).

setup() {
	FX="${BATS_TEST_DIRNAME}/fixtures"
	STRIP="${BATS_TEST_DIRNAME}/../strip.jq"
	jq --arg id a1b2 --arg ver abc123 -f "${STRIP}" "${FX}/npm.cdx.json" > "${BATS_TEST_TMPDIR}/npm.json"
	jq --arg id c3d4 --arg ver def456 -f "${STRIP}" "${FX}/maven.cdx.json" > "${BATS_TEST_TMPDIR}/mvn.json"
}

@test "strip: no acme anywhere (npm)" {
	! grep -qi acme "${BATS_TEST_TMPDIR}/npm.json"
}

@test "strip: no acme anywhere (maven)" {
	! grep -qi acme "${BATS_TEST_TMPDIR}/mvn.json"
}

@test "strip: no externalReferences" {
	[ "$(jq '[..|.externalReferences?|select(.)]|length' "${BATS_TEST_TMPDIR}/npm.json")" = 0 ]
}

@test "strip: no author emails" {
	! grep -q '@acme.example' "${BATS_TEST_TMPDIR}/npm.json"
}

@test "strip: other purl qualifiers kept" {
	jq -e '.components[0].purl == "pkg:npm/%40sap/cds@10.2.2?foo=bar"' "${BATS_TEST_TMPDIR}/npm.json"
}

@test "strip: Maven ?type=jar kept" {
	jq -e '.components[0].purl | endswith("?type=jar")' "${BATS_TEST_TMPDIR}/mvn.json"
}

@test "strip: app renamed to id + version" {
	jq -e '.metadata.component | .name == "a1b2" and .version == "abc123"' "${BATS_TEST_TMPDIR}/npm.json"
}

@test "strip: dependency refs follow the rename" {
	jq -e '.dependencies[0].ref == "c3d4"' "${BATS_TEST_TMPDIR}/mvn.json"
}

@test "strip: packages and versions intact" {
	[ "$(jq '[.components[]|recurse(.components[]?)]|length' "${BATS_TEST_TMPDIR}/npm.json")" = 4 ]
}

@test "strip: generator tool kept" {
	jq -e '.metadata.tools.components[0].name == "cyclonedx-npm"' "${BATS_TEST_TMPDIR}/npm.json"
}

