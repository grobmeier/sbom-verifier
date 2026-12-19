#!/usr/bin/env bash
# Copyright © 2026 Christian Grobmeier, Piotr P. Karwasz
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

set -euo pipefail

fixture=$(cd "$(dirname "$0")" && pwd)
sandbox=$(mktemp -d)
trap 'rm -rf "$sandbox"' EXIT
cp "$fixture/"*.json "$fixture/complete.xml" "$fixture/pom.xml" "$sandbox/"
printf '{"bomFormat":"CycloneDX",' > "$sandbox/invalid.json"
sed 's/"version": 1/"version": {}/' "$fixture/complete.json" > "$sandbox/invalid-version.json"
sed 's/"purl": "pkg:[^"]*"/"purl": "not-a-purl"/' "$fixture/complete.json" > "$sandbox/invalid-purl.json"
sed 's/"purl": "pkg:[^"]*"/"version": "3.20.0"/' "$fixture/complete.json" > "$sandbox/missing-group.json"

sed 's/"type": "library",/"type": "library", "hashes": [{"alg":"bogus","content":"00"}],/' \
    "$fixture/complete.json" > "$sandbox/invalid-hash.json"
sed 's/"version": 1,/"version": 1, "serialNumber": {},/' \
    "$fixture/complete.json" > "$sandbox/invalid-serial.json"
sed 's/"type": "library",/"type": "library", "externalReferences": [{"type":"website"}],/' \
    "$fixture/complete.json" > "$sandbox/missing-reference-url.json"
sed 's/"type": "library",/"type": "library", "externalReferences": [{"type":"website","url":null}],/' \
    "$fixture/complete.json" > "$sandbox/null-reference-url.json"
sed 's/"type": "library"/"type": {}/' "$fixture/complete.json" > "$sandbox/invalid-type.json"
sed 's/"type": "library"/"type": "unknown-type"/' "$fixture/complete.json" > "$sandbox/unknown-type.json"

verify() {
    local name=$1 expected_status=$2 expected_log=$3 reader_selected=$4
    shift 4
    local actual_status=0 log="$sandbox/$name.log"
    mvn -B -ntp -X -f "$sandbox/pom.xml" "$@" clean verify > "$log" 2>&1 || actual_status=$?
    if [[ "$actual_status" != "$expected_status" ]] || ! grep -Fq "$expected_log" "$log"; then
        tail -40 "$log" >&2
        printf 'Unexpected result for %s.\n' "$name" >&2
        return 1
    fi
    if grep -Fq 'Using the JJSON completeness reader' "$log"; then
        [[ "$reader_selected" == yes ]] || { printf 'Reader unexpectedly selected for %s.\n' "$name"; return 1; }
    else
        [[ "$reader_selected" == no ]] || { printf 'Reader was not selected for %s.\n' "$name"; return 1; }
    fi
    cp "$sandbox/target/sbom-verifier-report.json" "$sandbox/$name-report.json"
    printf '%s passed\n' "$name"
}

verify default 0 'BUILD SUCCESS' no "$@"
verify projected 0 'BUILD SUCCESS' yes -Pwith-reader -DsbomVerifier.jjsonCompleteness=true "$@"
cmp "$sandbox/default-report.json" "$sandbox/projected-report.json"
verify default-missing 1 'Missing dependency: org.apache.commons:commons-lang3' no -Dbom.name=missing "$@"
verify missing 1 'Missing dependency: org.apache.commons:commons-lang3' yes \
    -Pwith-reader -DsbomVerifier.jjsonCompleteness=true -Dbom.name=missing "$@"
cmp "$sandbox/default-missing-report.json" "$sandbox/missing-report.json"
for invalid in invalid invalid-version invalid-serial invalid-purl missing-group invalid-type unknown-type; do
    verify "default-$invalid" 1 'Failed to parse BOM artifact' no "-Dbom.name=$invalid" "$@"
    verify "projected-$invalid" 1 'Failed to parse BOM artifact' no \
        -Pwith-reader -DsbomVerifier.jjsonCompleteness=true "-Dbom.name=$invalid" "$@"
    cmp "$sandbox/default-$invalid-report.json" "$sandbox/projected-$invalid-report.json"
done
verify default-invalid-hash 1 'No enum constant with spec bogus' no -Dbom.name=invalid-hash "$@"
verify projected-invalid-hash 1 'No enum constant with spec bogus' no \
    -Pwith-reader -DsbomVerifier.jjsonCompleteness=true -Dbom.name=invalid-hash "$@"
cmp "$sandbox/default-invalid-hash-report.json" "$sandbox/projected-invalid-hash-report.json"
for invalid in missing-reference-url null-reference-url; do
    verify "default-$invalid" 1 'BUILD FAILURE' no "-Dbom.name=$invalid" "$@"
    verify "projected-$invalid" 1 'BUILD FAILURE' no \
        -Pwith-reader -DsbomVerifier.jjsonCompleteness=true "-Dbom.name=$invalid" "$@"
    cmp "$sandbox/default-$invalid-report.json" "$sandbox/projected-$invalid-report.json"
done
verify fallback 0 'BUILD SUCCESS' no -Pwith-reader -DsbomVerifier.jjsonCompleteness=true -Dbom.name=fallback "$@"
verify xml 0 'BUILD SUCCESS' no -DsbomVerifier.jjsonCompleteness=true -Dbom.type=xml "$@"
verify mixed-rules 0 'BUILD SUCCESS' no -Pmixed-rules -DsbomVerifier.jjsonCompleteness=true "$@"
verify missing-reader 1 'Add sbom-verifier-jjson-completeness as a plugin dependency' no \
    -DsbomVerifier.jjsonCompleteness=true "$@"
