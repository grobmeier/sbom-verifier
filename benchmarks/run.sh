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

if [[ $# -lt 1 || ! -d "$1" ]]; then
    printf 'Usage: %s <fixture-repository> [Maven options]\n' "$0" >&2
    exit 2
fi
fixtures=$(cd "$1" && pwd)
shift
benchmark=$(cd "$(dirname "$0")" && pwd)
work="$benchmark/target"
mvn -B -ntp -f "$benchmark/pom.xml" "$@" compile \
    org.apache.maven.plugins:maven-dependency-plugin:3.8.1:build-classpath \
    "-Dmdep.outputFile=$work/classpath.txt"

classpath="$work/classes:$(cat "$work/classpath.txt")"
manifest="$benchmark/fixtures.txt"
resolved="$benchmark/verifier-0.3.1-runtime.txt"
java -cp "$classpath" benchmark.CompletenessPilot "$fixtures" "$manifest" "$resolved"

java -Djmh.link.address=127.0.0.1 -cp "$classpath" org.openjdk.jmh.Main 'benchmark.CompletenessBenchmark.*' \
    -f 2 -wi 4 -w 700ms -i 6 -r 700ms -prof gc -foe true \
    -jvmArgs '-Xms256m -Xmx256m' \
    -jvmArgsAppend "\"-Dpilot.repository=$fixtures\" \"-Dpilot.manifest=$manifest\" \"-Dpilot.resolved=$resolved\"" \
    -rf json -rff "$work/results.json"
