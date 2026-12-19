<!--
Copyright © 2026 Christian Grobmeier, Piotr P. Karwasz

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    https://apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
-->

# SBOM Verifier completeness benchmark

The benchmark compares the JJSON adapter, Jackson streaming, and the standard
CycloneDX parser. Each path reads the same attached JSON file, maps the selected
component identities, and runs SBOM Verifier's existing completeness rule.
JMH reports mean time and allocated bytes per operation. Files use the local
filesystem cache. Maven startup, repository resolution, and other rules are
outside the measurement.

## Run

1. Use JDK 21. Install the adapter from the SBOM Verifier root. Maven resolves
   JJSON Stream 12 and the JJSON Codegen Maven Plugin 12 from Central.

   ```sh
   mvn -Pjjson-completeness install
   ```

2. Use a Maven repository that contains the published CycloneDX files listed
   in [fixtures.txt](fixtures.txt). For a missing file, fetch the corresponding
   Maven artifact with type `json` and classifier `cyclonedx`.
3. Run the benchmark from the SBOM Verifier root.

   ```sh
   bash benchmarks/run.sh ~/.m2/repository
   ```

The script checks parity first. It compares all three readers on 21 files,
including diagnostics for an absent dependency and a different project identity.
For the verifier release fixture, the rule uses its [resolved runtime dependencies](verifier-0.3.1-runtime.txt).

The `verifier` workload processes one release SBOM per operation. The `corpus`
workload processes all 21 SBOMs per operation. Find the raw JMH data in
`benchmarks/target/results.json`.

## Check the Maven goal

After installing the adapter, run the fixture from the SBOM Verifier root.

```sh
bash jjson-completeness/src/it/check/run.sh
```

The fixture runs the installed `check` goal. It checks JSON selection,
missing dependencies, XML, mixed rules, and fallback to the standard parser.

## Historical measurements with JJSON 11

The 13 December 2026 run used released JJSON Stream and Codegen 11,
Jackson Core 2.21.7, CycloneDX Core 11.0.1, and JMH 1.37. The machine was
an Apple M2 Max with 64 GiB of RAM, macOS 26.5.2, and Zulu OpenJDK 21.0.1.
Each benchmark used two JVM forks, with four warmup and six measurement
iterations of 700 ms per fork. The heap was fixed at 256 MiB.

| Reader | Verifier release SBOM | Allocated | 21-SBOM corpus | Allocated |
|---|---:|---:|---:|---:|
| Generated JJSON | 177 ± 6 µs | 392 kB | 894 ± 9 µs | 1.32 MB |
| Jackson streaming | 191 ± 9 µs | 385 kB | 928 ± 13 µs | 1.37 MB |
| Standard CycloneDX parser | 3.81 ± 0.09 ms | 6.52 MB | 60.28 ± 0.84 ms | 99.45 MB |

Times are JMH means with 99.9% confidence intervals. JJSON's mean was about
8% lower than Jackson's for the single SBOM and about 4% lower across the
corpus. The single-SBOM intervals overlap slightly. JJSON allocated about
7 kB more on the single SBOM and 48 kB less across the corpus.

All three readers matched 63 completeness outcomes. The files span
CycloneDX 1.4–1.6 and contain 162 top-level component entries.
[Fixture checksums](fixtures.sha256) identify the exact inputs.
