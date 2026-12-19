<!--
Copyright © 2026 Christian Grobmeier

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    https://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
-->

# Develop SBOM Verifier

This guide describes local builds and verification. See [RELEASING.md](RELEASING.md) for signing and Maven Central publication.

## Project identity

| Item | Value |
| --- | --- |
| Project | SBOM Verifier |
| Maven group | `de.grobmeier` |
| Maven plugin artifact | `sbom-verifier-maven-plugin` |
| Java package | `de.grobmeier.sbom.verifier` |
| Goal | `sbom-verifier:check` |
| Source repository | `https://github.com/grobmeier/sbom-verifier` |

## Build requirements

Use JDK 21 to match CI. The source targets Java 17. Builds and plugin execution require Maven 3.9.6 or newer.
The Maven Wrapper selects Maven 3.10.3.
Python 3 and Git are required for the release-command tests. GPG is required for artifact signing.

Run verification from the repository root:

```sh
./mvnw -B verify
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tools -p 'test_*.py' -v
```

Install the source build in the local Maven repository:

```sh
./mvnw -B install
```

The `revision` property in `pom.xml` defines the source version. The `install` goal writes to the local Maven repository.

## Maven compatibility checks

The Maven runtime workflow tests the installed plugin POM and descriptor. Both must declare Maven 3.9.6 as the minimum.
Maven 3.8.7 and 3.9.5 must reject the plugin before rule loading. Maven 3.9.6 must execute the configured rule.
The workflow also runs all Maven integration builds with Maven 3.9.6. The standard build uses the Maven 3.10.3 wrapper.

To repeat a runtime check, install the source build first. Replace `MAVEN_HOME` with the distribution directory:

```sh
python3 tools/verify-maven-runtime.py --maven-home MAVEN_HOME --expect unsupported
```

Use `--expect supported` for Maven 3.9.6 or newer.

## Source map

| Location | Purpose |
| --- | --- |
| [CheckMojo](../maven-plugin/src/main/java/de/grobmeier/sbom/verifier/CheckMojo.java) | Find supported attached SBOMs and execute the configured rules |
| [Rules](../maven-plugin/src/main/java/de/grobmeier/sbom/verifier/rules) | Completeness, checksum, and reference checks |
| [CycloneDX support](../maven-plugin/src/main/java/de/grobmeier/sbom/verifier/internal/cyclonedx) | Parse XML/JSON and map components to Maven artifacts |
| [Maven integration builds](../maven-plugin/src/it) | Consumer builds with passing and failing checks |
| [Rule reference](../maven-plugin/src/site/asciidoc/rules.adoc) | Rule configuration |
| [Completeness benchmark](../benchmarks/README.md) | Compare JSON readers and verify the opt-in Maven configuration |
| [Release tools](../tools) | Bundle verification and Maven Central publication |

## Verify a consuming project

Use the configuration in [README](../README.adoc) to generate and attach a CycloneDX SBOM before the `check` goal runs.
Run `mvn verify` in the consuming project. Confirm that its log includes `sbom-verifier:VERSION:check` for the configured plugin version.

CycloneDX requires `skipNotDeployed=false` for modules that skip deployment. Check inherited CycloneDX executions to avoid duplicate generation.

## Rule behaviour

- The `check` goal reads supported CycloneDX XML and JSON attachments for the current Maven module.
- `requireSbom=true` requires at least one supported attachment. The goal checks every supported attachment.
- The `completeness` rule checks project identity and resolved compile/runtime dependency coverage, including transitive dependencies.
- When `completeness` is the only rule, the verifier checks attached XML and JSON without looking up dependency SBOMs.
- Completeness excludes provided, test, and system dependencies. It permits extra SBOM components.
- The `checksum` rule verifies recorded checksums against dependency artifacts.
- The external reference rule contacts only hosts listed in `trustedHosts`. An empty list prevents reference requests.
- HTTP 429, HTTP 5xx, and connection failures produce unavailable-reference warnings by default. `failOnUnavailable=true` makes these failures fatal.
- Dependency reference findings also require `failOnDependencies=true` to fail the build.

Completeness compares the Maven dependency graph with the SBOM. It does not inspect the contents of packaged or shaded archives.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| The build requires JDK 21 | Use JDK 21 or newer to build the plugin. |
| A consuming project cannot resolve a source build | Install the source version and match its coordinates in the consuming POM |
| No verifier output | Check the plugin execution and confirm that the build reaches `verify` |
| No SBOM attached | Check generator execution order and `skipNotDeployed` |
| Duplicate SBOM generation | Check inherited CycloneDX executions |
| Plugin requires Maven version 3.9.6 | Upgrade Maven or use a Maven Wrapper that selects version 3.9.6 or newer |
| Rule-loading error with release 0.3.0 on older Maven | Upgrade Maven to version 3.9.6 or newer |
| GPG signing fails | Follow the [signing-key procedure](RELEASING.md#unlock-the-signing-key) |
| Central authentication fails | Check the Portal token variables and the dedicated Maven settings |

Maven API dependencies use `provided` scope. The executing Maven distribution supplies these libraries.
