/*
 * Copyright © 2025 Christian Grobmeier, Piotr P. Karwasz
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package de.grobmeier.sbom.verifier.rules;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;

import de.grobmeier.sbom.verifier.BillOfMaterials;
import de.grobmeier.sbom.verifier.Component;
import de.grobmeier.sbom.verifier.Component.ChecksumAlgorithm;
import de.grobmeier.sbom.verifier.internal.ReportFinding;
import de.grobmeier.sbom.verifier.support.DefaultBillOfMaterials;
import de.grobmeier.sbom.verifier.support.DefaultComponent;
import java.io.File;
import java.net.URL;
import java.util.ArrayList;
import java.util.Map;
import java.util.Objects;
import java.util.stream.Stream;
import org.apache.maven.plugin.MojoFailureException;
import org.eclipse.aether.artifact.DefaultArtifact;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

class ChecksumRuleTest {

    private static final File mockArtifact;
    private static final File nonExistentArtifact = new File("non-existent-artifact");
    // Checksums for the artifact above
    private static final String SHA_256_VALUE = "62cadeec039703ff336d692a6ba7f1690639cebef44d38fa203b03e195b9ad55";

    static {
        URL url = Objects.requireNonNull(ChecksumRuleTest.class.getResource("/mock-artifact.txt"));
        mockArtifact = new File(url.getPath());
    }

    /**
     * Tests how checksum calculation reports a file that cannot be opened.
     */
    @Test
    void validateChecksum_errorHandling() {
        assertThat(ChecksumRule.validateChecksum(ChecksumAlgorithm.MD5, "abcdef", nonExistentArtifact))
                .startsWith("Failed to calculate checksum for file " + nonExistentArtifact);
    }

    static Stream<Arguments> execute_works() {
        return Stream.of(
                // No checksums, no errors, even if the file does not exist
                Arguments.of(createMockBillOfMaterials(Map.of(), nonExistentArtifact), null, null),
                // Artifact file is `null`
                Arguments.of(
                        createMockBillOfMaterials(Map.of(ChecksumAlgorithm.SHA_256, SHA_256_VALUE), null),
                        "Missing file",
                        new ReportFinding("checksum_file_missing", "error", Map.of())),
                // Artifact file is missing
                Arguments.of(
                        createMockBillOfMaterials(
                                Map.of(ChecksumAlgorithm.SHA_256, SHA_256_VALUE), nonExistentArtifact),
                        "Missing file",
                        new ReportFinding("checksum_file_missing", "error", Map.of())),
                // Unsupported algorithm: the JRE does not support BLAKE yet
                Arguments.of(
                        createMockBillOfMaterials(Map.of(ChecksumAlgorithm.BLAKE3, "abcdef"), mockArtifact),
                        "BLAKE3-256 is not supported",
                        new ReportFinding("checksum_invalid", "error", Map.of("algorithm", "BLAKE3"))),
                // Existing file with wrong checksum
                Arguments.of(
                        createMockBillOfMaterials(Map.of(ChecksumAlgorithm.SHA_256, "abcdef"), mockArtifact),
                        "Invalid SHA_256 checksum",
                        new ReportFinding("checksum_invalid", "error", Map.of("algorithm", "SHA_256"))),
                // Existing file with correct checksum
                Arguments.of(
                        createMockBillOfMaterials(Map.of(ChecksumAlgorithm.SHA_256, SHA_256_VALUE), mockArtifact),
                        null,
                        null));
    }

    @ParameterizedTest
    @MethodSource
    void execute_works(BillOfMaterials bom, @Nullable String errorMessage, @Nullable ReportFinding expectedFinding) {
        ChecksumRule rule = new ChecksumRule();
        var findings = new ArrayList<ReportFinding>();
        if (errorMessage != null) {
            assertThatThrownBy(() -> rule.execute(bom, findings::add))
                    .isInstanceOf(MojoFailureException.class)
                    .hasMessageContaining(errorMessage);
            assertThat(findings).containsExactly(expectedFinding);
        } else {
            assertDoesNotThrow(() -> rule.execute(bom, findings::add));
            assertThat(findings).isEmpty();
        }
    }

    private static BillOfMaterials createMockBillOfMaterials(
            Map<ChecksumAlgorithm, String> dependencyChecksums, @Nullable File dependencyFile) {
        DefaultBillOfMaterials.Builder builder = DefaultBillOfMaterials.newBuilder()
                .setBillOfMaterials(new DefaultArtifact("groupId:artifactId:xml:cyclonedx:1.0.0"));
        Component validComponent = createComponent(Map.of(ChecksumAlgorithm.SHA_256, SHA_256_VALUE), mockArtifact);
        return builder.setComponent(validComponent)
                .addDependency(createComponent(dependencyChecksums, dependencyFile))
                .get();
    }

    private static Component createComponent(Map<ChecksumAlgorithm, String> checksums, @Nullable File file) {
        DefaultComponent.Builder builder = DefaultComponent.newBuilder()
                .setArtifact(new DefaultArtifact("groupId", "artifactId", null, "jar", "1.0.0", null, file));
        checksums.forEach(builder::addChecksum);
        return builder.get();
    }
}
