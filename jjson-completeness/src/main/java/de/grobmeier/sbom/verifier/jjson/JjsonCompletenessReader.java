/*
 * Copyright © 2026 Christian Grobmeier, Piotr P. Karwasz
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
package de.grobmeier.sbom.verifier.jjson;

import de.grobmeier.sbom.verifier.BillOfMaterials;
import de.grobmeier.sbom.verifier.BomBuildingException;
import de.grobmeier.sbom.verifier.CompletenessBomReader;
import de.grobmeier.sbom.verifier.Component.ChecksumAlgorithm;
import de.grobmeier.sbom.verifier.internal.cyclonedx.CycloneDxUtils;
import de.grobmeier.sbom.verifier.jjson.generated.CdxReader;
import de.grobmeier.sbom.verifier.support.DefaultBillOfMaterials;
import de.grobmeier.sbom.verifier.support.DefaultComponent;
import java.io.IOException;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.ExternalReference;
import org.eclipse.aether.artifact.Artifact;

/** Reads the CycloneDX JSON projection used by the completeness rule. */
public final class JjsonCompletenessReader implements CompletenessBomReader {

    private static final long MAX_BYTES = 8 * 1024 * 1024;
    private static final Set<String> SUPPORTED_VERSIONS = Set.of("1.4", "1.5", "1.6");
    private static final Set<String> COMPONENT_TYPES = Arrays.stream(Component.Type.values())
            .map(Component.Type::getTypeName)
            .collect(Collectors.toUnmodifiableSet());

    @Override
    public Optional<BillOfMaterials> read(Artifact sbom) throws BomBuildingException {
        if (sbom.getFile() == null) {
            return Optional.empty();
        }
        var file = sbom.getFile().toPath();
        try {
            long size = Files.size(file);
            if (size > MAX_BYTES) {
                return Optional.empty();
            }
            try (var input = Files.newInputStream(file)) {
                byte[] bytes = input.readNBytes((int) size + 1);
                return bytes.length > size ? Optional.empty() : read(sbom, bytes);
            }
        } catch (IOException e) {
            throw new BomBuildingException("Failed to parse BOM file: " + file, e);
        }
    }

    private Optional<BillOfMaterials> read(Artifact sbom, byte[] bytes) {
        try {
            var bom = CdxReader.read(bytes);
            if (!"CycloneDX".equals(bom.bomFormat()) || !SUPPORTED_VERSIONS.contains(bom.specVersion())) {
                return Optional.empty();
            }
            var builder = DefaultBillOfMaterials.newBuilder()
                    .setBillOfMaterials(sbom)
                    .setComponent(toComponent(bom.metadata().component()));
            if (bom.components() != null) {
                for (var identity : bom.components()) {
                    builder.addDependency(toComponent(identity));
                }
            }
            return Optional.of(builder.get());
        } catch (BomBuildingException | IllegalArgumentException e) {
            return Optional.empty();
        }
    }

    private static de.grobmeier.sbom.verifier.Component toComponent(CdxReader.Identity identity)
            throws BomBuildingException {
        if (identity.type() != null && !COMPONENT_TYPES.contains(identity.type())) {
            throw new IllegalArgumentException("Unknown CycloneDX component type.");
        }
        if (identity.hashes() != null) {
            for (var hash : identity.hashes()) {
                ChecksumAlgorithm.fromCycloneDx(hash.alg());
            }
        }
        if (identity.externalReferences() != null) {
            for (var reference : identity.externalReferences()) {
                if (ExternalReference.Type.fromString(reference.type()) == null) {
                    throw new IllegalArgumentException("Unknown CycloneDX external reference type.");
                }
            }
        }
        var component = new Component();
        component.setPurl(identity.purl());
        component.setGroup(identity.group());
        component.setName(identity.name());
        component.setVersion(identity.version());
        return DefaultComponent.newBuilder()
                .setArtifact(CycloneDxUtils.toArtifact(component))
                .get();
    }
}
