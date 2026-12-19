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
package de.grobmeier.sbom.verifier;

import java.util.Optional;
import org.eclipse.aether.artifact.Artifact;

/** Supplies the component identities used by the completeness rule. */
public interface CompletenessBomReader {

    /**
     * Reads an attached CycloneDX JSON SBOM for the completeness rule.
     *
     * @param sbom the attached SBOM artifact
     * @return the projected BOM, or an empty result to select the standard builder
     * @throws BomBuildingException if the file cannot be accessed
     */
    Optional<BillOfMaterials> read(Artifact sbom) throws BomBuildingException;
}
