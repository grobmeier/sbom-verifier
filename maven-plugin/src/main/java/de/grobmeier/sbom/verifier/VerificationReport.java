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

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.node.ObjectNode;
import de.grobmeier.sbom.verifier.internal.ReportFinding;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Map;
import org.apache.maven.artifact.Artifact;
import org.apache.maven.project.MavenProject;
import org.jspecify.annotations.Nullable;

final class VerificationReport {
    private static final String FILE_NAME = "sbom-verifier-report.json";

    private final ObjectMapper mapper = new ObjectMapper().enable(SerializationFeature.ORDER_MAP_ENTRIES_BY_KEYS);
    private final ObjectNode root = mapper.createObjectNode();
    private @Nullable ObjectNode attachment;
    private @Nullable ObjectNode rule;

    VerificationReport(MavenProject project) {
        root.put("schemaVersion", 1);
        root.putObject("module")
                .put("groupId", project.getGroupId())
                .put("artifactId", project.getArtifactId())
                .put("version", project.getVersion());
        root.putArray("attachments");
        root.putArray("findings");
    }

    void startAttachment(Artifact artifact) {
        String format = artifact.getArtifactHandler().getExtension();
        var file = artifact.getFile();
        attachment = root.withArray("attachments")
                .addObject()
                .put("file", file != null ? file.getName() : artifact.getArtifactId() + "." + format)
                .put("format", format);
        attachment.putArray("rules");
        attachment.putArray("findings");
    }

    void startRule(String name) {
        rule = attachment.withArray("rules").addObject().put("name", name);
        rule.putArray("findings");
    }

    void finishRule() {
        rule.put("result", "passed");
        rule = null;
    }

    void finishAttachment() {
        attachment.put("result", "passed");
        attachment = null;
    }

    void addFinding(ReportFinding finding) {
        ObjectNode target = rule != null ? rule : attachment != null ? attachment : root;
        target.withArray("findings").add(mapper.valueToTree(finding));
    }

    void finish(String result) {
        if (root.has("result")) {
            return;
        }
        root.put("result", result);
        if (attachment != null) {
            attachment.put("result", result);
        }
        if (rule != null) {
            rule.put("result", result);
            if (rule.withArray("findings").isEmpty()) {
                addFinding(new ReportFinding("rule_execution_" + result, "error", Map.of()));
            }
        }
    }

    void write(Path directory) throws IOException {
        Files.createDirectories(directory);
        Path temporary = Files.createTempFile(directory, "sbom-verifier-", ".tmp");
        try {
            mapper.writerWithDefaultPrettyPrinter().writeValue(temporary.toFile(), root);
            Files.move(
                    temporary,
                    directory.resolve(FILE_NAME),
                    StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING);
        } catch (IOException | RuntimeException e) {
            try {
                Files.deleteIfExists(temporary);
            } catch (IOException cleanupFailure) {
                e.addSuppressed(cleanupFailure);
            }
            throw e;
        }
    }
}
