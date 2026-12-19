/*
 * Copyright © 2026 Christian Grobmeier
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
package benchmark;

import de.grobmeier.sbom.verifier.BillOfMaterials;
import de.grobmeier.sbom.verifier.internal.cyclonedx.CycloneDxUtils;
import de.grobmeier.sbom.verifier.jjson.JjsonCompletenessReader;
import de.grobmeier.sbom.verifier.rules.CompletenessRule;
import de.grobmeier.sbom.verifier.support.DefaultBillOfMaterials;
import de.grobmeier.sbom.verifier.support.DefaultComponent;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import org.apache.maven.artifact.handler.DefaultArtifactHandler;
import org.apache.maven.model.Model;
import org.apache.maven.plugin.MojoFailureException;
import org.apache.maven.project.MavenProject;
import org.cyclonedx.model.Component;
import org.eclipse.aether.artifact.Artifact;
import org.eclipse.aether.artifact.DefaultArtifact;
import de.grobmeier.sbom.verifier.jjson.generated.CdxReader;

public final class CompletenessPilot {
    private static final String VERIFIER_BOM = "sbom-verifier-maven-plugin-0.3.1-cyclonedx.json";
    private static final Artifact VERIFIER_PROJECT =
            new DefaultArtifact("de.grobmeier", "sbom-verifier-maven-plugin", "jar", "0.3.1");

    record Sample(Path source, byte[] bytes, Artifact artifact,
                  CompletenessRule rule, boolean verifierRelease) {}

    public static void main(String[] args) throws Exception {
        List<Sample> samples = load(Path.of(args[0]), Path.of(args[1]), Path.of(args[2]));
        var reader = new JjsonCompletenessReader();
        long byteCount = 0;
        int components = 0;
        int workflowChecks = 0;
        for (Sample sample : samples) {
            var original = CycloneDxUtils.parseArtifact(sample.artifact());
            var jjson = CdxReader.read(sample.bytes());
            var jackson = JacksonProjection.read(sample.bytes());
            check(jjson.equals(jackson), sample.source(), "projection differs from Jackson");

            var currentBom = current(original, sample.artifact());
            var jjsonBom = reader.read(sample.artifact()).orElseThrow();
            var jacksonBom = projected(jackson, sample.artifact());
            List<String> expectedIdentities = signature(currentBom);
            check(expectedIdentities.equals(signature(jjsonBom)), sample.source(), "normalized JJSON model differs");
            check(expectedIdentities.equals(signature(jacksonBom)), sample.source(), "normalized Jackson model differs");
            String currentOutcome = outcome(sample.rule(), currentBom);
            check(currentOutcome == null, sample.source(), "current reader fails completeness: " + currentOutcome);
            check(outcome(sample.rule(), jjsonBom) == null, sample.source(), "JJSON fails completeness");
            check(outcome(sample.rule(), jacksonBom) == null, sample.source(), "Jackson fails completeness");
            workflowChecks++;

            var required = new HashSet<>(mavenDependencies(currentBom));
            required.add(mavenArtifact("local.pilot", "absent", "1", "jar", null, "runtime"));
            var failureRule = rule(currentBom.getComponent().getArtifact(), required);
            String expected = outcome(failureRule, currentBom);
            check(expected != null && expected.contains("Missing dependency: local.pilot:absent"),
                    sample.source(), "current rule did not detect the expected missing dependency");
            check(Objects.equals(expected, outcome(failureRule, jjsonBom)),
                    sample.source(), "JJSON missing-dependency diagnostic differs");
            check(Objects.equals(expected, outcome(failureRule, jacksonBom)),
                    sample.source(), "Jackson missing-dependency diagnostic differs");
            workflowChecks++;

            Artifact otherProject = new DefaultArtifact("local.pilot", "another-project", "jar", "1");
            var identityRule = rule(otherProject, Set.of());
            String identityFailure = outcome(identityRule, currentBom);
            check(identityFailure != null && identityFailure.contains("Project identity mismatch"),
                    sample.source(), "current rule did not detect the expected identity mismatch");
            check(Objects.equals(identityFailure, outcome(identityRule, jjsonBom)),
                    sample.source(), "JJSON identity diagnostic differs");
            check(Objects.equals(identityFailure, outcome(identityRule, jacksonBom)),
                    sample.source(), "Jackson identity diagnostic differs");
            workflowChecks++;

            byteCount += sample.bytes().length;
            components += jjson.components() == null ? 0 : jjson.components().size();
        }
        System.out.printf("%d SBOMs, %d bytes, %d component entries, %d matching completeness outcomes%n",
                samples.size(), byteCount, components, workflowChecks);
        System.out.println("SBOM Verifier 0.3.1 also passed against its resolved release build dependencies.");
    }

    static List<Sample> load(Path repository, Path manifest, Path resolved) throws Exception {
        Set<org.apache.maven.artifact.Artifact> verifierDependencies = readDependencies(resolved);
        var samples = new ArrayList<Sample>();
        for (String relativePath : Files.readAllLines(manifest)) {
            if (relativePath.isBlank() || relativePath.startsWith("#")) {
                continue;
            }
            Path file = repository.resolve(relativePath);
            byte[] bytes = Files.readAllBytes(file);
            Artifact artifact = new DefaultArtifact("local.pilot", file.getFileName().toString(),
                    "cyclonedx", "json", "1").setFile(file.toFile());
            var baseline = current(artifact);
            boolean verifierRelease = file.getFileName().toString().equals(VERIFIER_BOM);
            var required = verifierRelease ? verifierDependencies : mavenDependencies(baseline);
            Artifact project = verifierRelease ? VERIFIER_PROJECT : baseline.getComponent().getArtifact();
            samples.add(new Sample(file, bytes, artifact, rule(project, required), verifierRelease));
        }
        if (samples.stream().filter(Sample::verifierRelease).count() != 1) {
            throw new IllegalArgumentException("Expected one SBOM Verifier 0.3.1 fixture");
        }
        return List.copyOf(samples);
    }

    static BillOfMaterials current(Artifact sbom) throws Exception {
        return current(CycloneDxUtils.parseArtifact(sbom), sbom);
    }

    private static BillOfMaterials current(org.cyclonedx.model.Bom bom, Artifact sbom) throws Exception {
        var builder = DefaultBillOfMaterials.newBuilder().setBillOfMaterials(sbom)
                .setComponent(toComponent(bom.getMetadata().getComponent()));
        if (bom.getComponents() != null) {
            for (Component component : bom.getComponents()) {
                builder.addDependency(toComponent(component));
            }
        }
        return builder.get();
    }

    static BillOfMaterials projected(CdxReader.Bom bom, Artifact sbom) throws Exception {
        var builder = DefaultBillOfMaterials.newBuilder().setBillOfMaterials(sbom)
                .setComponent(toComponent(adapt(bom.metadata().component())));
        if (bom.components() != null) {
            for (CdxReader.Identity identity : bom.components()) {
                builder.addDependency(toComponent(adapt(identity)));
            }
        }
        return builder.get();
    }

    private static Component adapt(CdxReader.Identity identity) {
        var component = new Component();
        component.setPurl(identity.purl());
        component.setGroup(identity.group());
        component.setName(identity.name());
        component.setVersion(identity.version());
        return component;
    }

    private static de.grobmeier.sbom.verifier.Component toComponent(Component item) throws Exception {
        return DefaultComponent.newBuilder().setArtifact(CycloneDxUtils.toArtifact(item)).get();
    }

    private static List<String> signature(BillOfMaterials bom) {
        var identities = new ArrayList<String>();
        identities.add(bom.getComponent().getArtifact().toString());
        for (var dependency : bom.getDependencies()) {
            identities.add(dependency.getArtifact().toString());
        }
        return identities;
    }

    private static Set<org.apache.maven.artifact.Artifact> mavenDependencies(BillOfMaterials bom) {
        var required = new HashSet<org.apache.maven.artifact.Artifact>();
        for (var component : bom.getDependencies()) {
            Artifact artifact = component.getArtifact();
            required.add(mavenArtifact(artifact.getGroupId(), artifact.getArtifactId(), artifact.getVersion(),
                    artifact.getExtension(), artifact.getClassifier(), "compile"));
        }
        return required;
    }

    private static Set<org.apache.maven.artifact.Artifact> readDependencies(Path resolved) throws Exception {
        var dependencies = new HashSet<org.apache.maven.artifact.Artifact>();
        for (String line : Files.readAllLines(resolved)) {
            if (!line.startsWith("   ")) {
                continue;
            }
            String[] coordinate = line.strip().split("\\s+", 2)[0].split(":");
            if (coordinate.length != 5 && coordinate.length != 6) {
                throw new IllegalArgumentException("Unexpected Maven dependency: " + line);
            }
            String classifier = coordinate.length == 6 ? coordinate[3] : null;
            dependencies.add(mavenArtifact(coordinate[0], coordinate[1], coordinate[coordinate.length - 2],
                    coordinate[2], classifier, coordinate[coordinate.length - 1]));
        }
        if (dependencies.isEmpty()) {
            throw new IllegalArgumentException("No resolved dependencies in " + resolved);
        }
        return dependencies;
    }

    private static org.apache.maven.artifact.Artifact mavenArtifact(String group, String name, String version,
            String extension, String classifier, String scope) {
        return new org.apache.maven.artifact.DefaultArtifact(group, name, version, scope, extension, classifier,
                new DefaultArtifactHandler(extension));
    }

    private static CompletenessRule rule(Artifact root, Set<org.apache.maven.artifact.Artifact> required) {
        var model = new Model();
        model.setGroupId(root.getGroupId());
        model.setArtifactId(root.getArtifactId());
        model.setVersion(root.getVersion());
        var project = new MavenProject(model);
        project.setArtifacts(required);
        var rule = new CompletenessRule();
        rule.setProject(project);
        return rule;
    }

    private static String outcome(CompletenessRule rule, BillOfMaterials bom) {
        try {
            rule.execute(bom);
            return null;
        } catch (MojoFailureException failure) {
            return failure.getMessage();
        }
    }

    private static void check(boolean condition, Path fixture, String message) {
        if (!condition) {
            throw new AssertionError(fixture.getFileName() + ": " + message);
        }
    }

    private CompletenessPilot() {}
}
