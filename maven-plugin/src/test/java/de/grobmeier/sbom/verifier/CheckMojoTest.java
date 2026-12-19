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
package de.grobmeier.sbom.verifier;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import de.grobmeier.sbom.verifier.internal.MojoUtils;
import de.grobmeier.sbom.verifier.rules.ChecksumRule;
import de.grobmeier.sbom.verifier.rules.ValidateReferencesRule;
import de.grobmeier.sbom.verifier.support.DefaultBillOfMaterials;
import de.grobmeier.sbom.verifier.support.DefaultComponent;
import java.io.IOException;
import java.io.Reader;
import java.io.StringReader;
import java.net.URISyntaxException;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;
import java.util.Objects;
import java.util.Properties;
import java.util.Set;
import java.util.stream.Stream;
import org.apache.maven.artifact.Artifact;
import org.apache.maven.artifact.DefaultArtifact;
import org.apache.maven.artifact.handler.DefaultArtifactHandler;
import org.apache.maven.execution.MavenExecutionRequest;
import org.apache.maven.execution.MavenExecutionResult;
import org.apache.maven.execution.MavenSession;
import org.apache.maven.model.Build;
import org.apache.maven.plugin.MojoExecution;
import org.apache.maven.plugin.MojoExecutionException;
import org.apache.maven.plugin.descriptor.MojoDescriptor;
import org.apache.maven.plugin.descriptor.PluginDescriptor;
import org.apache.maven.project.MavenProject;
import org.assertj.core.api.Assertions;
import org.codehaus.plexus.PlexusContainer;
import org.codehaus.plexus.component.configurator.ComponentConfigurator;
import org.codehaus.plexus.component.repository.exception.ComponentLookupException;
import org.codehaus.plexus.configuration.PlexusConfiguration;
import org.codehaus.plexus.configuration.xml.XmlPlexusConfiguration;
import org.codehaus.plexus.util.xml.Xpp3Dom;
import org.codehaus.plexus.util.xml.Xpp3DomBuilder;
import org.codehaus.plexus.util.xml.pull.XmlPullParserException;
import org.eclipse.aether.RepositorySystemSession;
import org.eclipse.aether.spi.localrepo.LocalRepositoryManagerFactory;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;

class CheckMojoTest {

    @TempDir
    private static Path localRepositoryPath;

    @TempDir
    private static Path altLocalRepositoryPath;

    private static PlexusContainer container;
    private static RepositorySystemSession repoSession;

    @BeforeAll
    static void setup() throws Exception {
        container = MojoUtils.setupContainer();
        repoSession = MojoUtils.createRepositorySystemSession(container, localRepositoryPath);
    }

    private static MojoDescriptor createMojoDescriptor() {
        PluginDescriptor pluginDescriptor = new PluginDescriptor();
        pluginDescriptor.setClassRealm(container.getContainerRealm());
        MojoDescriptor mojoDescriptor = new MojoDescriptor();
        mojoDescriptor.setPluginDescriptor(pluginDescriptor);
        return mojoDescriptor;
    }

    private static MavenExecutionRequest createMavenExecutionRequest() {
        MavenExecutionRequest request = mock(MavenExecutionRequest.class);
        Properties emptyProps = new Properties();
        when(request.getSystemProperties()).thenReturn(emptyProps);
        when(request.getUserProperties()).thenReturn(emptyProps);
        return request;
    }

    @SuppressWarnings("deprecation")
    private static MavenSession createMavenSession(MavenExecutionRequest request, MavenExecutionResult result) {
        return new MavenSession(container, repoSession, request, result);
    }

    private static CheckMojo createCheckMojo() throws ComponentLookupException {
        return createCheckMojo(new MavenProject());
    }

    private static CheckMojo createCheckMojo(MavenProject project) throws ComponentLookupException {
        return createCheckMojo(project, Set.copyOf(container.lookupList(BomBuilder.class)));
    }

    private static CheckMojo createCheckMojo(MavenProject project, Set<BomBuilder> bomBuilders)
            throws ComponentLookupException {
        // Maven Session
        MavenExecutionRequest request = createMavenExecutionRequest();
        MavenExecutionResult result = mock(MavenExecutionResult.class);
        MavenSession session = createMavenSession(request, result);
        // Mojo execution
        MojoExecution mojoExecution = new MojoExecution(createMojoDescriptor());
        // Configurator
        ComponentConfigurator configurator = container.lookup(ComponentConfigurator.class, "basic");
        LocalRepositoryManagerFactory localRepositoryManagerFactory =
                container.lookup(LocalRepositoryManagerFactory.class);
        CheckMojo mojo = new CheckMojo(
                project, session, mojoExecution, configurator, bomBuilders, container, localRepositoryManagerFactory);
        mojo.setRepoSession(repoSession);
        return mojo;
    }

    private static PlexusConfiguration fromString(String configuration) {
        try {
            Xpp3Dom dom = Xpp3DomBuilder.build(new StringReader(configuration));
            return new XmlPlexusConfiguration(dom);
        } catch (XmlPullParserException | IOException e) {
            throw new AssertionError(e);
        }
    }

    private static PlexusConfiguration fromExample(Path path) {
        try {
            Path examples = Paths.get(System.getProperty("asciidoc.examples", "."));
            Path absolutePath = examples.resolve(path);
            assertThat(absolutePath).exists();
            try (Reader reader = Files.newBufferedReader(absolutePath, StandardCharsets.UTF_8)) {
                Xpp3Dom dom = Xpp3DomBuilder.build(reader);
                return new XmlPlexusConfiguration(dom.getChild("rules").getChild(0));
            }
        } catch (XmlPullParserException | IOException e) {
            throw new AssertionError(e);
        }
    }

    @Test
    void missingSbomFailsOnlyWhenRequired() throws Exception {
        CheckMojo mojo = createCheckMojo();
        mojo.execute();
        mojo.setRequireSbom(true);
        Assertions.assertThatThrownBy(mojo::execute).hasMessageContaining("No supported SBOM attached");
    }

    @Test
    void reportsMissingAttachmentsOnlyWhenEnabled(@TempDir Path output) throws Exception {
        CheckMojo mojo = createCheckMojo(reportProject(output));
        Path report = output.resolve("sbom-verifier-report.json");
        mojo.execute();
        assertThat(report).doesNotExist();

        mojo.setWriteReport(true);
        mojo.execute();
        ObjectMapper mapper = new ObjectMapper();
        assertThat(mapper.readTree(report.toFile()).path("result").asText()).isEqualTo("skipped");

        mojo.setRequireSbom(true);
        Assertions.assertThatThrownBy(mojo::execute).hasMessageContaining("No supported SBOM attached");
        var json = mapper.readTree(report.toFile());
        assertThat(json.path("schemaVersion").asInt()).isEqualTo(1);
        assertThat(json.path("result").asText()).isEqualTo("failed");
        assertThat(json.path("attachments").isEmpty()).isTrue();
        assertThat(json.at("/findings/0/code").asText()).isEqualTo("missing_sbom");
    }

    @ParameterizedTest
    @ValueSource(strings = {"xml", "json"})
    void ignoresDetachedSignatureAndChecksTheDocument(String format, @TempDir Path output) throws Exception {
        MavenProject project = reportProject(output);
        project.setArtifact(
                new DefaultArtifact("example", "app", "1", "compile", "jar", null, new DefaultArtifactHandler("jar")));
        attachCycloneDx(project, output, format + ".asc", "Detached signature attachment");
        CheckMojo mojo = createCheckMojo(project);
        mojo.setRequireSbom(true);
        mojo.setWriteReport(true);
        mojo.addRule(fromString("<completeness/>"));

        Assertions.assertThatThrownBy(mojo::execute).hasMessageContaining("No supported SBOM attached");
        Path report = output.resolve("sbom-verifier-report.json");
        var mapper = new ObjectMapper();
        assertThat(mapper.readTree(report.toFile()).path("attachments").isEmpty())
                .isTrue();

        String valid = "xml".equals(format) ? """
                  <bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1">
                    <metadata><component type="application"><group>example</group><name>app</name><version>1</version></component></metadata>
                  </bom>
                  """ : """
                  {"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
                   "metadata":{"component":{"type":"application","group":"example","name":"app","version":"1"}}}
                  """;
        Path document = attachCycloneDx(project, output, format, valid);
        mojo.execute();
        var checked = mapper.readTree(report.toFile());
        assertThat(checked.path("result").asText()).isEqualTo("passed");
        assertThat(checked.path("attachments").size()).isEqualTo(1);
        assertThat(checked.at("/attachments/0/format").asText()).isEqualTo(format);

        Files.writeString(document, "Invalid CycloneDX document");
        Assertions.assertThatThrownBy(mojo::execute).hasMessageContaining("Failed to parse BOM artifact");
        var failed = mapper.readTree(report.toFile());
        assertThat(failed.path("result").asText()).isEqualTo("error");
        assertThat(failed.at("/attachments/0/findings/0/code").asText()).isEqualTo("sbom_parse_error");
    }

    private static Path attachCycloneDx(MavenProject project, Path output, String extension, String content)
            throws IOException {
        var attachment = new DefaultArtifact(
                "example", "app", "1", "compile", extension, "cyclonedx", new DefaultArtifactHandler(extension));
        Path file = Files.writeString(output.resolve("bom." + extension), content);
        attachment.setFile(file.toFile());
        project.addAttachedArtifact(attachment);
        return file;
    }

    @Test
    void reportsMalformedAttachmentWithoutExceptionText(@TempDir Path output) throws Exception {
        MavenProject project = reportProject(output);
        project.setArtifact(
                new DefaultArtifact("example", "app", "1", "compile", "jar", null, new DefaultArtifactHandler("jar")));
        var attachment = new DefaultArtifact(
                "example", "app", "1", "compile", "xml", "cyclonedx", new DefaultArtifactHandler("xml"));
        attachment.setFile(output.resolve("example.cyclonedx.xml").toFile());
        project.addAttachedArtifact(attachment);

        BomBuilder builder = mock(BomBuilder.class);
        when(builder.isSupported(any())).thenReturn(true);
        when(builder.build(eq(repoSession), any())).thenThrow(new BomBuildingException("private parser diagnostic"));
        CheckMojo mojo = createCheckMojo(project, Set.of(builder));
        mojo.setWriteReport(true);

        Assertions.assertThatThrownBy(mojo::execute).hasMessageContaining("Failed to parse BOM artifact");
        Path report = output.resolve("sbom-verifier-report.json");
        var json = new ObjectMapper().readTree(report.toFile());
        assertThat(json.path("result").asText()).isEqualTo("error");
        assertThat(json.at("/attachments/0/file").asText()).isEqualTo("example.cyclonedx.xml");
        assertThat(json.at("/attachments/0/findings/0/code").asText()).isEqualTo("sbom_parse_error");
        assertThat(Files.readString(report)).doesNotContain("private parser diagnostic", output.toString());
    }

    @Test
    void reportsReferenceWarningWithoutFailingVerification(@TempDir Path output) throws Exception {
        MavenProject project = reportProject(output);
        project.setArtifact(
                new DefaultArtifact("example", "app", "1", "compile", "jar", null, new DefaultArtifactHandler("jar")));
        project.addAttachedArtifact(new DefaultArtifact(
                "example", "app", "1", "compile", "xml", "cyclonedx", new DefaultArtifactHandler("xml")));

        Component component = DefaultComponent.newBuilder()
                .setArtifact(new org.eclipse.aether.artifact.DefaultArtifact("example:app:1"))
                .addExternalReference("website", "https://untrusted.example/private?token=redacted")
                .get();
        BillOfMaterials bom = DefaultBillOfMaterials.newBuilder()
                .setBillOfMaterials(new org.eclipse.aether.artifact.DefaultArtifact("example:app:xml:cyclonedx:1"))
                .setComponent(component)
                .get();
        BomBuilder builder = mock(BomBuilder.class);
        when(builder.isSupported(any())).thenReturn(true);
        when(builder.build(eq(repoSession), any())).thenReturn(bom);
        CheckMojo mojo = createCheckMojo(project, Set.of(builder));
        mojo.addRule(fromString("<validateReferences/>"));
        mojo.setWriteReport(true);

        mojo.execute();

        String report = Files.readString(output.resolve("sbom-verifier-report.json"));
        var json = new ObjectMapper().readTree(report);
        var finding = json.at("/attachments/0/rules/0/findings/0");
        assertThat(json.path("result").asText()).isEqualTo("passed");
        assertThat(finding.path("code").asText()).isEqualTo("reference_untrusted_host");
        assertThat(finding.path("severity").asText()).isEqualTo("warning");
        assertThat(finding.at("/details/host").asText()).isEqualTo("untrusted.example");
        assertThat(report).doesNotContain("/private", "token=", output.toString());
    }

    @Test
    void reportWriteFailurePreservesVerificationFailure(@TempDir Path temp) throws Exception {
        Path output = Files.createFile(temp.resolve("not-a-directory"));
        CheckMojo mojo = createCheckMojo(reportProject(output));
        mojo.setWriteReport(true);

        Assertions.assertThatThrownBy(mojo::execute).hasMessageContaining("Could not write sbom-verifier-report.json");
        mojo.setRequireSbom(true);
        Assertions.assertThatThrownBy(mojo::execute)
                .hasMessageContaining("No supported SBOM attached")
                .satisfies(error -> assertThat(error.getSuppressed()).hasSize(1));
    }

    private static MavenProject reportProject(Path output) {
        MavenProject project = new MavenProject();
        project.setGroupId("example");
        project.setArtifactId("app");
        project.setVersion("1");
        Build build = new Build();
        build.setDirectory(output.toString());
        project.setBuild(build);
        return project;
    }

    @Test
    void completenessRuleReceivesProjectContext() throws Exception {
        CheckMojo mojo = createCheckMojo();
        mojo.addRule(fromString("<completeness/>"));
        assertThat(mojo.createEnforcerRules()).hasSize(1);
    }

    static Stream<Arguments> dependencySbomResolution() {
        return Stream.of(
                Arguments.of(List.of(), true),
                Arguments.of(List.of("completeness"), false),
                Arguments.of(List.of("checksum"), true),
                Arguments.of(List.of("completeness", "checksum"), true));
    }

    @ParameterizedTest
    @MethodSource
    void dependencySbomResolution(List<String> rules, boolean expected) throws Exception {
        MavenProject project = new MavenProject();
        project.setGroupId("example");
        project.setArtifactId("app");
        project.setVersion("1");
        project.setArtifact(
                new DefaultArtifact("example", "app", "1", "compile", "jar", null, new DefaultArtifactHandler("jar")));
        project.addAttachedArtifact(new DefaultArtifact(
                "example", "app", "1", "compile", "xml", "cyclonedx", new DefaultArtifactHandler("xml")));

        Component component = mock(Component.class);
        when(component.getArtifact()).thenReturn(new org.eclipse.aether.artifact.DefaultArtifact("example:app:1"));
        BillOfMaterials bom = mock(BillOfMaterials.class);
        when(bom.getComponent()).thenReturn(component);
        BomBuilder builder = mock(BomBuilder.class);
        when(builder.isSupported(any())).thenReturn(true);
        when(builder.build(eq(repoSession), any())).thenReturn(bom);

        CheckMojo mojo = createCheckMojo(project, Set.of(builder));
        for (String rule : rules) {
            mojo.addRule(fromString("<" + rule + "/>"));
        }
        mojo.execute();

        ArgumentCaptor<BomBuilderRequest> request = ArgumentCaptor.forClass(BomBuilderRequest.class);
        verify(builder).build(eq(repoSession), request.capture());
        assertThat(request.getValue().resolveDependencySboms()).isEqualTo(expected);
    }

    @Test
    void createEnforcerRules_checksum() throws Exception {
        CheckMojo mojo = createCheckMojo();
        mojo.addRule(fromString("<checksum/>"));
        List<? extends EnforcerRule> rules = mojo.createEnforcerRules();
        assertThat(rules).hasSize(1);
        assertThat(rules.get(0)).isInstanceOf(ChecksumRule.class);
    }

    /**
     * Checks if the default values are as documented.
     */
    @Test
    void createEnforcerRules_validateReferences_defaultValuesFromDoc() throws Exception {
        CheckMojo mojo = createCheckMojo();
        mojo.addRule(fromExample(Paths.get("validateReferences.xml")));
        mojo.addRule(fromString("<validateReferences/>"));
        List<? extends EnforcerRule> rules = mojo.createEnforcerRules();
        assertThat(rules).hasSize(2).allMatch(rule -> rule instanceof ValidateReferencesRule);

        ValidateReferencesRule expectedRule = (ValidateReferencesRule) rules.get(0);
        ValidateReferencesRule actualRule = (ValidateReferencesRule) rules.get(1);
        assertThat(actualRule.isCheckDependencies())
                .as("checkDependencies")
                .isEqualTo(expectedRule.isCheckDependencies());
        assertThat(actualRule.isFailOnAuth()).as("failOnAuth").isEqualTo(expectedRule.isFailOnAuth());
        assertThat(actualRule.isFailOnRedirect()).as("failOnRedirect").isEqualTo(expectedRule.isFailOnRedirect());
        assertThat(actualRule.isFailOnDependencies())
                .as("failOnDependencies")
                .isEqualTo(expectedRule.isFailOnDependencies());
        assertThat(actualRule.isFailOnUnavailable())
                .as("failOnUnavailable")
                .isEqualTo(expectedRule.isFailOnUnavailable());
        assertThat(actualRule.getMaxFailuresPerHost())
                .as("maxFailuresPerHost")
                .isEqualTo(expectedRule.getMaxFailuresPerHost());
        assertThat(actualRule.getTimeoutMs()).as("timeoutMs").isEqualTo(expectedRule.getTimeoutMs());
        assertThat(actualRule.getTrustedHosts()).isEqualTo(expectedRule.getTrustedHosts());
        assertThat(actualRule.getIncludes()).as("includes").isEqualTo(expectedRule.getIncludes());
        assertThat(actualRule.getExcludes()).as("excludes").isEqualTo(expectedRule.getExcludes());
    }

    private static final PlexusConfiguration validateReferencesConfiguration = // language=xml
            fromString("""
                    <validateReferences>
                      <checkDependencies>false</checkDependencies>
                      <failOnAuth>true</failOnAuth>
                      <failOnDependencies>true</failOnDependencies>
                      <failOnUnavailable>true</failOnUnavailable>
                      <failOnRedirect>true</failOnRedirect>
                      <maxFailuresPerHost>5</maxFailuresPerHost>
                      <timeoutMs>1000</timeoutMs>
                      <includes>
                        <include>foo</include>
                        <include>bar</include>
                      </includes>
                      <excludes>
                        <exclude>baz</exclude>
                      </excludes>
                    </validateReferences>""");

    @Test
    void createEnforcerRules_validateReferences() throws Exception {
        CheckMojo mojo = createCheckMojo();
        mojo.addRule(validateReferencesConfiguration);
        List<? extends EnforcerRule> rules = mojo.createEnforcerRules();
        assertThat(rules).hasSize(1);
        assertThat(rules.get(0)).isInstanceOf(ValidateReferencesRule.class);

        VerifyReferencesConfiguration expected = new VerifyReferencesConfiguration(
                false, true, true, true, true, 5, 1000, Set.of("foo", "bar"), Set.of("baz"));
        ValidateReferencesRule rule = (ValidateReferencesRule) rules.get(0);
        assertThat(rule.isCheckDependencies()).as("checkDependencies").isEqualTo(expected.checkDependencies());
        assertThat(rule.isFailOnAuth()).as("failOnAuth").isEqualTo(expected.failOnAuth());
        assertThat(rule.isFailOnRedirect()).as("failOnRedirect").isEqualTo(expected.failOnRedirect());
        assertThat(rule.isFailOnDependencies()).as("failOnDependencies").isEqualTo(expected.failOnDependencies());
        assertThat(rule.isFailOnUnavailable()).as("failOnUnavailable").isEqualTo(expected.failOnUnavailable());
        assertThat(rule.getMaxFailuresPerHost()).as("maxFailuresPerHost").isEqualTo(expected.maxFailuresPerHost());
        assertThat(rule.getTimeoutMs()).as("timeoutMs").isEqualTo(expected.timeoutMs());
        assertThat(rule.getIncludes()).as("includes").isEqualTo(expected.includes());
        assertThat(rule.getExcludes()).as("excludes").isEqualTo(expected.excludes());
    }

    record VerifyReferencesConfiguration(
            boolean checkDependencies,
            boolean failOnAuth,
            boolean failOnRedirect,
            boolean failOnDependencies,
            boolean failOnUnavailable,
            int maxFailuresPerHost,
            int timeoutMs,
            Set<String> includes,
            Set<String> excludes) {}

    static Stream<Arguments> createEnforcerRules_invalid() {
        return Stream.of(
                Arguments.of(fromString("<invalidRule/>"), "Failed to instantiate"),
                Arguments.of(fromString("""
                        <checksum>
                          <invalidProperty>42</invalidProperty>
                        </checksum>"""), "Failed to configure"));
    }

    @ParameterizedTest
    @MethodSource
    void createEnforcerRules_invalid(PlexusConfiguration xmlRule, String errorMessage) throws Exception {
        CheckMojo mojo = createCheckMojo();
        mojo.addRule(xmlRule);
        Assertions.assertThatThrownBy(mojo::createEnforcerRules)
                .isInstanceOf(MojoExecutionException.class)
                .hasMessageContaining(errorMessage);
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void singleDependencyProject(boolean usePrivateLocalRepo) throws Exception {
        // Artifact
        Path mockArtifactPath = getResourcePath("mock-artifact.txt");
        Artifact artifact = new DefaultArtifact(
                "org.apache.logging.log4j",
                "log4j-core",
                "2.24.3",
                "compile",
                "jar",
                null,
                new DefaultArtifactHandler("jar"));
        artifact.setFile(mockArtifactPath.toFile());
        // Bom
        Path bomPath = getResourcePath("single-dep-cyclonedx.xml");
        Artifact bomArtifact = new DefaultArtifact(
                "org.apache.logging.log4j",
                "log4j-core",
                "2.24.3",
                "compile",
                "xml",
                "cyclonedx",
                new DefaultArtifactHandler("xml"));
        bomArtifact.setFile(bomPath.toFile());
        // Maven project
        MavenProject project = new MavenProject();
        project.setArtifact(artifact);
        project.addAttachedArtifact(bomArtifact);

        CheckMojo mojo = createCheckMojo(project);
        mojo.setUsePrivateLocalRepo(usePrivateLocalRepo);
        mojo.setPrivateLocalRepoPath(altLocalRepositoryPath);
        mojo.execute();
    }

    private Path getResourcePath(String resource) throws URISyntaxException {
        URL url = Objects.requireNonNull(CheckMojoTest.class.getClassLoader().getResource(resource));
        return Paths.get(url.toURI());
    }
}
