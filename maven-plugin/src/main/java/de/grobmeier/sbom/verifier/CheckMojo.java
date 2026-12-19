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

import de.grobmeier.sbom.verifier.internal.Artifacts;
import de.grobmeier.sbom.verifier.internal.ReportFinding;
import de.grobmeier.sbom.verifier.internal.ReportingRule;
import de.grobmeier.sbom.verifier.rules.ChecksumRule;
import de.grobmeier.sbom.verifier.rules.CompletenessRule;
import de.grobmeier.sbom.verifier.rules.ValidateReferencesRule;
import de.grobmeier.sbom.verifier.support.DefaultBomBuilderRequest;
import edu.umd.cs.findbugs.annotations.SuppressFBWarnings;
import java.io.File;
import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.ServiceConfigurationError;
import java.util.ServiceLoader;
import java.util.Set;
import javax.inject.Inject;
import javax.inject.Named;
import org.apache.maven.artifact.Artifact;
import org.apache.maven.execution.MavenSession;
import org.apache.maven.plugin.AbstractMojo;
import org.apache.maven.plugin.MojoExecution;
import org.apache.maven.plugin.MojoExecutionException;
import org.apache.maven.plugin.MojoFailureException;
import org.apache.maven.plugin.PluginParameterExpressionEvaluator;
import org.apache.maven.plugins.annotations.LifecyclePhase;
import org.apache.maven.plugins.annotations.Mojo;
import org.apache.maven.plugins.annotations.Parameter;
import org.apache.maven.project.MavenProject;
import org.codehaus.plexus.PlexusContainer;
import org.codehaus.plexus.classworlds.realm.ClassRealm;
import org.codehaus.plexus.component.configurator.ComponentConfigurationException;
import org.codehaus.plexus.component.configurator.ComponentConfigurator;
import org.codehaus.plexus.component.configurator.expression.ExpressionEvaluator;
import org.codehaus.plexus.component.repository.exception.ComponentLookupException;
import org.codehaus.plexus.configuration.DefaultPlexusConfiguration;
import org.codehaus.plexus.configuration.PlexusConfiguration;
import org.eclipse.aether.AbstractForwardingRepositorySystemSession;
import org.eclipse.aether.RepositorySystemSession;
import org.eclipse.aether.repository.LocalRepository;
import org.eclipse.aether.repository.LocalRepositoryManager;
import org.eclipse.aether.repository.NoLocalRepositoryManagerException;
import org.eclipse.aether.repository.RepositoryPolicy;
import org.eclipse.aether.spi.localrepo.LocalRepositoryManagerFactory;
import org.jspecify.annotations.Nullable;

/**
 * Performs a configurable set of checks on the SBOMs attached to the build.
 * <p>
 *     See <a href="https://github.com/grobmeier/sbom-verifier/blob/main/maven-plugin/src/site/asciidoc/rules.adoc">Rules</a> for a list of available rules.
 * </p>
 */
@Mojo(
        name = "check",
        defaultPhase = LifecyclePhase.VERIFY,
        requiresDependencyResolution = org.apache.maven.plugins.annotations.ResolutionScope.COMPILE_PLUS_RUNTIME)
public class CheckMojo extends AbstractMojo {

    private static final Set<Class<?>> REPORTING_RULES =
            Set.of(CompletenessRule.class, ChecksumRule.class, ValidateReferencesRule.class);

    /**
     * If set to {@code true}, the contents of the per-user local Maven repository are ignored
     * and a per-Maven module local Maven repository is used instead.
     */
    @Parameter(defaultValue = "false")
    private boolean usePrivateLocalRepo;

    /** Fail when the current module has no attached supported SBOM. */
    @Parameter(defaultValue = "false")
    private boolean requireSbom;

    /** Use the installed JJSON reader for CycloneDX JSON when running completeness alone. */
    @Parameter(property = "sbomVerifier.jjsonCompleteness", defaultValue = "false")
    private boolean jjsonCompleteness;

    /** Write the JSON verification report to the module build directory. */
    @Parameter(defaultValue = "false")
    private boolean writeReport;

    /**
     * Configuration of the rules to execute.
     */
    @Parameter
    private PlexusConfiguration rules = new DefaultPlexusConfiguration("rules");

    /**
     * The current repository/network configuration of Maven.
     */
    @Parameter(defaultValue = "${repositorySystemSession}", readonly = true)
    private RepositorySystemSession repoSession;

    /**
     * Path to a local Maven repository to use if `usePrivateLocalRepo` is true.
     */
    @Parameter(defaultValue = "${project.build.directory}/sbom-verifier/repository")
    protected File privateLocalRepoPath;

    /**
     * The current Maven project.
     */
    private final MavenProject project;

    /**
     * The current Maven session
     */
    private final MavenSession session;

    /**
     * The mojoExecution of this mojo
     */
    private final MojoExecution mojoExecution;

    /**
     *
     */
    private final ComponentConfigurator componentConfigurator;

    /**
     * Builders for supported SBOM formats.
     */
    private final Set<BomBuilder> bomBuilders;

    /**
     * Used to retrieve instances of {@link EnforcerRule} by name.
     * <p>
     *     See also <a href="rules.html>collection of built-in rules</a>.
     * </p>
     */
    private final PlexusContainer container;

    /**
     * Used to create a temporary local repository.
     */
    private final LocalRepositoryManagerFactory localRepositoryManagerFactory;

    @Inject
    public CheckMojo(
            MavenProject project,
            MavenSession session,
            MojoExecution mojoExecution,
            @Named("basic") ComponentConfigurator componentConfigurator,
            Set<BomBuilder> bomBuilders,
            PlexusContainer container,
            LocalRepositoryManagerFactory localRepositoryManagerFactory) {
        this.project = project;
        this.session = session;
        this.mojoExecution = mojoExecution;
        this.componentConfigurator = componentConfigurator;
        this.bomBuilders = bomBuilders;
        this.container = container;
        this.localRepositoryManagerFactory = localRepositoryManagerFactory;
    }

    @Override
    public void execute() throws MojoExecutionException, MojoFailureException {
        if (!writeReport) {
            checkAttachments(null);
            return;
        }

        VerificationReport report = new VerificationReport(project);
        try {
            report.finish(checkAttachments(report) ? "passed" : "skipped");
        } catch (MojoFailureException | MojoExecutionException | RuntimeException e) {
            report.finish(e instanceof MojoFailureException ? "failed" : "error");
            try {
                writeReport(report);
            } catch (MojoExecutionException reportFailure) {
                e.addSuppressed(reportFailure);
                getLog().warn(reportFailure.getMessage());
            }
            throw e;
        }
        writeReport(report);
    }

    private void writeReport(VerificationReport report) throws MojoExecutionException {
        try {
            report.write(Path.of(project.getBuild().getDirectory()));
        } catch (IOException | RuntimeException e) {
            throw new MojoExecutionException("Could not write sbom-verifier-report.json.", e);
        }
    }

    private boolean checkAttachments(@Nullable VerificationReport report)
            throws MojoExecutionException, MojoFailureException {
        List<? extends EnforcerRule> enforcerRules = createEnforcerRules();

        boolean checked = false;
        for (Artifact artifact : project.getAttachedArtifacts()) {
            checked |= checkArtifact(artifact, enforcerRules, report);
        }
        if (requireSbom && !checked) {
            if (report != null) {
                report.addFinding(new ReportFinding("missing_sbom", "error", Map.of()));
            }
            throw new MojoFailureException("No supported SBOM attached to " + project.getId()
                    + "; generate and attach a CycloneDX XML or JSON SBOM with classifier cyclonedx before check.");
        }
        return checked;
    }

    private boolean checkArtifact(
            Artifact bomArtifact, List<? extends EnforcerRule> enforcerRules, @Nullable VerificationReport report)
            throws MojoExecutionException, MojoFailureException {
        org.eclipse.aether.artifact.Artifact mainBillOfMaterials = Artifacts.toArtifact(bomArtifact);
        for (BomBuilder bomBuilder : bomBuilders) {
            if (bomBuilder.isSupported(mainBillOfMaterials)) {
                if (report != null) {
                    report.startAttachment(bomArtifact);
                }
                try {
                    boolean completenessOnly = enforcerRules.size() == 1
                            && CompletenessRule.class.equals(
                                    enforcerRules.get(0).getClass());
                    var projected = readCompletenessProjection(mainBillOfMaterials, completenessOnly);
                    BillOfMaterials billOfMaterials = projected.isPresent()
                            ? projected.get()
                            : buildBom(bomBuilder, mainBillOfMaterials, completenessOnly);
                    executeRules(billOfMaterials, enforcerRules, report);
                    if (report != null) {
                        report.finishAttachment();
                    }
                } catch (BomBuildingException e) {
                    if (report != null) {
                        report.addFinding(new ReportFinding("sbom_parse_error", "error", Map.of()));
                        report.finish("error");
                    }
                    throw new MojoFailureException("Failed to parse BOM artifact " + mainBillOfMaterials, e);
                }
                return true;
            }
        }
        return false;
    }

    private Optional<BillOfMaterials> readCompletenessProjection(
            org.eclipse.aether.artifact.Artifact sbom, boolean completenessOnly)
            throws MojoExecutionException, BomBuildingException {
        if (!jjsonCompleteness
                || !completenessOnly
                || !"cyclonedx".equals(sbom.getClassifier())
                || !"json".equals(sbom.getExtension())) {
            return Optional.empty();
        }
        CompletenessBomReader reader;
        try {
            reader = ServiceLoader.load(CompletenessBomReader.class, CompletenessBomReader.class.getClassLoader())
                    .findFirst()
                    .orElseThrow(
                            () -> new MojoExecutionException(
                                    "Add sbom-verifier-jjson-completeness as a plugin dependency to enable jjsonCompleteness."));
        } catch (ServiceConfigurationError error) {
            throw new MojoExecutionException("Failed to load the JJSON completeness reader.", error);
        }
        var projected = reader.read(sbom);
        if (projected.isPresent()) {
            getLog().debug("Using the JJSON completeness reader for " + sbom);
        }
        return projected;
    }

    private BillOfMaterials buildBom(
            BomBuilder bomBuilder, org.eclipse.aether.artifact.Artifact mainBillOfMaterials, boolean completenessOnly)
            throws MojoExecutionException, BomBuildingException {
        RepositorySystemSession effectiveRepoSession = usePrivateLocalRepo
                ? new CustomLocalRepositorySystemSession(repoSession, createLocalRepositoryManager())
                : repoSession;
        org.eclipse.aether.artifact.Artifact artifact = Artifacts.toArtifact(project.getArtifact());
        // POM projects do not have a resolved artifact.
        if ("pom".equals(project.getPackaging()) && artifact.getFile() == null) {
            artifact = artifact.setFile(project.getFile());
        }
        BomBuilderRequest request = DefaultBomBuilderRequest.newBuilder()
                .setArtifact(artifact)
                .setMainBillOfMaterials(mainBillOfMaterials)
                .setResolveDependencySboms(!completenessOnly)
                .get();
        return bomBuilder.build(effectiveRepoSession, request);
    }

    private void executeRules(
            BillOfMaterials bom, List<? extends EnforcerRule> enforcerRules, @Nullable VerificationReport report)
            throws MojoFailureException {
        PlexusConfiguration[] configurations = rules.getChildren();
        for (int i = 0; i < enforcerRules.size(); i++) {
            EnforcerRule rule = enforcerRules.get(i);
            if (report == null) {
                rule.execute(bom);
                continue;
            }

            report.startRule(configurations[i].getName());
            // Use the original entry point for third-party rules, including subclasses of built-in rules.
            if (REPORTING_RULES.contains(rule.getClass()) && rule instanceof ReportingRule reportingRule) {
                reportingRule.execute(bom, report::addFinding);
            } else {
                rule.execute(bom);
            }
            report.finishRule();
        }
    }

    private LocalRepositoryManager createLocalRepositoryManager() throws MojoExecutionException {
        try {
            LocalRepository repository = new LocalRepository(privateLocalRepoPath);
            return localRepositoryManagerFactory.newInstance(repoSession, repository);
        } catch (NoLocalRepositoryManagerException e) {
            throw new MojoExecutionException(e);
        }
    }

    // package-private for testing
    List<? extends EnforcerRule> createEnforcerRules() throws MojoExecutionException {
        ExpressionEvaluator evaluator = new PluginParameterExpressionEvaluator(session, mojoExecution);

        List<EnforcerRule> enforcerRules = new ArrayList<>();
        ClassRealm realm =
                mojoExecution.getMojoDescriptor().getPluginDescriptor().getClassRealm();
        container.setLookupRealm(realm);
        for (PlexusConfiguration ruleConfig : rules.getChildren()) {
            try {
                EnforcerRule rule = container.lookup(EnforcerRule.class, ruleConfig.getName());
                componentConfigurator.configureComponent(rule, ruleConfig, evaluator, realm);
                if (rule instanceof CompletenessRule completeness) {
                    completeness.setProject(project);
                }
                enforcerRules.add(rule);
            } catch (ComponentLookupException e) {
                throw new MojoExecutionException(
                        "Failed to instantiate SBOM Verifier rule `" + ruleConfig.getName() + "`", e);
            } catch (ComponentConfigurationException e) {
                throw new MojoExecutionException(
                        "Failed to configure SBOM Verifier rule `" + ruleConfig.getName() + "`", e);
            }
        }
        return enforcerRules;
    }

    void setWriteReport(boolean writeReport) {
        this.writeReport = writeReport;
    }

    public void setRequireSbom(boolean requireSbom) {
        this.requireSbom = requireSbom;
    }

    public void setUsePrivateLocalRepo(boolean usePrivateLocalRepo) {
        this.usePrivateLocalRepo = usePrivateLocalRepo;
    }

    public void setPrivateLocalRepoPath(Path privateLocalRepoPath) {
        this.privateLocalRepoPath = privateLocalRepoPath.toFile();
    }

    public void setRules(PlexusConfiguration rules) {
        this.rules = rules;
    }

    public void setRepoSession(RepositorySystemSession repoSession) {
        this.repoSession = repoSession;
    }

    public void addRule(PlexusConfiguration rule) {
        rules.addChild(rule);
    }

    /**
     * Replaces the local repository manager to prevent the usage of artifacts installed locally.
     */
    private static class CustomLocalRepositorySystemSession extends AbstractForwardingRepositorySystemSession {

        private final RepositorySystemSession session;
        private final LocalRepositoryManager localRepositoryManager;

        CustomLocalRepositorySystemSession(
                RepositorySystemSession session, LocalRepositoryManager localRepositoryManager) {
            this.session = session;
            this.localRepositoryManager = localRepositoryManager;
        }

        @Override
        protected RepositorySystemSession getSession() {
            return session;
        }

        @Override
        public String getChecksumPolicy() {
            return RepositoryPolicy.CHECKSUM_POLICY_FAIL;
        }

        @Override
        @SuppressFBWarnings(
                value = "EI_EXPOSE_REP",
                justification = "Maven Resolver requires the same repository manager throughout the session.")
        public LocalRepositoryManager getLocalRepositoryManager() {
            return localRepositoryManager;
        }
    }
}
