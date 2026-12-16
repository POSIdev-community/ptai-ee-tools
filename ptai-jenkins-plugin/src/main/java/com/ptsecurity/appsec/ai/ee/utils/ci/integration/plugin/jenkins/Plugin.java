package com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.jenkins;

import com.ptsecurity.appsec.ai.ee.scan.errors.SettingsMustBeSetUpException;
import com.ptsecurity.appsec.ai.ee.scan.sources.SourceSyntax;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.AbstractTool;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.Resources;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.aictl.AictlAiproj;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.domain.AdvancedSettings;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.domain.ConnectionSettings;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.domain.TokenCredentials;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.exceptions.PTAIClientTokenIsEmptyException;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.jobs.AbstractJob;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.jobs.GenericAstJob;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.jenkins.aictl.ControllerEnvironment;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.jenkins.branchsettings.BranchSettings;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.jenkins.branchsettings.CustomNameBranchSettings;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.jenkins.credentials.Credentials;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.jenkins.credentials.CredentialsImpl;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.jenkins.descriptor.PluginDescriptor;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.jenkins.globalconfig.Config;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.jenkins.localconfig.ConfigBase;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.jenkins.localconfig.ConfigCustom;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.jenkins.localconfig.ConfigGlobal;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.jenkins.scanlabelsettings.ScanLabelSettings;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.jenkins.scansettings.ScanSettingsManual;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.jenkins.scansettings.ScanSettingsUi;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.jenkins.serversettings.ServerSettings;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.jenkins.utils.BuildEnv;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.jenkins.utils.BuildInfo;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.jenkins.workmode.WorkMode;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.jenkins.workmode.WorkModeAsync;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.jenkins.workmode.WorkModeSync;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.jenkins.workmode.subjobs.Base;
import com.ptsecurity.misc.tools.exceptions.GenericException;
import com.ptsecurity.misc.tools.helpers.BaseJsonHelper;
import hudson.AbortException;
import hudson.FilePath;
import hudson.Launcher;
import hudson.Util;
import hudson.model.*;
import hudson.tasks.Builder;
import hudson.util.FormValidation;
import jenkins.model.Jenkins;
import jenkins.tasks.SimpleBuildStep;
import lombok.Getter;
import lombok.NonNull;
import lombok.ToString;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.lang3.StringUtils;
import org.kohsuke.stapler.DataBoundConstructor;
import org.kohsuke.stapler.DataBoundSetter;

import javax.annotation.Nonnull;
import java.io.IOException;
import java.util.*;

import static com.ptsecurity.appsec.ai.ee.utils.ci.integration.Resources.i18n_ast_settings_type_manual_json_settings_message_empty;

@Slf4j
@ToString
public class Plugin extends Builder implements SimpleBuildStep {
    private static final String CONSOLE_PREFIX = AbstractTool.DEFAULT_LOG_PREFIX;

    @Getter
    private final ConfigBase config;

    @Getter
    private final com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.jenkins.scansettings.ScanSettings scanSettings;

    @Getter
    private final BranchSettings branchSettings;

    @Getter
    private final ScanLabelSettings scanLabelSettings;

    @Getter
    private final WorkMode workMode;

    @Getter
    private final String advancedSettings;

    @Getter
    private final boolean verbose;

    @Getter
    private final boolean fullScanMode;

    @Getter
    private boolean retry;

    private String sourceSyntax;

    @Getter
    private int retryTime = GenericAstJob.DEFAULT_RETRY_TIME_SECONDS;

    @DataBoundSetter
    public void setRetry(final boolean retry) {
        this.retry = retry;
    }

    @DataBoundSetter
    public void setRetryTime(final int retryTime) {
        this.retryTime = retryTime;
    }

    public String getSourceSyntax() {
        return SourceSyntax.fromString(sourceSyntax).name();
    }

    @DataBoundSetter
    public void setSourceSyntax(final String sourceSyntax) {
        this.sourceSyntax = sourceSyntax;
    }

    @Getter
    private ArrayList<Transfer> transfers;

    public final void setTransfers(final ArrayList<Transfer> transfers) {
        if (transfers == null)
            this.transfers = new ArrayList<>();
        else
            this.transfers = transfers;
    }

    private Transfer gitignoreTransfer;

    @DataBoundSetter
    public void setGitignoreTransfer(final Transfer gitignoreTransfer) {
        this.gitignoreTransfer = gitignoreTransfer;
    }

    public Transfer getGitignoreTransfer() {
        if (gitignoreTransfer == null && SourceSyntax.fromString(sourceSyntax) == SourceSyntax.GITIGNORE
                && transfers != null && !transfers.isEmpty()) {
            Transfer first = transfers.get(0);
            return new Transfer(first.getIncludes(), first.getExcludes(), Transfer.DEFAULT_REMOVE_PREFIX,
                    Transfer.DEFAULT_FLATTEN, first.isUseDefaultExcludes(), first.getPatternSeparator());
        }

        return gitignoreTransfer != null ? gitignoreTransfer : new Transfer();
    }

    List<Transfer> activeTransfers() {
        if (SourceSyntax.fromString(sourceSyntax) == SourceSyntax.GITIGNORE) {
            return Collections.singletonList(getGitignoreTransfer());
        }
        return transfers;
    }

    public static final String SCAN_TYPE_STANDARD = "STANDARD";
    public static final String SCAN_TYPE_SBOM = "SBOM";

    private String scanType;

    @Getter
    private String sbomProjectName;

    @Getter
    private String sbomPath;

    @Getter
    private String sbomJsonPolicy;

    @NonNull
    public String getScanType() {
        return SCAN_TYPE_SBOM.equals(scanType) ? SCAN_TYPE_SBOM : SCAN_TYPE_STANDARD;
    }

    @DataBoundSetter
    public void setScanType(final String scanType) {
        this.scanType = scanType;
    }

    public boolean isSbomScan() {
        return SCAN_TYPE_SBOM.equals(getScanType());
    }

    @DataBoundSetter
    public void setSbomProjectName(final String sbomProjectName) {
        this.sbomProjectName = sbomProjectName;
    }

    @DataBoundSetter
    public void setSbomPath(final String sbomPath) {
        this.sbomPath = sbomPath;
    }

    @DataBoundSetter
    public void setSbomJsonPolicy(final String sbomJsonPolicy) {
        this.sbomJsonPolicy = sbomJsonPolicy;
    }

    @DataBoundConstructor
    public Plugin(final com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.jenkins.scansettings.ScanSettings scanSettings,
                  final ConfigBase config,
                  BranchSettings branchSettings,
                  ScanLabelSettings scanLabelSettings,
                  final WorkMode workMode,
                  final String advancedSettings,
                  final boolean verbose,
                  final boolean fullScanMode,
                  final ArrayList<Transfer> transfers) {
        this.scanSettings = scanSettings;
        this.config = config;
        this.branchSettings = branchSettings;
        this.scanLabelSettings = scanLabelSettings;
        this.workMode = workMode;
        this.advancedSettings = advancedSettings;
        this.verbose = verbose;
        this.fullScanMode = fullScanMode;
        this.transfers = transfers;
    }

    private TreeMap<String, String> getEnvironmentVariables(final Run<?, ?> build, final TaskListener listener) {
        try {
            final TreeMap<String, String> env = build.getEnvironment(listener);
            if (build instanceof AbstractBuild<?,?>) {
                AbstractBuild<?, ?> abstractBuild = (AbstractBuild<?, ?>) build;
                env.putAll(abstractBuild.getBuildVariables());
            }
            return env;
        } catch (Exception e) {
            throw new RuntimeException(Resources.i18n_ast_result_status_failed_environment_label(), e);
        }
    }

    @Override
    public void perform(@Nonnull Run<?, ?> build, @Nonnull FilePath workspace, @Nonnull Launcher launcher, @Nonnull TaskListener listener) throws IOException, InterruptedException {
        final BuildEnv currentBuildEnv = new BuildEnv(getEnvironmentVariables(build, listener), workspace, build.getTimestamp());
        final BuildInfo buildInfo = new BuildInfo(currentBuildEnv, null);
        buildInfo.setEffectiveEnvironmentInBuildInfo();

        PluginDescriptor descriptor = this.getDescriptor();

        FormValidation check;
        // Get all descriptors that may be used by plugin:
        // "UI-defined" scan settings descriptor
        ScanSettingsUi.Descriptor scanSettingsUiDescriptor = Jenkins.get().getDescriptorByType(ScanSettingsUi.Descriptor.class);
        // "PT AI EE server connection settings are defined globally" descriptor
        ConfigGlobal.Descriptor configGlobalDescriptor = Jenkins.get().getDescriptorByType(ConfigGlobal.Descriptor.class);
        // "PT AI EE server connection settings are defined locally" descriptor
        ConfigCustom.Descriptor configCustomDescriptor = Jenkins.get().getDescriptorByType(ConfigCustom.Descriptor.class);

        boolean sbomScan = isSbomScan();
        boolean selectedScanSettingsUi = !sbomScan && scanSettings instanceof ScanSettingsUi;
        String jsonSettings = null;
        String jsonPolicy = null;
        String sbomPath = null;

        String projectName;
        if (sbomScan) {
            projectName = Util.replaceMacro(sbomProjectName, buildInfo.getEnvVars());
            log.trace("SBOM project name after macro replacement is {}", projectName);
            check = descriptor.doCheckSbomProjectName(projectName);
            if (check.kind == FormValidation.Kind.ERROR) {
                throw new AbortException(check.getMessage());
            }

            sbomPath = Util.replaceMacro(getSbomPath(), buildInfo.getEnvVars());
            log.trace("SBOM file path after macro replacement is {}", sbomPath);
            check = descriptor.doCheckSbomPath(sbomPath);
            if (check.kind == FormValidation.Kind.ERROR) {
                throw new AbortException(check.getMessage());
            }

            jsonPolicy = sbomJsonPolicy;
        } else if (selectedScanSettingsUi) {
            projectName = ((ScanSettingsUi) scanSettings).getProjectName();
            log.trace("UI-defined project name before macro replacement is {}", projectName);
            projectName = Util.replaceMacro(projectName, buildInfo.getEnvVars());
            log.trace("UI-defined project name after macro replacement is {}", projectName);
        } else {
            if (scanSettings instanceof ScanSettingsManual) {
                jsonSettings = ((ScanSettingsManual) scanSettings).getJsonSettings();
                jsonPolicy = ((ScanSettingsManual) scanSettings).getJsonPolicy();
            }

            if (StringUtils.isBlank(jsonSettings)) {
                throw new SettingsMustBeSetUpException(i18n_ast_settings_type_manual_json_settings_message_empty());
            }

            log.trace("JSON-defined project settings before macro replacement is {}", jsonSettings);
            jsonSettings = BaseJsonHelper.replaceMacro(jsonSettings, (s -> Util.replaceMacro(s, buildInfo.getEnvVars())));
            log.trace("JSON-defined project settings after macro replacement is {}", jsonSettings);

            AictlAiproj.Result aiproj = AictlAiproj.check(ControllerEnvironment.get(), jsonSettings);
            if (!aiproj.isValid()) {
                throw new AbortException(String.join("\n", aiproj.getErrors()));
            }
            projectName = aiproj.getProjectName();
        }

        ServerSettings serverSettings;
        String configName = null;

        if (config instanceof ConfigGlobal) {
            // Settings are defined globally, job just refers them using configName
            configName = ((ConfigGlobal) config).getConfigName();
            Config base = descriptor.getConfig(configName);
            if (base == null) {
                throw new AbortException(Resources.i18n_ast_settings_config_global_name_message_empty());
            }
            serverSettings = base.getServerSettings();
        } else {
            serverSettings = ((ConfigCustom) config).getServerSettings();
        }

        String serverUrl = serverSettings.getServerUrl();
        if (!descriptor.isServerUrlAllowed(serverUrl)) {
            throw new AbortException(Resources.i18n_ast_settings_server_url_message_not_allowed());
        }

        String credentialsId = serverSettings.getServerCredentialsId();
        Credentials credentials = CredentialsImpl.getCredentialsById(build, credentialsId);

        AdvancedSettings advancedSettings = new AdvancedSettings();
        advancedSettings.apply(descriptor.getAdvancedSettings());
        advancedSettings.apply(this.advancedSettings);

        String branchName = sbomScan ? null : getBranchName(buildInfo, projectName);
        String scanLabel = scanLabelSettings.getScanLabel();

        check = descriptor.doTestProjectFields(
                sbomScan ? null : scanSettings, config,
                jsonSettings,
                projectName,
                serverUrl, credentialsId, configName,
                sbomScan ? null : branchSettings,
                branchName,
                scanLabel);
        if (FormValidation.Kind.ERROR == check.kind)
            throw new AbortException(check.getMessage());

        String ptAiToken = Optional.ofNullable(credentials.getToken())
                .orElseThrow(() -> new PTAIClientTokenIsEmptyException(
                        Resources.i18n_ast_settings_server_token_message_empty()))
                .getPlainText();


        JenkinsAstJob job = JenkinsAstJob.builder()
                .projectName(sbomScan || selectedScanSettingsUi ? projectName : null)
                .sbomScan(sbomScan)
                .sbomPath(sbomPath)
                .branchName(branchName)
                .scanLabel(scanLabel)
                .console(listener.getLogger())
                .verbose(verbose)
                .prefix(CONSOLE_PREFIX)
                .connectionSettings(ConnectionSettings.builder()
                        .url(serverUrl)
                        .credentials(TokenCredentials.builder().token(ptAiToken).build())
                        .caCertsPem(credentials.getServerCaCertificates())
                        .insecure(descriptor.isServerInsecure())
                        .build())
                .async(workMode instanceof WorkModeAsync)
                .plugin(this)
                .run(build)
                .workspace(workspace)
                .launcher(launcher)
                .listener(listener)
                .buildInfo(buildInfo)
                .transfers(activeTransfers())
                .sourceSyntax(SourceSyntax.fromString(sourceSyntax))
                .fullScanMode(fullScanMode)
                .retry(retry)
                .retryTime(retryTime)
                .jsonSettings(jsonSettings)
                .jsonPolicy(jsonPolicy)
                .advancedSettings(advancedSettings)
                .build();
        if (workMode instanceof WorkModeSync) {
            WorkModeSync workModeSync = (WorkModeSync) workMode;
            if (null != workModeSync.getSubJobs())
                for (Base step : workModeSync.getSubJobs())
                    step.apply(job);
        }

        job.fine("JenkinsAstJob created: %s", job.toString());

        job.execute();
    }

    public void setBuildResult(@NonNull final Run<?, ?> build, @NonNull final AbstractJob.JobExecutionResult jobResult, @NonNull final GenericException e) {
        if (null == e.getCause())
            build.setResult(Result.FAILURE);
        if (e.getCause() instanceof InterruptedException)
            build.setResult(Result.ABORTED);
        else
            build.setResult(Result.FAILURE);
    }

    @NonNull
    public static String getPluginUrl() {
        return "/plugin/" + Objects.requireNonNull(Jenkins.get().getPluginManager().getPlugin("ptai-jenkins-plugin")).getShortName();
    }

    @Override
    public PluginDescriptor getDescriptor() {
        return Jenkins.get().getDescriptorByType(PluginDescriptor.class);
    }

    protected List<Action> projectActions;

    @Override
    @NonNull
    public Collection<? extends Action> getProjectActions(AbstractProject<?, ?> project) {
        if (null == projectActions) {
            projectActions = new ArrayList<>();
        }
        return projectActions;
    }

    private String getBranchName(BuildInfo buildInfo, String projectName) {
        boolean selectedCustomBranchName = branchSettings instanceof CustomNameBranchSettings;

        if (selectedCustomBranchName) {
            String branchName = ((CustomNameBranchSettings) branchSettings).getBranchName();
            log.trace("Custom branch name before macro replacement is {}", branchName);
            branchName = Util.replaceMacro(branchName, buildInfo.getEnvVars());
            log.trace("Custom branch name after macro replacement is {}", branchName);
            return branchName;
        }

        log.trace("Getting git branch name from environment");

        Map<String, String> envVars = buildInfo.getEnvVars();

        String branchName = envVars.get("GIT_LOCAL_BRANCH");

        if (StringUtils.isEmpty(branchName)) {
            branchName = envVars.get("GIT_BRANCH");

            if (branchName != null && branchName.startsWith("origin/")) {
                branchName = branchName.substring(7);
            }
        }

        if (StringUtils.isEmpty(branchName)) {
            throw new RuntimeException("Git branch name from environment is empty");
        } else {
            log.trace("Git branch name from environment is {}", branchName);
        }

        return branchName;
    }
}
