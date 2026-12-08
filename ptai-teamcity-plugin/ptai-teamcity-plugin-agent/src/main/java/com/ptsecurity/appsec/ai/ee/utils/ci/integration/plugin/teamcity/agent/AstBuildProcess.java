package com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.teamcity.agent;

import com.ptsecurity.appsec.ai.ee.scan.reports.Reports;
import com.ptsecurity.appsec.ai.ee.scan.reports.Reports.RawData;
import com.ptsecurity.appsec.ai.ee.scan.sources.SourceSyntax;
import com.ptsecurity.appsec.ai.ee.scan.sources.Transfer;
import com.ptsecurity.appsec.ai.ee.scan.sources.Transfers;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.Resources;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.domain.ConnectionSettings;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.domain.TokenCredentials;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.jobs.AbstractJob;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.jobs.GenericAstJob;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.jobs.ScanStartRetry;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.jobs.subjobs.export.RawJson;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.jobs.subjobs.export.Report;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.jobs.subjobs.export.Sarif;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.jobs.subjobs.state.FailIfAstFailed;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.jobs.subjobs.state.FailIfAstUnstable;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.teamcity.Params;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.teamcity.ReportsHelper;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.utils.ServerUrlAllowlist;
import com.ptsecurity.misc.tools.helpers.BaseJsonHelper;
import jetbrains.buildServer.RunBuildException;
import jetbrains.buildServer.agent.AgentRunningBuild;
import jetbrains.buildServer.agent.BuildFinishedStatus;
import jetbrains.buildServer.agent.BuildProcess;
import jetbrains.buildServer.agent.BuildRunnerContext;
import jetbrains.buildServer.agent.artifacts.ArtifactsWatcher;
import lombok.NonNull;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.lang3.StringUtils;

import java.util.Map;
import java.util.concurrent.*;

import static com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.teamcity.Constants.*;

@Slf4j
@RequiredArgsConstructor
public class AstBuildProcess implements BuildProcess, Callable<BuildFinishedStatus> {

    private Future<BuildFinishedStatus> future;

    /**
     * Build runner context used to get job parameters
     * using getRunnerParameters call
     */
    private final BuildRunnerContext buildRunnerContext;
    /**
     * Used to get globally defined settings like PT AI
     * server connection info and for logging
     */
    private final AgentRunningBuild agentRunningBuild;
    /**
     * Artifacts watcher used to mark report files as a
     * build artifacts to be stored on CI server
     */
    private final ArtifactsWatcher artifactsWatcher;

    private TeamcityAstJob job = null;

    @Override
    public BuildFinishedStatus call() {
        AbstractJob.JobExecutionResult status = ast();
        if (AbstractJob.JobExecutionResult.INTERRUPTED.equals(status))
            return BuildFinishedStatus.INTERRUPTED;
        else if (AbstractJob.JobExecutionResult.SUCCESS.equals(status))
            return BuildFinishedStatus.FINISHED_SUCCESS;
        else
            return BuildFinishedStatus.FINISHED_FAILED;
    }

    private AbstractJob.JobExecutionResult ast() {
        Map<String, String> params = buildRunnerContext.getRunnerParameters();
        String serverUrl = params.get(Params.URL);
        if (!ServerUrlAllowlist.isValid(serverUrl)) {
            agentRunningBuild.getBuildLogger().error(Resources.i18n_ast_settings_server_url_message_not_allowed());
            return AbstractJob.JobExecutionResult.FAILED;
        }

        boolean sbomScan = SCAN_TYPE_SBOM.equals(params.get(Params.SCAN_TYPE));
        boolean selectedScanSettingsUi = !sbomScan && AST_SETTINGS_UI.equals(params.get(Params.AST_SETTINGS));
        String projectName = null;
        String settings = null;
        String policy = null;
        String sbomPath = null;
        if (sbomScan) {
            projectName = params.get(Params.SBOM_PROJECT_NAME);
            sbomPath = params.get(Params.SBOM_PATH);
            policy = params.get(Params.SBOM_JSON_POLICY);
        } else if (!selectedScanSettingsUi) {
            settings = BaseJsonHelper.minimize(params.get(Params.JSON_SETTINGS));
            policy = params.get(Params.JSON_POLICY);
        } else
            projectName = params.get(Params.PROJECT_NAME);

        boolean async = AST_MODE_ASYNC.equals(params.get(Params.AST_MODE));
        boolean failIfFailed = false;
        boolean failIfUnstable = false;
        Reports reports = null;
        if (!async) {
            failIfFailed = TRUE.equals(params.get(Params.FAIL_IF_FAILED));
            failIfUnstable = TRUE.equals(params.get(Params.FAIL_IF_UNSTABLE));
            reports = ReportsHelper.convert(params);
        }

        Transfer transfer = new Transfer();
        if (StringUtils.isNotEmpty(params.get(Params.INCLUDES)))
            transfer.setIncludes(params.get(Params.INCLUDES));
        if (StringUtils.isNotEmpty(params.get(Params.EXCLUDES)))
            transfer.setExcludes(params.get(Params.EXCLUDES));
        if (StringUtils.isNotEmpty(params.get(Params.PATTERN_SEPARATOR)))
            transfer.setPatternSeparator(params.get(Params.PATTERN_SEPARATOR));
        if (StringUtils.isNotEmpty(params.get(Params.REMOVE_PREFIX)))
            transfer.setRemovePrefix(params.get(Params.REMOVE_PREFIX));
        transfer.setFlatten(TRUE.equalsIgnoreCase(params.get(Params.FLATTEN)));
        transfer.setUseDefaultExcludes(TRUE.equalsIgnoreCase(params.get(Params.USE_DEFAULT_EXCLUDES)));
        Transfers transfers = new Transfers().addTransfer(transfer);

        String branchName = sbomScan ? null : getBranchName(params);
        String scanLabel =  params.get(Params.SCAN_LABEL);

        job = TeamcityAstJob.builder()
                .agent(agentRunningBuild)
                .artifactsWatcher(artifactsWatcher)
                .runnerId(buildRunnerContext.getId())
                .runnerName(buildRunnerContext.getName())
                .projectName(sbomScan || selectedScanSettingsUi ? projectName : null)
                .sbomScan(sbomScan)
                .sbomPath(sbomPath)
                .branchName(branchName)
                .scanLabel(scanLabel)
                .jsonSettings(sbomScan || selectedScanSettingsUi ? null : settings)
                .jsonPolicy(selectedScanSettingsUi ? null : policy)
                .connectionSettings(ConnectionSettings.builder()
                        .url(serverUrl)
                        .insecure(TRUE.equals(params.get(Params.INSECURE)))
                        .credentials(TokenCredentials.builder().token(params.get(Params.TOKEN)).build())
                        .caCertsPem(params.get(Params.CERTIFICATES))
                        .build())
                .fullScanMode(TRUE.equals(params.get(Params.FULL_SCAN_MODE)))
                .retry(TRUE.equals(params.get(Params.RETRY)))
                .retryTime(getRetryTime(params))
                .verbose(TRUE.equals(params.get(Params.VERBOSE)))
                .transfers(transfers)
                .sourceSyntax(SourceSyntax.fromString(params.get(Params.SOURCE_SYNTAX)))
                .async(async)
                .build();
        if (null != reports) {
            for (Reports.Report report : reports.getReport())
                Report.builder().owner(job).report(report).build().attach(job);
            for (RawData rawData : reports.getRaw())
                RawJson.builder().owner(job).rawData(rawData).build().attach(job);
            for (Reports.Sarif sarif : reports.getSarif())
                Sarif.builder().owner(job).sarif(sarif).build().attach(job);
        }
        if (failIfFailed) new FailIfAstFailed().attach(job);
        if (failIfUnstable) new FailIfAstUnstable().attach(job);

        return job.execute();
    }

    @Override
    public void start() throws RunBuildException {
        try {
            future = Executors.newSingleThreadExecutor().submit(this);
        } catch (final RejectedExecutionException e) {
            throw new RunBuildException(e);
        }
    }

    @Override
    public boolean isInterrupted() {
        return future.isCancelled() && isFinished();
    }

    @Override
    public boolean isFinished() {
        return future.isDone();
    }

    @Override
    public void interrupt() {
        if (null != job)
            job.stop();
        future.cancel(true);
    }

    @NonNull
    @Override
    public BuildFinishedStatus waitFor() throws RunBuildException {
        try {
            return future.get();
        } catch (final InterruptedException | ExecutionException e) {
            throw new RunBuildException(e);
        } catch (final CancellationException e) {
            return BuildFinishedStatus.INTERRUPTED;
        }
    }

    private String getBranchName(Map<String, String> params ) {
        boolean selectedCustomBranchSettings = BRANCH_SETTINGS_CUSTOM.equals(params.get(Params.BRANCH_SETTINGS));

        if (selectedCustomBranchSettings) {
            return params.get(Params.BRANCH_SETTINGS_CUSTOM_BRANCH_NAME);
        }

        return agentRunningBuild.getSharedConfigParameters().get("teamcity.build.branch");
    }

    private int getRetryTime(Map<String, String> params) {
        String value = params.get(Params.RETRY_TIME);
        if (StringUtils.isBlank(value)) {
            return GenericAstJob.DEFAULT_RETRY_TIME_SECONDS;
        }

        Integer retryTime = ScanStartRetry.parseRetryTime(value);
        return retryTime == null ? -1 : retryTime;
    }
}
