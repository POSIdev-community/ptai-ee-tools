package com.ptsecurity.appsec.ai.ee.utils.ci.integration.jobs;

import com.fasterxml.jackson.databind.JsonNode;
import com.ptsecurity.appsec.ai.ee.scan.result.ScanBrief;
import com.ptsecurity.appsec.ai.ee.scan.result.ScanBriefDetailed;
import com.ptsecurity.appsec.ai.ee.scan.sources.SourceSyntax;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.aictl.AictlClient;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.aictl.AictlException;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.aictl.AictlResult;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.aictl.AictlSourceUpload;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.aictl.LocalAictlEnvironment;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.domain.AdvancedSettings;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.operations.AstOperations;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.tasks.GenericAstTask;
import com.ptsecurity.misc.tools.exceptions.GenericException;
import com.ptsecurity.misc.tools.helpers.BaseJsonHelper;
import lombok.experimental.SuperBuilder;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.io.File;
import java.util.*;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.*;

class GenericAstJobProjectSettingsTest {
    private static final UUID PROJECT_ID = UUID.randomUUID();
    private static final UUID BRANCH_ID = UUID.randomUUID();
    private static final UUID SCAN_RESULT_ID = UUID.randomUUID();
    private static final String AUTO_LANGUAGES_SETTINGS = "{\"Version\":\"1.10\",\"ProgrammingLanguages\":[],"
            + "\"JavaSettings\":{\"DownloadDependencies\":false}}";

    private static final String EXPLICIT_LANGUAGES_SETTINGS = "{\"Version\":\"1.10\",\"ProgrammingLanguages\":[\"Java\"]}";

    @TempDir
    File temp;

    @ParameterizedTest
    @EnumSource(SourceSyntax.class)
    void busyBranchStopsBeforeSavingSettingsWhenRetryIsDisabled(final SourceSyntax syntax) {
        TestAstJob job = job(temp.getAbsolutePath(), false, AUTO_LANGUAGES_SETTINGS, syntax);
        AictlException busyBranch = busyBranch();
        RecordingAstTask task = task(job, busyBranch);

        assertSame(busyBranch, assertThrows(AictlException.class, () -> job.startSourcesScan(task)));
        assertEquals(Collections.singletonList("upload"), task.calls);
        assertNull(job.scanResultId);
    }

    @ParameterizedTest
    @EnumSource(SourceSyntax.class)
    void retriesUploadBeforeDetectingLanguagesAndSavingSettings(final SourceSyntax syntax) throws Exception {
        TestAstJob job = job(temp.getAbsolutePath(), true, AUTO_LANGUAGES_SETTINGS, syntax);
        RecordingAstTask task = task(job, busyBranch());

        job.startSourcesScan(task);

        assertEquals(Arrays.asList("upload", "upload", "detect-languages", "read-languages", "settings", "start"), task.calls);
        assertEquals(SCAN_RESULT_ID, job.scanResultId);
        JsonNode settings = BaseJsonHelper.createObjectMapper().readTree(task.savedSettings);
        assertEquals("Java", settings.path("ProgrammingLanguages").path(0).asText());
        assertEquals(1, settings.path("ProgrammingLanguages").size());
        JsonNode downloadDependencies = settings.path("JavaSettings").path("DownloadDependencies");
        assertTrue(downloadDependencies.isBoolean());
        assertFalse(downloadDependencies.booleanValue());
    }

    @ParameterizedTest
    @EnumSource(SourceSyntax.class)
    void keepsExplicitLanguagesAfterUploadingSources(final SourceSyntax syntax) {
        TestAstJob job = job(temp.getAbsolutePath(), false, EXPLICIT_LANGUAGES_SETTINGS, syntax);
        RecordingAstTask task = task(job, null);

        job.startSourcesScan(task);

        assertEquals(Arrays.asList("upload", "settings", "start"), task.calls);
        assertEquals(EXPLICIT_LANGUAGES_SETTINGS, task.savedSettings);
    }

    @Test
    void savesSettingsAndStartsScanUsingPreviouslyUploadedSources() {
        TestAstJob job = job(null, false, EXPLICIT_LANGUAGES_SETTINGS, SourceSyntax.ANT);
        RecordingAstTask task = task(job, null);

        job.startSourcesScan(task);

        assertEquals(Arrays.asList("settings", "start"), task.calls);
        assertEquals(SCAN_RESULT_ID, job.scanResultId);
    }

    @Test
    void usesSavedLanguagesWhenNoSourcesAreUploaded() throws Exception {
        TestAstJob job = job(null, false, AUTO_LANGUAGES_SETTINGS, SourceSyntax.ANT);
        RecordingAstTask task = task(job, null);

        job.startSourcesScan(task);

        assertEquals(Arrays.asList("read-languages", "settings", "start"), task.calls);
        JsonNode settings = BaseJsonHelper.createObjectMapper().readTree(task.savedSettings);
        assertEquals("Java", settings.path("ProgrammingLanguages").path(0).asText());
    }

    @ParameterizedTest
    @EnumSource(SourceSyntax.class)
    void stopsBeforeSavingSettingsWhenNoLanguagesAreDetected(final SourceSyntax syntax) {
        TestAstJob job = job(temp.getAbsolutePath(), false, AUTO_LANGUAGES_SETTINGS, syntax);
        RecordingAstTask task = task(job, null);
        task.projectLanguages = Collections.emptyList();

        GenericException error = assertThrows(GenericException.class, () -> job.startSourcesScan(task));

        assertTrue(error.getDetailedMessage().contains("Specify ProgrammingLanguages"));
        assertEquals(Arrays.asList("upload", "detect-languages", "read-languages"), task.calls);
        assertNull(job.scanResultId);
    }

    private static TestAstJob job(
            final String sourcesPath, final boolean retry, final String settings, final SourceSyntax syntax) {
        return TestAstJob.builder()
                .projectId(PROJECT_ID)
                .jsonSettings(settings)
                .retry(retry)
                .sourceSyntax(syntax)
                .astOps(new AstOperations() {
                    @Override
                    public String stageSources() {
                         assertEquals(SourceSyntax.ANT, syntax);
                        return sourcesPath;
                    }

                     @Override
                     public AictlSourceUpload sourceUpload() {
                         assertEquals(SourceSyntax.GITIGNORE, syntax);
                         return new AictlSourceUpload(sourcesPath, Collections.emptyList(), Collections.emptyList(),
                                 Collections.emptyList(), Collections.emptyList());
                     }

                    @Override
                    public void cleanupSources(final String path) { }

                    @Override
                    public String sbomFile(final String path) {
                        throw new UnsupportedOperationException();
                    }

                    @Override
                    public void scanStartedCallback(final UUID projectId, final UUID scanResultId) { }

                    @Override
                    public void scanCompleteCallback(
                            final ScanBrief scanBrief, final ScanBriefDetailed.Performance performance) { }
                })
                .build();
    }

    private RecordingAstTask task(final TestAstJob job, final AictlException firstUploadFailure) {
        AictlClient client = new AictlClient(
                new LocalAictlEnvironment(new File(temp, "cache"), new File(temp, "scratch")),
                job.getConnectionSettings(), AdvancedSettings.getDefault());
        return new RecordingAstTask(client, firstUploadFailure);
    }

    private static AictlException busyBranch() {
        AictlResult result = new AictlResult(2, "", "Bad request: 'SCAN_ALREADY_SCHEDULED'");
        return new AictlException("PT AI project sources upload failed", result.kind(),
                new IllegalStateException(result.errorMessage()));
    }

    @SuperBuilder
    private static class TestAstJob extends GenericAstJob {
        @Override
        protected void init() { }

        @Override
        protected void setupProject(final GenericAstTask task) { }

        @Override
        protected ScanStartRetry scanStartRetry() {
            AtomicLong clock = new AtomicLong();
            return new ScanStartRetry(retry, retryTime, RETRY_INTERVAL_SECONDS, this::info,
                    clock::get, seconds -> clock.addAndGet(TimeUnit.SECONDS.toMillis(seconds)));
        }
    }

    private static class RecordingAstTask extends GenericAstTask {
        private final List<String> calls = new ArrayList<>();
        private final AictlException firstUploadFailure;
        private int uploadAttempts;
        private List<String> projectLanguages = Collections.singletonList("Java");
        private String savedSettings;

        RecordingAstTask(final AictlClient client, final AictlException firstUploadFailure) {
            super(client);
            this.firstUploadFailure = firstUploadFailure;
        }

        @Override
        public UUID resolveBranch(final UUID projectId, final String branchName, final String sourcesPath) {
            return BRANCH_ID;
        }

        @Override
        public void upload(final UUID projectId, final UUID branchId, final String sourcesPath) {
            recordUpload();
        }

        @Override
        public void upload(final UUID projectId, final UUID branchId, final AictlSourceUpload sources) {
            recordUpload();
        }

        private void recordUpload() {
            calls.add("upload");
            uploadAttempts++;
            if (uploadAttempts == 1 && firstUploadFailure != null) {
                throw firstUploadFailure;
            }
        }

        @Override
        public void updateProjectLanguages(final UUID projectId) {
            calls.add("detect-languages");
        }

        @Override
        public List<String> getProjectLanguages(final UUID projectId) {
            calls.add("read-languages");
            return projectLanguages;
        }

        @Override
        public void setProjectSettings(final UUID projectId, final String jsonSettings) {
            calls.add("settings");
            savedSettings = jsonSettings;
        }

        @Override
        public UUID startScan(final UUID projectId, final UUID branchId, final boolean fullScanMode, final String scanLabel) {
            calls.add("start");
            return SCAN_RESULT_ID;
        }
    }
}
