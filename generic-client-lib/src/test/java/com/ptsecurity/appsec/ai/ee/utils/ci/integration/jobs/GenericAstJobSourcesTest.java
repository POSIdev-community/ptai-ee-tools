package com.ptsecurity.appsec.ai.ee.utils.ci.integration.jobs;

import com.ptsecurity.appsec.ai.ee.scan.result.ScanBrief;
import com.ptsecurity.appsec.ai.ee.scan.result.ScanBriefDetailed;
import com.ptsecurity.appsec.ai.ee.scan.sources.SourceSyntax;
import com.ptsecurity.appsec.ai.ee.scan.sources.Transfer;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.aictl.*;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.domain.AdvancedSettings;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.domain.ConnectionSettings;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.domain.TokenCredentials;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.operations.AstOperations;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.tasks.GenericAstTask;
import com.ptsecurity.misc.tools.exceptions.GenericException;
import lombok.NonNull;
import lombok.experimental.SuperBuilder;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class GenericAstJobSourcesTest {
    private static final UUID PROJECT = UUID.randomUUID();
    private static final UUID BRANCH = UUID.randomUUID();

    @TempDir
    Path temp;

    @SuperBuilder
    private static class TestJob extends GenericAstJob {
        @Override
        protected void init() {
        }

        @Override
        protected void setupProject(@NonNull final GenericAstTask task) {
            projectId = PROJECT;
        }
    }

    private static class SourceOperations implements AstOperations {
        private final String staged;
        private final AictlSourceUpload direct;
        private final List<String> calls = new ArrayList<>();

        SourceOperations(final Path workspace) throws IOException {
            staged = workspace.resolve("staged").toString();
            Files.createFile(workspace.resolve("scan.include"));
            Files.createFile(workspace.resolve("scan.exclude"));
            Transfer transfer = Transfer.builder().includes("*.pl,lib/**,@file:scan.include")
                    .excludes("*.tmp,@file:scan.exclude").build();
            direct = AictlSourceUpload.fromTransfer(workspace.toFile(), transfer);
        }

        @Override
        public String stageSources() {
            calls.add("stage");
            return staged;
        }

        @Override
        public void cleanupSources(final String path) {
            assertEquals(staged, path);
            calls.add("cleanup");
        }

        @Override
        public @NonNull AictlSourceUpload sourceUpload() {
            calls.add("direct");
            return direct;
        }

        @Override
        public @NonNull String sbomFile(@NonNull final String path) {
            throw new AssertionError(path);
        }

        @Override
        public void scanStartedCallback(@NonNull final UUID projectId, @NonNull final UUID scanResultId) {
        }

        @Override
        public void scanCompleteCallback(@NonNull final ScanBrief scanBrief, @NonNull final ScanBriefDetailed.Performance performance) {
        }
    }

    private GenericAstTask task(final List<String> uploadArgs, final boolean uploadFails) {
        LocalAictlEnvironment environment = new LocalAictlEnvironment(
                temp.resolve("cache").toFile(),
                temp.resolve("scratch").toFile()) {
            @Override
            public @NonNull AictlResult execute(@NonNull final Command command) {
                List<String> args = command.getArgs();
                if (args.subList(0, 2).equals(Arrays.asList("update", "sources"))) {
                    uploadArgs.addAll(args);
                    return uploadFails ? new AictlResult(2, "", "Upload failed") : new AictlResult(0, "", "");
                }
                throw new AssertionError(command.masked());
            }
        };

        AictlClient client = new AictlClient(environment, ConnectionSettings.builder()
                .url("https://ptai.example.org")
                .credentials(TokenCredentials.builder().token("token").build())
                .build(), new AdvancedSettings());

        return new GenericAstTask(client) {
            @Override
            public @NonNull UUID resolveBranch(@NonNull final UUID projectId, final String branchName, final String sourcesPath) {
                return BRANCH;
            }

            @Override
            public @NonNull UUID startScan(@NonNull final UUID projectId, @NonNull final UUID branchId,
                    final boolean fullScanMode, final String scanLabel) {
                return UUID.randomUUID();
            }
        };
    }

    @Test
    @DisplayName("Gitignore mode uploads the checkout with aictl include and exclude rules")
    void directUpload() throws IOException {
        SourceOperations operations = new SourceOperations(temp);
        List<String> args = new ArrayList<>();
        TestJob job = TestJob.builder().astOps(operations).sourceSyntax(SourceSyntax.fromString("GITIGNORE")).build();

        job.startSourcesScan(task(args, false));

        assertEquals(Arrays.asList("direct"), operations.calls);
        assertEquals(temp.toString(), args.get(2));
        assertEquals(Arrays.asList("--include", "*.pl", "--include", "lib/**", "--include-from",
                        temp.resolve("scan.include").toRealPath().toString(), "-e", "*.tmp", "--exclude-from",
                        temp.resolve("scan.exclude").toRealPath().toString()),
                args.subList(args.indexOf("--include"), args.size()));
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    @DisplayName("The default mode stages sources and cleans up even if the upload fails")
    void legacyUpload(final boolean uploadFails) throws IOException {
        SourceOperations operations = new SourceOperations(temp);
        List<String> args = new ArrayList<>();
        TestJob job = TestJob.builder().astOps(operations).build();

        GenericAstTask task = task(args, uploadFails);
        if (uploadFails) {
            assertThrows(GenericException.class, () -> job.startSourcesScan(task));
        } else {
            job.startSourcesScan(task);
        }

        assertEquals(Arrays.asList("stage", "cleanup"), operations.calls);
        assertEquals(operations.staged, args.get(2));
        assertFalse(args.contains("--include"));
        assertFalse(args.contains("--include-from"));
        assertFalse(args.contains("--exclude-from"));
        assertFalse(args.contains("-e"));
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {" ", "ANT"})
    @DisplayName("Existing steps with an omitted or explicit Ant setting use legacy collection")
    void legacySourceSyntax(final String value) throws IOException {
        SourceOperations operations = new SourceOperations(temp);
        TestJob job = TestJob.builder().astOps(operations).sourceSyntax(SourceSyntax.fromString(value)).build();

        job.startSourcesScan(task(new ArrayList<>(), false));

        assertEquals(Arrays.asList("stage", "cleanup"), operations.calls);
    }
}
