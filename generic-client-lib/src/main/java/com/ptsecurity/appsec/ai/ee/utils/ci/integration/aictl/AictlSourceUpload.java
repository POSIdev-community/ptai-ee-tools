package com.ptsecurity.appsec.ai.ee.utils.ci.integration.aictl;

import com.ptsecurity.appsec.ai.ee.scan.sources.Transfer;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.utils.FileCollector;
import com.ptsecurity.misc.tools.exceptions.GenericException;
import lombok.Getter;
import lombok.NonNull;
import lombok.RequiredArgsConstructor;
import org.apache.commons.lang3.StringUtils;

import java.io.File;
import java.io.IOException;
import java.io.Serializable;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

@Getter
@RequiredArgsConstructor
public class AictlSourceUpload implements Serializable {
    private static final long serialVersionUID = 1L;
    private static final String PATTERN_FILE_PREFIX = "@file:";

    @NonNull
    private final String path;
    @NonNull
    private final List<String> includes;
    @NonNull
    private final List<String> excludes;
    @NonNull
    private final List<String> includeFiles;
    @NonNull
    private final List<String> excludeFiles;

    @NonNull
    public static Transfer firstTransfer(final List<? extends Transfer> transfers) {
        if (transfers == null || transfers.isEmpty()) {
            return Transfer.builder().useDefaultExcludes(Transfer.DEFAULT_USE_DEFAULT_EXCLUDES).build();
        }

        return transfers.get(0);
    }

    @NonNull
    public static AictlSourceUpload fromTransfer(
            @NonNull final File workspace,
            @NonNull final Transfer transfer) throws IOException {
        Pattern separator;
        try {
            separator = Pattern.compile(StringUtils.defaultIfBlank(
                    transfer.getPatternSeparator(), Transfer.DEFAULT_PATTERN_SEPARATOR));
        } catch (PatternSyntaxException e) {
            throw GenericException.raise("Invalid source pattern separator", e);
        }

        List<String> includes = new ArrayList<>();
        List<String> excludes = new ArrayList<>();
        List<String> includeFiles = new ArrayList<>();
        List<String> excludeFiles = new ArrayList<>();

        if (!Transfer.DEFAULT_INCLUDES.equals(StringUtils.trim(transfer.getIncludes()))) {
            addRules(workspace, transfer.getIncludes(), separator, includes, includeFiles);
        }

        addRules(workspace, transfer.getExcludes(), separator, excludes, excludeFiles);
        if (transfer.isUseDefaultExcludes()) {
            Collections.addAll(excludes, FileCollector.defaultExcludes());
        }

        return new AictlSourceUpload(workspace.getAbsolutePath(), includes, excludes, includeFiles, excludeFiles);
    }

    @NonNull
    private static String resolvePatternFile(@NonNull final File workspace, @NonNull final String path) throws IOException {
        if (StringUtils.isBlank(path)) {
            throw new IOException("Specify a path after " + PATTERN_FILE_PREFIX);
        }

        Path root = workspace.toPath().toRealPath();
        Path relativePath = Paths.get(path);
        Path candidate = root.resolve(relativePath).normalize();
        if (relativePath.isAbsolute() || !candidate.startsWith(root)) {
            throw new IOException("Patterns file must be inside the checkout directory: " + path);
        }

        Path file = candidate.toRealPath();
        if (!file.startsWith(root) || !Files.isRegularFile(file)) {
            throw new IOException("Patterns file must be a regular file inside the checkout directory: " + path);
        }

        return file.toString();
    }

    private static void addRules(
            @NonNull final File workspace,
            final String value,
            @NonNull final Pattern separator,
            @NonNull final List<String> patterns,
            @NonNull final List<String> files) throws IOException {
        if (StringUtils.isBlank(value)) {
            return;
        }

        for (String rule : separator.split(value)) {
            String reference = StringUtils.stripStart(rule, null);

            if (reference.startsWith(PATTERN_FILE_PREFIX)) {
                files.add(resolvePatternFile(workspace, reference.substring(PATTERN_FILE_PREFIX.length()).trim()));
            } else if (StringUtils.isNotBlank(rule)) {
                patterns.add(rule);
            }
        }
    }
}
