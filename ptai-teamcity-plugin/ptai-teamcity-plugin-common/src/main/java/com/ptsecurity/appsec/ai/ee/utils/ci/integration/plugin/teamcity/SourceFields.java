package com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.teamcity;

import com.ptsecurity.appsec.ai.ee.scan.sources.Transfer;
import lombok.Getter;
import lombok.RequiredArgsConstructor;
import org.apache.commons.lang3.StringUtils;

import java.util.Map;

import static com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.teamcity.Constants.*;
import static com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.teamcity.Params.*;

@Getter
@RequiredArgsConstructor
public enum SourceFields {
    ANT(INCLUDES, EXCLUDES, PATTERN_SEPARATOR, USE_DEFAULT_EXCLUDES),
    GITIGNORE(PARAM("GitignoreIncludes"), PARAM("GitignoreExcludes"),
            PARAM("GitignorePatternSeparator"), PARAM("GitignoreUseDefaultExcludes"));

    private final String includes;
    private final String excludes;
    private final String patternSeparator;
    private final String useDefaultExcludes;

    public static SourceFields selected(String syntax) {
        return SOURCE_SYNTAX_GITIGNORE.equals(syntax) ? GITIGNORE : ANT;
    }

    // Keep the new keys out of the default runner properties so old runners and Kotlin DSL
    // configurations that only specify the original fields remain distinguishable.
    private static boolean hasGitignoreFields(Map<String, String> properties) {
        return properties.containsKey(GITIGNORE.includes) || properties.containsKey(GITIGNORE.excludes)
                || properties.containsKey(GITIGNORE.patternSeparator) || properties.containsKey(GITIGNORE.useDefaultExcludes);
    }

    public static SourceFields saved(Map<String, String> properties) {
        return hasGitignoreFields(properties) ? selected(properties.get(SOURCE_SYNTAX)) : ANT;
    }

    public static void prepareForEdit(Map<String, String> properties) {
        if (hasGitignoreFields(properties)) {
            // TeamCity can omit empty text fields and unchecked boxes on save.
            properties.putIfAbsent(GITIGNORE.includes, EMPTY);
            properties.putIfAbsent(GITIGNORE.excludes, EMPTY);
            properties.putIfAbsent(GITIGNORE.patternSeparator, EMPTY);
            properties.putIfAbsent(GITIGNORE.useDefaultExcludes, FALSE);
        } else if (SOURCE_SYNTAX_GITIGNORE.equals(properties.get(SOURCE_SYNTAX)) && properties.containsKey(INCLUDES)) {
            properties.put(GITIGNORE.includes, properties.get(INCLUDES));
            properties.put(GITIGNORE.excludes, properties.getOrDefault(EXCLUDES, EMPTY));
            properties.put(GITIGNORE.patternSeparator, properties.getOrDefault(PATTERN_SEPARATOR, Defaults.PATTERN_SEPARATOR));
            properties.put(GITIGNORE.useDefaultExcludes, properties.getOrDefault(USE_DEFAULT_EXCLUDES, FALSE));
        } else {
            properties.put(GITIGNORE.includes, Defaults.INCLUDES);
            properties.put(GITIGNORE.excludes, Defaults.EXCLUDES);
            properties.put(GITIGNORE.patternSeparator, Defaults.PATTERN_SEPARATOR);
            properties.put(GITIGNORE.useDefaultExcludes, Defaults.USE_DEFAULT_EXCLUDES);
        }
    }

    public static Transfer transfer(Map<String, String> properties) {
        SourceFields fields = saved(properties);
        Transfer transfer = new Transfer();
        if (StringUtils.isNotEmpty(properties.get(fields.includes)))
            transfer.setIncludes(properties.get(fields.includes));
        if (StringUtils.isNotEmpty(properties.get(fields.excludes)))
            transfer.setExcludes(properties.get(fields.excludes));
        if (StringUtils.isNotEmpty(properties.get(fields.patternSeparator)))
            transfer.setPatternSeparator(properties.get(fields.patternSeparator));
        transfer.setUseDefaultExcludes(TRUE.equalsIgnoreCase(properties.get(fields.useDefaultExcludes)));
        if (!SOURCE_SYNTAX_GITIGNORE.equals(properties.get(SOURCE_SYNTAX))) {
            if (StringUtils.isNotEmpty(properties.get(REMOVE_PREFIX)))
                transfer.setRemovePrefix(properties.get(REMOVE_PREFIX));
            transfer.setFlatten(TRUE.equalsIgnoreCase(properties.get(FLATTEN)));
        }
        return transfer;
    }
}
