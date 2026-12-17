package com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.teamcity;

import com.ptsecurity.appsec.ai.ee.scan.sources.Transfer;
import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.Map;

import static com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.teamcity.Constants.*;
import static com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.teamcity.Params.*;
import static com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.teamcity.SourceFields.GITIGNORE;
import static org.junit.jupiter.api.Assertions.*;

class SourceFieldsTest {
    @Test
    void keepsBothSyntaxesAcrossSaves() {
        Map<String, String> properties = new HashMap<>();
        properties.put(SOURCE_SYNTAX, SOURCE_SYNTAX_GITIGNORE);
        SourceFields.prepareForEdit(properties);
        properties.put(GITIGNORE.getIncludes(), "*.java");
        properties.put(GITIGNORE.getExcludes(), "generated/");
        properties.put(GITIGNORE.getPatternSeparator(), ";");
        properties.put(GITIGNORE.getUseDefaultExcludes(), FALSE);

        SourceFields.prepareForEdit(properties);
        properties.put(SOURCE_SYNTAX, SOURCE_SYNTAX_ANT);
        properties.put(INCLUDES, "src/**/*.xml");
        properties.put(EXCLUDES, "**/test/**");
        properties.put(PATTERN_SEPARATOR, ",");
        properties.put(USE_DEFAULT_EXCLUDES, TRUE);
        properties.put(REMOVE_PREFIX, "src");
        properties.put(FLATTEN, TRUE);

        // TeamCity omits unchecked checkboxes when saving the runner.
        properties.remove(GITIGNORE.getUseDefaultExcludes());
        SourceFields.prepareForEdit(properties);
        properties.put(SOURCE_SYNTAX, SOURCE_SYNTAX_GITIGNORE);
        Transfer gitignore = SourceFields.transfer(properties);
        assertEquals("*.java", gitignore.getIncludes());
        assertEquals("generated/", gitignore.getExcludes());
        assertEquals(";", gitignore.getPatternSeparator());
        assertFalse(gitignore.isUseDefaultExcludes());
        assertFalse(gitignore.isFlatten());
        assertEquals("", gitignore.getRemovePrefix());

        SourceFields.prepareForEdit(properties);
        properties.put(SOURCE_SYNTAX, SOURCE_SYNTAX_ANT);
        Transfer ant = SourceFields.transfer(properties);
        assertEquals("src/**/*.xml", ant.getIncludes());
        assertEquals("**/test/**", ant.getExcludes());
        assertEquals(",", ant.getPatternSeparator());
        assertTrue(ant.isUseDefaultExcludes());
        assertTrue(ant.isFlatten());
        assertEquals("src", ant.getRemovePrefix());
    }

    @Test
    void preservesAnIncompleteInactiveSetWhenTeamCityOmitsEmptyFields() {
        Map<String, String> properties = new HashMap<>();
        properties.put(SOURCE_SYNTAX, SOURCE_SYNTAX_ANT);
        properties.put(INCLUDES, "src/**");
        properties.put(GITIGNORE.getExcludes(), "*.tmp");

        SourceFields.prepareForEdit(properties);
        assertEquals("", properties.get(GITIGNORE.getIncludes()));
        assertEquals("*.tmp", properties.get(GITIGNORE.getExcludes()));
        assertEquals("", properties.get(GITIGNORE.getPatternSeparator()));
        assertEquals(FALSE, properties.get(GITIGNORE.getUseDefaultExcludes()));
    }

    @Test
    void readsLegacyGitignoreBeforeAndAfterEditingAnt() {
        Map<String, String> properties = new HashMap<>();
        properties.put(SOURCE_SYNTAX, SOURCE_SYNTAX_GITIGNORE);
        properties.put(INCLUDES, "*.pl");
        properties.put(EXCLUDES, "*.tmp");
        properties.put(PATTERN_SEPARATOR, ";");
        properties.put(USE_DEFAULT_EXCLUDES, TRUE);
        assertEquals("*.pl", SourceFields.transfer(properties).getIncludes());

        SourceFields.prepareForEdit(properties);
        properties.put(SOURCE_SYNTAX, SOURCE_SYNTAX_ANT);
        properties.put(INCLUDES, "src/**");
        SourceFields.prepareForEdit(properties);
        properties.put(SOURCE_SYNTAX, SOURCE_SYNTAX_GITIGNORE);
        Transfer transfer = SourceFields.transfer(properties);
        assertEquals("*.pl", transfer.getIncludes());
        assertEquals("*.tmp", transfer.getExcludes());
        assertEquals(";", transfer.getPatternSeparator());
        assertTrue(transfer.isUseDefaultExcludes());
    }

    @Test
    void initializesGitignoreDefaultsForLegacyAnt() {
        Map<String, String> properties = new HashMap<>();
        properties.put(INCLUDES, "src/**");
        SourceFields.prepareForEdit(properties);
        assertEquals("src/**", SourceFields.transfer(properties).getIncludes());
        properties.put(SOURCE_SYNTAX, SOURCE_SYNTAX_GITIGNORE);
        assertEquals(Defaults.INCLUDES, SourceFields.transfer(properties).getIncludes());
        assertTrue(SourceFields.transfer(properties).isUseDefaultExcludes());
    }
}
