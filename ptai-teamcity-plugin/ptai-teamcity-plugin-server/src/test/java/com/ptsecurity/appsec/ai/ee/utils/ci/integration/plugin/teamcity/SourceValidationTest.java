package com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.teamcity;

import com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.teamcity.service.AstSettingsService;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.teamcity.service.PropertiesBean;
import org.junit.jupiter.api.Test;

import static com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.teamcity.Constants.SOURCE_SYNTAX_ANT;
import static com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.teamcity.Constants.SOURCE_SYNTAX_GITIGNORE;
import static com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.teamcity.Params.*;
import static com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.teamcity.SourceFields.GITIGNORE;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SourceValidationTest {
    @Test
    void validatesOnlyVisiblePatternsAndReportsErrorsOnTheirFields() {
        PropertiesBean bean = new PropertiesBean();
        bean.setProperty(INCLUDES, "src/**");
        bean.setProperty(PATTERN_SEPARATOR, ",");
        bean.setProperty(GITIGNORE.getIncludes(), "");
        bean.setProperty(GITIGNORE.getPatternSeparator(), "[");

        bean.setProperty(SOURCE_SYNTAX, SOURCE_SYNTAX_ANT);
        assertTrue(validate(bean).isSuccess());

        bean.setProperty(SOURCE_SYNTAX, SOURCE_SYNTAX_GITIGNORE);
        AstSettingsService.VerificationResults errors = validate(bean);
        assertEquals(2, errors.size());
        assertTrue(errors.stream().anyMatch(e -> GITIGNORE.getIncludes().equals(e.getLeft())));
        assertTrue(errors.stream().anyMatch(e -> GITIGNORE.getPatternSeparator().equals(e.getLeft())));

        bean.setProperty(GITIGNORE.getIncludes(), "*.pl");
        bean.setProperty(GITIGNORE.getPatternSeparator(), ";");
        bean.setProperty(PATTERN_SEPARATOR, "[");
        assertTrue(validate(bean).isSuccess());
    }

    private AstSettingsService.VerificationResults validate(PropertiesBean bean) {
        return AstSettingsService.checkAstSettings(bean, new AstSettingsService.VerificationResults(), true);
    }
}
