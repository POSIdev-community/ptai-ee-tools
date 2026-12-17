package com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.teamcity.service;

import com.ptsecurity.appsec.ai.ee.ServerCheckResult;
import com.ptsecurity.appsec.ai.ee.helpers.json.JsonPolicyHelper;
import com.ptsecurity.appsec.ai.ee.scan.settings.Policy;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.Resources;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.aictl.AictlAiproj;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.aictl.AictlClient;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.aictl.Factory;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.domain.ConnectionSettings;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.domain.TokenCredentials;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.jobs.ScanStartRetry;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.teamcity.SourceFields;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.teamcity.admin.AstAdminSettings;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.teamcity.aictl.ServerEnvironment;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.tasks.CheckServerTask;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.tasks.ProjectTask;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.utils.*;
import com.ptsecurity.misc.tools.exceptions.GenericException;
import com.ptsecurity.misc.tools.helpers.CallHelper;
import com.ptsecurity.misc.tools.helpers.CertificateHelper;
import jetbrains.buildServer.controllers.ActionErrors;
import jetbrains.buildServer.controllers.BasePropertiesBean;
import lombok.Getter;
import lombok.NonNull;
import lombok.Setter;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.lang3.tuple.Pair;

import javax.servlet.http.HttpServletRequest;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;
import java.util.UUID;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

import static com.ptsecurity.appsec.ai.ee.ServerCheckResult.State.ERROR;
import static com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.teamcity.Constants.*;
import static com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.teamcity.Messages.*;
import static com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.teamcity.Params.*;
import static jetbrains.buildServer.util.StringUtil.emptyIfNull;

/**
 * Class provides three groups of functions: parseXxxSettings - parses HTTP
 * request and creates bean with request field data,
 * validateXxxSettings - verifies syntax of fields in property bean and
 * checkXxxSettings - checks if field values are valid i.e. PT AI server
 * API may be called with these settings
 */
@Slf4j
public class AstSettingsService {

    @Getter
    @Setter
    public static class VerificationResults extends ArrayList<Pair<String, String>> {
        protected String result = SUCCESS;

        public void add(@NonNull final GenericException e) {
            add(Pair.of(null, e.getDetailedMessage()));
            failure();
        }

        public void add(@NonNull final String details) {
            add(Pair.of(null, details));
        }

        public void add(@NonNull final String id, @NonNull final String error) {
            add(Pair.of(id, error));
            failure();
        }

        public void failure() {
            result = FAILURE;
        }

        public boolean isSuccess() {
            return SUCCESS.equals(result);
        }

        public boolean isFailure() {
            return FAILURE.equals(result);
        }
    }

    public static VerificationResults checkConnectionSettings(@NonNull final PropertiesBean bean, boolean parametersOnly) {
        return checkConnectionSettings(bean, null, parametersOnly);
    }

    public static VerificationResults checkConnectionSettings(
            @NonNull final PropertiesBean bean, final AstAdminSettings settings, boolean parametersOnly) {
        Properties global = settings == null ? null : settings.getProperties();
        if (global != null) {
            bean.injectGlobalSettings(global);
            bean.setProperty(INSECURE, global.getProperty(ADMIN_INSECURE));
        }

        VerificationResults results = new VerificationResults();
        validateConnectionSettings(bean, results, global);
        if (!parametersOnly && results.isSuccess()) checkConnectionSettings(bean, results);
        return results;
    }

    public static VerificationResults checkAstSettings(@NonNull final PropertiesBean bean, boolean parametersOnly) {
        VerificationResults results = new VerificationResults();
        return checkAstSettings(bean, results, parametersOnly);
    }

    public static VerificationResults checkAstSettings(@NonNull final PropertiesBean bean, @NonNull VerificationResults results, boolean parametersOnly) {
        validateAstSettings(bean, results);
        if (!parametersOnly) {
            addPolicyHelp(bean, results);
        }

        if (!parametersOnly && results.isSuccess()) checkAstSettings(bean, results);
        return results;
    }

    /**
     * Method creates generic properties bean with task-scope connection settings from the HTTP request.
     * @param request PT AI server connection verification request. This
     *                request may contain global- or task-defined connection settings
     * @return Properties bean with PT AI server connection settings
     */
    public static PropertiesBean parseConnectionSettings(@NonNull final HttpServletRequest request) {
        PropertiesBean res = new PropertiesBean();
        res.fill(SERVER_SETTINGS, request);

        if (SERVER_SETTINGS_LOCAL.equals(res.get(SERVER_SETTINGS))) {
            // If task-scope settings mode is selected - init bean from request
            res.fill(URL, request).fill(CERTIFICATES, request).fillSecret(TOKEN, request);
        }
        return res;
    }

    /**
     * Method creates generic properties bean with AST job settings like JSON's,
     * project name etc. from verification HTTP request
     * @param request PT AI server job settings verification request
     * @return Properties bean with PT AI AST job settings
     */
    public static BasePropertiesBean parseAstSettings(
            @NonNull final HttpServletRequest request, final PropertiesBean bean) {
        PropertiesBean res = (null == bean) ? new PropertiesBean() : bean;
        res.fill(SCAN_TYPE, request);
        res.fill(AST_SETTINGS, request);

        if (SCAN_TYPE_SBOM.equals(res.get(SCAN_TYPE)))
            res.fill(SBOM_PROJECT_NAME, request).fill(SBOM_PATH, request).fill(SBOM_JSON_POLICY, request);
        else if (AST_SETTINGS_JSON.equals(res.get(AST_SETTINGS)))
            res.fill(JSON_SETTINGS, request).fill(JSON_POLICY, request);
        else if (AST_SETTINGS_UI.equals(res.get(AST_SETTINGS)))
            res.fill(PROJECT_NAME, request);
        res.fill(FAIL_IF_FAILED, request).fill(FAIL_IF_UNSTABLE, request)
                .fill(FULL_SCAN_MODE, request).fill(VERBOSE, request)
                .fill(SOURCE_SYNTAX, request).fill(REMOVE_PREFIX, request).fill(FLATTEN, request);
        SourceFields fields = SourceFields.selected(res.get(SOURCE_SYNTAX));
        res.fill(fields.getIncludes(), request).fill(fields.getExcludes(), request)
                .fill(fields.getPatternSeparator(), request).fill(fields.getUseDefaultExcludes(), request);
        res.fill(REPORTING_REPORT, request)
                .fill(REPORTING_REPORT_FILE, request)
                .fill(REPORTING_REPORT_TEMPLATE, request)
                .fill(REPORTING_REPORT_DATAFLOW, request)
                .fill(REPORTING_REPORT_SUMMARY, request)
                .fill(REPORTING_REPORT_FILTER, request)
                .fill(REPORTING_REPORT_LOCALE, request);
        res.fill(REPORTING_RAWDATA, request)
                .fill(REPORTING_RAWDATA_FILE, request)
                .fill(REPORTING_RAWDATA_FILTER, request)
                .fill(REPORTING_RAWDATA_LOCALE, request);
        res.fill(REPORTING_SARIF, request)
                .fill(REPORTING_SARIF_FILE, request)
                .fill(REPORTING_SARIF_FILTER, request)
                .fill(REPORTING_SARIF_LOCALE, request);
        res.fill(REPORTING_JSON, request)
                .fill(REPORTING_JSON_SETTINGS, request);

        res.fill(BRANCH_SETTINGS, request)
                .fill(BRANCH_SETTINGS_CUSTOM_BRANCH_NAME, request);

        res.fill(SCAN_LABEL, request);

        res.fill(RETRY, request).fill(RETRY_TIME, request);

        return res;
    }

    /**
     * Verify syntax of PT AI connection settings fields, i.e. check if
     * required fields aren't empty, URL syntax is ok, and validateJsonFilter certificates
     * @param bean PT AI server connection settings
     * @param results List of validation results
     */
    private static void validateConnectionSettings(
            @NonNull final PropertiesBean bean,
            @NonNull final VerificationResults results,
            final Properties global) {
        // JavaScript handlers are named as on[Error ID]Error like "onEmptyUrlError"

        // If global connection settings are defined in job settings there's
        // no need to generate error messages for every invalid field. Let's create
        // temp error list
        ActionErrors temp = new ActionErrors();

        if (bean.empty(URL))
            temp.addError(URL, Resources.i18n_ast_settings_server_url_message_empty());
        else if (!ServerUrlAllowlist.isValid(bean.get(URL)))
            temp.addError(URL, Resources.i18n_ast_settings_server_url_message_invalid());
        else if (global != null && !AstAdminSettings.isServerUrlAllowed(global, bean.get(URL)))
            temp.addError(URL, Resources.i18n_ast_settings_server_url_message_not_allowed());
        if (bean.empty(TOKEN))
            temp.addError(TOKEN, Resources.i18n_ast_settings_server_token_message_empty());
        if (!bean.empty(CERTIFICATES)) {
            try {
                List<X509Certificate> certs = CallHelper.call(
                        () -> CertificateHelper.readPem(emptyIfNull(bean.getProperties().get(CERTIFICATES))),
                        Resources.i18n_ast_settings_server_ca_pem_message_parse_failed_details());
                if (certs.isEmpty())
                    temp.addError(CERTIFICATES, Resources.i18n_ast_settings_server_ca_pem_message_parse_empty());
            } catch (GenericException e) {
                temp.addError(CERTIFICATES, Resources.i18n_ast_settings_mode_synchronous_subjob_export_advanced_message_file_parse_failed_details(e.getDetailedMessage()));
                log.warn(e.getDetailedMessage(), e);
            }
        }

        if (temp.hasErrors()) {
            if (bean.none(SERVER_SETTINGS) || bean.eq(SERVER_SETTINGS, SERVER_SETTINGS_LOCAL))
                temp.getErrors().forEach(e -> results.add(e.getId(), e.getMessage()));
            else
                results.add(SERVER_SETTINGS, MESSAGE_GLOBAL_SETTINGS_INVALID);
        }
    }

    /**
     * Verify syntax of PT AI AST job settings fields, i.e. check if
     * required fields aren't empty and JSON settings format is valid
     * @param bean PT AI AST job settings
     * @param results List of validation results
     */
    protected static void validateAstSettings(@NonNull final PropertiesBean bean, @NonNull final VerificationResults results) {
        // JavaScript handlers are named as on[Error ID]Error like "onEmptyUrlError"
        boolean sbomScan = bean.eq(SCAN_TYPE, SCAN_TYPE_SBOM);
        if (sbomScan) {
            if (bean.empty(SBOM_PROJECT_NAME)) {
                results.add(SBOM_PROJECT_NAME, Resources.i18n_ast_settings_sbom_projectname_message_empty());
            }
            if (bean.empty(SBOM_PATH)) {
                results.add(SBOM_PATH, Resources.i18n_ast_settings_sbom_path_message_empty());
            }
            try {
                SbomPolicy.parse(bean.get(SBOM_JSON_POLICY));
            } catch (GenericException e) {
                results.add(SBOM_JSON_POLICY, e.getDetailedMessage());
                log.warn(e.getDetailedMessage(), e);
            }
        } else if (bean.eq(AST_SETTINGS, AST_SETTINGS_UI) && bean.empty(PROJECT_NAME))
            results.add(PROJECT_NAME, MESSAGE_PROJECT_NAME_EMPTY);
        else if (bean.eq(AST_SETTINGS, AST_SETTINGS_JSON)) {
            // Settings and policy are defined with JSON, let's validate them
            if (bean.empty(JSON_SETTINGS))
                results.add(JSON_SETTINGS, MESSAGE_JSON_SETTINGS_EMPTY);
            else {
                try {
                    AictlAiproj.Result aiproj = AictlAiproj.check(ServerEnvironment.get(), bean.get(JSON_SETTINGS));
                    if (!aiproj.isValid()) {
                        results.add(JSON_SETTINGS, String.join("; ", aiproj.getErrors()));
                    }
                } catch (GenericException e) {
                    results.add(JSON_SETTINGS, e.getDetailedMessage());
                    log.warn(e.getDetailedMessage(), e);
                }
            }

            try {
                JsonPolicyHelper.verify(bean.get(JSON_POLICY));
            } catch (GenericException e) {
                results.add(JSON_POLICY, e.getDetailedMessage());
                log.warn(e.getDetailedMessage(), e);
            }
        }

        validateScanLabel(bean, results);

        if (bean.isTrue(RETRY) && ScanStartRetry.parseRetryTime(bean.get(RETRY_TIME)) == null) {
            results.add(RETRY_TIME, ScanStartRetry.invalidRetryTimeMessage());
        }

        if (!sbomScan) {
            validateBranchSettings(bean, results);

            SourceFields fields = SourceFields.selected(bean.get(SOURCE_SYNTAX));
            if (bean.empty(fields.getIncludes())) {
                results.add(fields.getIncludes(), MESSAGE_INCLUDES_EMPTY);
            }
            if (bean.empty(fields.getPatternSeparator())) {
                results.add(fields.getPatternSeparator(), MESSAGE_PATTERN_SEPARATOR_EMPTY);
            }
            else {
                try {
                    Pattern.compile(bean.get(fields.getPatternSeparator()));
                } catch (PatternSyntaxException e) {
                    results.add(fields.getPatternSeparator(), MESSAGE_PATTERN_SEPARATOR_INVALID);
                }
            }
        }

        if (bean.isTrue(REPORTING_REPORT)) {
            if (bean.empty(REPORTING_REPORT_FILE))
                results.add(REPORTING_REPORT_FILE, Resources.i18n_ast_settings_mode_synchronous_subjob_export_report_file_message_empty());
            if (bean.empty(REPORTING_REPORT_TEMPLATE))
                results.add(REPORTING_REPORT_TEMPLATE, Resources.i18n_ast_settings_mode_synchronous_subjob_export_report_template_message_empty());
            if (!bean.empty(REPORTING_REPORT_FILTER)) {
                Validator.Result result = Validator.validateJsonIssuesFilter(bean.get(REPORTING_REPORT_FILTER));
                if (result.fail())
                    results.add(REPORTING_REPORT_FILTER, Resources.i18n_ast_settings_mode_synchronous_subjob_export_report_filter_message_invalid_details(result.getDetails()));
            }
        }

        if (bean.isTrue(REPORTING_RAWDATA)) {
            if (bean.empty(REPORTING_RAWDATA_FILE))
                results.add(REPORTING_RAWDATA_FILE, Resources.i18n_ast_settings_mode_synchronous_subjob_export_rawjson_file_message_empty());
            if (!bean.empty(REPORTING_RAWDATA_FILTER)) {
                Validator.Result result = Validator.validateJsonIssuesFilter(bean.get(REPORTING_RAWDATA_FILTER));
                if (result.fail())
                    results.add(REPORTING_RAWDATA_FILTER, Resources.i18n_ast_settings_mode_synchronous_subjob_export_report_filter_message_invalid_details(result.getDetails()));
            }
        }

        if (bean.isTrue(REPORTING_SARIF)) {
            if (bean.empty(REPORTING_SARIF_FILE))
                results.add(REPORTING_SARIF_FILE, Resources.i18n_ast_settings_mode_synchronous_subjob_export_sarif_file_message_empty());
            if (!bean.empty(REPORTING_SARIF_FILTER)) {
                Validator.Result result = Validator.validateJsonIssuesFilter(bean.get(REPORTING_SARIF_FILTER));
                if (result.fail())
                    results.add(REPORTING_SARIF_FILTER, Resources.i18n_ast_settings_mode_synchronous_subjob_export_report_filter_message_invalid_details(result.getDetails()));
            }
        }

        if (bean.isTrue(REPORTING_JSON)) {
            if (bean.empty(REPORTING_JSON_SETTINGS))
                results.add(REPORTING_JSON_SETTINGS, Resources.i18n_ast_settings_mode_synchronous_subjob_export_advanced_settings_message_empty());
            else {
                Validator.Result result = Validator.validateJsonReports(bean.get(REPORTING_JSON_SETTINGS));
                if (result.fail())
                    results.add(REPORTING_JSON_SETTINGS, Resources.i18n_ast_settings_mode_synchronous_subjob_export_advanced_settings_message_invalid_details(result.getDetails()));
            }
        }
    }

    private static void addPolicyHelp(@NonNull final PropertiesBean bean, @NonNull final VerificationResults results) {
        boolean policyFailed = results.stream()
                .anyMatch(r -> JSON_POLICY.equals(r.getLeft()) || SBOM_JSON_POLICY.equals(r.getLeft()));

        if (!policyFailed) {
            return;
        }

        try {
            String help = PolicyHelp.message(createApiClient(bean));
            if (help != null) {
                results.add(help);
            }
        } catch (GenericException e) {
            log.debug("PT AI client create failed, policy syntax documentation link is skipped", e);
        }
    }

    private static void validateBranchSettings(
            @NonNull final PropertiesBean bean,
            @NonNull final VerificationResults results
    ) {
        if (!bean.eq(BRANCH_SETTINGS, BRANCH_SETTINGS_CUSTOM)) {
            return;
        }

        if (bean.empty(BRANCH_SETTINGS_CUSTOM_BRANCH_NAME)) {
            results.add(BRANCH_SETTINGS_CUSTOM_BRANCH_NAME, MESSAGE_CUSTOM_BRANCH_NAME_EMPTY);
            return;
        }

        String customBranchName = bean.get(BRANCH_SETTINGS_CUSTOM_BRANCH_NAME);
        int maxNameLength = 512;
        if (customBranchName.length() > maxNameLength) {
            results.add(BRANCH_SETTINGS_CUSTOM_BRANCH_NAME, MESSAGE_CUSTOM_BRANCH_NAME_TOO_LONG);
        }
    }

    private static void validateScanLabel(@NonNull PropertiesBean bean, @NonNull VerificationResults results) {
        if (bean.empty(SCAN_LABEL)) {
            return;
        }

        String scanLabel = bean.get(SCAN_LABEL);
        if (!ScanLabelValidator.validateMaxLength(scanLabel)) {
            results.add(SCAN_LABEL, MESSAGE_SCAN_LABEL_TOO_LONG);
        } else if (!ScanLabelValidator.containOnlyCommonAndRussianChars(scanLabel)) {
            results.add(SCAN_LABEL, MESSAGE_SCAN_LABEL_UNACCEPTABLE_SYMBOLS);
        }
    }

    private static AictlClient createApiClient(@NonNull PropertiesBean bean) {
        return Factory.client(ServerEnvironment.get(), ConnectionSettings.builder()
                .url(bean.get(URL))
                .credentials(TokenCredentials.builder().token(bean.get(TOKEN)).build())
                .caCertsPem(bean.get(CERTIFICATES))
                .insecure(bean.isTrue(INSECURE))
                .build());
    }

    protected static void checkConnectionSettings(@NonNull PropertiesBean bean, @NonNull final VerificationResults results) {
        // Check connection
        try {
            AictlClient client = createApiClient(bean);

            ServerCheckResult res = new CheckServerTask(client).check();
            res.forEach(results::add);
            log.info(res.text());
            results.setResult(res.getState().equals(ERROR) ? FAILURE : SUCCESS);
        } catch (GenericException e) {
            log.warn(e.getDetailedMessage(), e);
            results.add(e);
        }
    }

    /**
     * @param bean PT AI AST job settings bean
     * @param results Response that contains diagnostic messages
     *            that are related to job check results
     */
    protected static void checkAstSettings(@NonNull final PropertiesBean bean, @NonNull final VerificationResults results) {
        try {
            AictlClient client = createApiClient(bean);
            // Check if project exists
            if (bean.eq(SCAN_TYPE, SCAN_TYPE_SBOM)) {
                String name = bean.get(SBOM_PROJECT_NAME);
                UUID projectId = new ProjectTask(client).searchProjectId(name);
                results.add(projectId != null
                        ? "SBOM project " + name + " found, ID = " + projectId + ", its SBOM file will be replaced on scan"
                        : "SBOM project " + name + " not found, it will be created on scan");

                Policy[] policy = SbomPolicy.parse(bean.get(SBOM_JSON_POLICY));
                if (policy == null) {
                    results.add(Resources.i18n_ast_settings_sbom_policy_message_empty());
                } else if (policy.length == 0) {
                    results.add(Resources.i18n_ast_settings_sbom_policy_message_clear());
                } else {
                    results.add(Resources.i18n_ast_settings_type_manual_json_policy_message_success(policy.length));
                }
            } else if (bean.eq(AST_SETTINGS, AST_SETTINGS_UI)) {
                UUID projectId = new ProjectTask(client).searchProjectId(bean.get(PROJECT_NAME));
                if (null != projectId)
                    results.add("Project " + bean.get(PROJECT_NAME) + " found, ID = " + projectId.toString());
                else {
                    results.add("Project " + bean.get(PROJECT_NAME) + " not found");
                    results.failure();
                }
            } else {
                AictlAiproj.Result aiproj = AictlAiproj.check(
                        ServerEnvironment.get(), bean.getProperties().get(JSON_SETTINGS));

                results.add("JSON settings are verified, project name is " + aiproj.getProjectName());

                Policy[] policyJson = JsonPolicyHelper.verify(bean.getProperties().get(JSON_POLICY));
                if (policyJson != null) {
                    results.add("JSON policy is verified, number of rule sets is " + policyJson.length);
                } else {
                    results.add("JSON policy is verified");
                }
            }

            // Check reporting settings
            boolean isAnyReportSelected = bean.eq(REPORTING_REPORT, TRUE) ||
                    bean.eq(REPORTING_RAWDATA, TRUE) ||
                    bean.eq(REPORTING_SARIF, TRUE) ||
                    bean.eq(REPORTING_JSON, TRUE);

            if (!isAnyReportSelected) {
                return;
            }

            ReportUtils.validate(bean.convert());
        } catch (GenericException e) {
            log.warn(e.getDetailedMessage(), e);
            results.add(e);
        }
    }
}
