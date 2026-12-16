package com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.teamcity;

import com.ptsecurity.appsec.ai.ee.utils.ci.integration.Resources;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.utils.FileCollector;

/**
 * Class contains constants that are used as a hints in UI
 */
public class Hints {
    public static final String RUNNER = "PT AI AST scan";

    public static final String ALLOWED_SERVER_URLS = Resources.i18n_ast_settings_server_allowed_urls_hint();
    public static final String ADMIN_INSECURE = Resources.i18n_ast_settings_server_admin_insecure_hint();
    public static final String TOKEN = Resources.i18n_ast_settings_server_token_hint();
    public static final String CERTIFICATES = Resources.i18n_ast_settings_server_ca_pem_hint();
    public static final String INSECURE = Resources.i18n_ast_settings_server_insecure_hint();

    public static final String SERVER_SETTINGS = "Choose how PT AI server connection settings are defined";
    public static final String SERVER_SETTINGS_GLOBAL = "Global scope defined PT AI server config";
    public static final String SERVER_SETTINIGS_LOCAL = "Task scope defined PT AI server config";

    public static final String BRANCH_SETTINGS = "Choose how PT AI branch name are defined";
    public static final String BRANCH_SETTINGS_FROM_ENVIRONMENT = "PT AI branch name from pipeline environment";
    public static final String BRANCH_SETTINGS_CUSTOM = "Custom PT AI branch name";
    public static final String BRANCH_SETTINGS_CUSTOM_BRANCH_NAME = "Branch name";

    public static final String SCAN_LABEL = "Label";

    public static final String SCAN_TYPE = "Choose whether project sources or an SBOM file are scanned";
    public static final String SBOM_PROJECT_NAME = "PT AI SBOM project name";
    public static final String SBOM_PATH = "SBOM file path relative to the checkout directory";
    public static final String SBOM_JSON_POLICY =
            "Project security policies in JSON format." +
                    "<br>" +
                    "If the field is empty, the policy settings configured for the project in PT AI are used." +
                    "<br>" +
                    "Use [] to remove policy rules from the project and disable the policy check.";

    public static final String AST_SETTINGS = "Choose how AST settings are defined";
    public static final String AST_SETTINGS_JSON = Resources.i18n_ast_settings_type_manual_label();
    public static final String AST_SETTINGS_UI = Resources.i18n_ast_settings_type_ui_label();

    public static final String PROJECT_NAME = "Project name as it defined in PT AI UI";
    public static final String JSON_SETTINGS = "Scan settings in JSON format";
    public static final String JSON_POLICY =
            "Project SAST policy in JSON format." +
                    "<br>" +
                    "If the field is empty, the policies configured for the project in PT AI are used." +
                    "<br>" +
                    "If you need to scan project without policy use [] value";

    public static final String AST_MODE = Resources.i18n_ast_settings_mode_hint();
    public static final String AST_MODE_SYNC = Resources.i18n_ast_settings_mode_synchronous_hint();
    public static final String AST_MODE_ASYNC = Resources.i18n_ast_settings_mode_asynchronous_hint();

    public static final String FAIL_IF_FAILED = "Mark build step as failed if AST policy assessment failed";
    public static final String FAIL_IF_UNSTABLE = "Mark build step as failed if AST policy assessment success but there were some minor warnings reported";
    public static final String FULL_SCAN_MODE = Resources.i18n_ast_settings_fullScanMode_hint();
    public static final String RETRY = Resources.i18n_ast_settings_retry_hint();
    public static final String RETRY_TIME = Resources.i18n_ast_settings_retryTime_hint();
    public static final String VERBOSE = Resources.i18n_ast_settings_verbose_hint();

    public static final String SOURCE_SYNTAX = Resources.i18n_ast_settings_transfers_syntax_hint();
    public static final String INCLUDES = Resources.i18n_ast_settings_transfers_transfer_includes_hint();
    public static final String REMOVE_PREFIX = Resources.i18n_ast_settings_transfers_transfer_removePrefix_hint();
    public static final String EXCLUDES = Resources.i18n_ast_settings_transfers_transfer_excludes_hint();
    public static final String PATTERN_SEPARATOR = Resources.i18n_ast_settings_transfers_transfer_separator_hint();
    public static final String USE_DEFAULT_EXCLUDES = Resources.i18n_ast_settings_transfers_transfer_useDefaultExcludes_hint(
            String.join(", ", FileCollector.defaultExcludes()));

    public static final String FLATTEN = Resources.i18n_ast_settings_transfers_transfer_flatten_hint();

    /**
     * See {@link Params#REPORTING_REPORT}
     */
    public static final String REPORTING_REPORT = Resources.i18n_ast_settings_mode_synchronous_subjob_export_report_hint();

    /**
     * See {@link Params#REPORTING_RAWDATA}
     */
    public static final String REPORTING_RAWDATA = Resources.i18n_ast_settings_mode_synchronous_subjob_export_rawjson_hint();
    /**
     * See {@link Params#REPORTING_SARIF}
     */
    public static final String REPORTING_SARIF = Resources.i18n_ast_settings_mode_synchronous_subjob_export_sarif_hint();
    /**
     * See {@link Params#REPORTING_JSON}
     */
    public static final String REPORTING_JSON = Resources.i18n_ast_settings_mode_synchronous_subjob_export_advanced_hint();

    /**
     * See {@link Params#REPORTING_REPORT_FILE}
     */
    public static final String REPORTING_REPORT_FILE = Resources.i18n_ast_settings_mode_synchronous_subjob_export_report_file_hint();

    /**
     * See {@link Params#REPORTING_REPORT_TEMPLATE}
     */
    public static final String REPORTING_REPORT_TEMPLATE = Resources.i18n_ast_settings_mode_synchronous_subjob_export_report_template_hint();

    /**
     * See {@link Params#REPORTING_REPORT_LOCALE}
     */
    public static final String REPORTING_REPORT_LOCALE = Resources.i18n_ast_settings_mode_synchronous_subjob_export_report_locale_hint();

    /**
     * See {@link Params#REPORTING_RAWDATA_LOCALE}
     */
    public static final String REPORTING_RAWDATA_LOCALE = Resources.i18n_ast_settings_mode_synchronous_subjob_export_report_locale_hint();

    /**
     * See {@link Params#REPORTING_SARIF_LOCALE}
     */
    public static final String REPORTING_SARIF_LOCALE = Resources.i18n_ast_settings_mode_synchronous_subjob_export_report_locale_hint();

    /**
     * See {@link Params#REPORTING_REPORT_DATAFLOW}
     */
    public static final String REPORTING_REPORT_DATAFLOW = Resources.i18n_ast_settings_mode_synchronous_subjob_export_report_includedfd_hint();

    /**
     * See {@link Params#REPORTING_REPORT_SUMMARY}
     */
    public static final String REPORTING_REPORT_SUMMARY = Resources.i18n_ast_settings_mode_synchronous_subjob_export_jsonxml_includeglossary_hint();

    /**
     * See {@link Params#REPORTING_REPORT_FILTER}
     */
    public static final String REPORTING_REPORT_FILTER = Resources.i18n_ast_settings_mode_synchronous_subjob_export_report_filter_hint();

    /**
     * See {@link Params#REPORTING_RAWDATA_FILE}
     */
    public static final String REPORTING_RAWDATA_FILE = Resources.i18n_ast_settings_mode_synchronous_subjob_export_rawjson_file_hint();

    /**
     * See {@link Params#REPORTING_RAWDATA_FILTER}
     */
    public static final String REPORTING_RAWDATA_FILTER = Resources.i18n_ast_settings_mode_synchronous_subjob_export_rawjson_filter_hint();

    /**
     * See {@link Params#REPORTING_SARIF_FILE}
     */
    public static final String REPORTING_SARIF_FILE = Resources.i18n_ast_settings_mode_synchronous_subjob_export_sarif_file_hint();

    /**
     * See {@link Params#REPORTING_SARIF_FILTER}
     */
    public static final String REPORTING_SARIF_FILTER = Resources.i18n_ast_settings_mode_synchronous_subjob_export_sarif_filter_hint();

    /**
     * See {@link Params#REPORTING_JSON_SETTINGS}
     */
    public static final String REPORTING_JSON_SETTINGS = Resources.i18n_ast_settings_mode_synchronous_subjob_export_advanced_settings_hint();
}
