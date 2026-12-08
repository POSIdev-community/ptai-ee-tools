package com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.teamcity;

import com.ptsecurity.appsec.ai.ee.scan.reports.Reports;
import com.ptsecurity.appsec.ai.ee.scan.sources.Transfer;
import lombok.NonNull;
import lombok.SneakyThrows;

import java.lang.reflect.Field;

import static com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.teamcity.Constants.*;

/**
 * Default parameter values that are used in plugin settings
 */
public class Defaults {
    public static final String ALLOWED_SERVER_URLS = EMPTY;
    public static final String ADMIN_INSECURE = FALSE;

    /**
     * See {@link Params#URL}
     */
    public static final String URL = EMPTY;

    /**
     * See {@link Params#TOKEN}
     */
    public static final String TOKEN = EMPTY;

    /**
     * See {@link Params#CERTIFICATES}
     */
    public static final String CERTIFICATES = "";

    /**
     * See {@link Params#INSECURE}
     */
    public static final String INSECURE = FALSE;

    /**
     * See {@link Params#SERVER_SETTINGS} and {@link Constants#SERVER_SETTINGS_GLOBAL}
     */
    public static final String SERVER_SETTINGS = SERVER_SETTINGS_GLOBAL;

    /**
     * See {@link Params#BRANCH_SETTINGS} and {@link Constants#BRANCH_SETTINGS_FROM_ENVIRONMENT}
     */
    public static final String BRANCH_SETTINGS = BRANCH_SETTINGS_FROM_ENVIRONMENT;

    /**
     * See {@link Params#BRANCH_SETTINGS} and {@link Constants#BRANCH_SETTINGS_CUSTOM}
     */
    public static final String BRANCH_SETTINGS_CUSTOM_BRANCH_NAME = "";

    /**
     * See {@link Params#SCAN_LABEL}
     */
    public static final String SCAN_LABEL = "";

    /**
     * See {@link Params#SCAN_TYPE} and {@link Constants#SCAN_TYPE_STANDARD}
     */
    public static final String SCAN_TYPE = SCAN_TYPE_STANDARD;

    /**
     * See {@link Params#SBOM_PROJECT_NAME}
     */
    public static final String SBOM_PROJECT_NAME = "PROJECT";

    /**
     * See {@link Params#SBOM_PATH}
     */
    public static final String SBOM_PATH = "";

    /**
     * See {@link Params#SBOM_JSON_POLICY}.
     */
    public static final String SBOM_JSON_POLICY = "";

    /**
     * See {@link Params#AST_SETTINGS} and {@link Constants#AST_SETTINGS_UI}
     */
    public static final String AST_SETTINGS = AST_SETTINGS_UI;

    /**
     * See {@link Params#PROJECT_NAME}
     */
    public static final String PROJECT_NAME = "PROJECT";

    /**
     * See {@link Params#JSON_SETTINGS}
     */
    // TODO: Add minimal JSON settings from resource
    public static final String JSON_SETTINGS = "";

    /**
     * See {@link Params#JSON_POLICY}
     */
    public static final String JSON_POLICY = "[]";

    /**
     * See {@link Params#AST_MODE} and {@link Constants#AST_MODE_SYNC}
     */
    public static final String AST_MODE = AST_MODE_SYNC;

    /**
     * See {@link Params#FAIL_IF_FAILED}
     */
    public static final String FAIL_IF_FAILED = TRUE;

    /**
     * See {@link Params#FAIL_IF_UNSTABLE}
     */
    public static final String FAIL_IF_UNSTABLE = FALSE;

    /**
     * See {@link Params#FULL_SCAN_MODE}
     */
    public static final String FULL_SCAN_MODE = FALSE;

    /**
     * See {@link Params#RETRY}
     */
    public static final String RETRY = FALSE;

    /**
     * See {@link Params#RETRY_TIME} and {@link com.ptsecurity.appsec.ai.ee.utils.ci.integration.jobs.GenericAstJob#DEFAULT_RETRY_TIME_SECONDS}
     */
    public static final String RETRY_TIME = String.valueOf(
            com.ptsecurity.appsec.ai.ee.utils.ci.integration.jobs.GenericAstJob.DEFAULT_RETRY_TIME_SECONDS);

    /**
     * See {@link Params#VERBOSE}
     */
    public static final String VERBOSE = FALSE;

    /**
     * See {@link Params#INCLUDES} and {@link Transfer#DEFAULT_INCLUDES}
     */
    public static final String INCLUDES = Transfer.DEFAULT_INCLUDES;

    public static final String SOURCE_SYNTAX = EMPTY;

    /**
     * See {@link Params#REMOVE_PREFIX}
     */
    public static final String REMOVE_PREFIX = "";

    /**
     * See {@link Params#EXCLUDES} and {@link Transfer#DEFAULT_EXCLUDES}
     */
    public static final String EXCLUDES = Transfer.DEFAULT_EXCLUDES;

    /**
     * See {@link Params#PATTERN_SEPARATOR} and {@link Transfer#DEFAULT_PATTERN_SEPARATOR}
     */
    public static final String PATTERN_SEPARATOR = Transfer.DEFAULT_PATTERN_SEPARATOR;

    /**
     * See {@link Params#USE_DEFAULT_EXCLUDES} and {@link Transfer#DEFAULT_USE_DEFAULT_EXCLUDES}
     */
    public static final String USE_DEFAULT_EXCLUDES = Transfer.DEFAULT_USE_DEFAULT_EXCLUDES ? TRUE : FALSE;

    /**
     * See {@link Params#FLATTEN} and {@link Transfer#DEFAULT_FLATTEN}
     */
    public static final String FLATTEN = Transfer.DEFAULT_FLATTEN ? TRUE : FALSE;

    /**
     * See {@link Params#REPORTING_REPORT}
     */
    public static final String REPORTING_REPORT = FALSE;

    /**
     * See {@link Params#REPORTING_REPORT_DATAFLOW}
     */
    public static final String REPORTING_REPORT_DATAFLOW = FALSE;

    /**
     * See {@link Params#REPORTING_REPORT_SUMMARY}
     */
    public static final String REPORTING_REPORT_SUMMARY = FALSE;

    /**
     * See {@link Params#REPORTING_RAWDATA}
     */
    public static final String REPORTING_RAWDATA = FALSE;

    /**
     * See {@link Params#REPORTING_SARIF}
     */
    public static final String REPORTING_SARIF = FALSE;

    /**
     * See {@link Params#REPORTING_JSON}
     */
    public static final String REPORTING_JSON = FALSE;

    /**
     * See {@link Params#REPORTING_REPORT_FILE}
     */
    public static final String REPORTING_REPORT_FILE = "report.html";

    /**
     * See {@link Params#REPORTING_REPORT_TEMPLATE}
     */
    public static final String REPORTING_REPORT_TEMPLATE = EMPTY;

    /**
     * See {@link Params#REPORTING_REPORT_FILTER}
     */
    public static final String REPORTING_REPORT_FILTER = EMPTY;

    /**
     * See {@link Params#REPORTING_REPORT_LOCALE}
     */
    public static final String REPORTING_REPORT_LOCALE = Reports.Locale.DEFAULT.getValue();

    /**
     * See {@link Params#REPORTING_RAWDATA_FILE}
     */
    public static final String REPORTING_RAWDATA_FILE = "report.json";

    /**
     * See {@link Params#REPORTING_RAWDATA_FILTER}
     */
    public static final String REPORTING_RAWDATA_FILTER = EMPTY;

    /**
     * See {@link Params#REPORTING_RAWDATA_LOCALE}
     */
    public static final String REPORTING_RAWDATA_LOCALE = Reports.Locale.DEFAULT.getValue();

    /**
     * See {@link Params#REPORTING_SARIF_FILE}
     */
    public static final String REPORTING_SARIF_FILE = "sarif_report.json";

    /**
     * See {@link Params#REPORTING_SARIF_FILTER}
     */

    public static final String REPORTING_SARIF_FILTER = EMPTY;

    /**
     * See {@link Params#REPORTING_SARIF_LOCALE}
     */
    public static final String REPORTING_SARIF_LOCALE = Reports.Locale.DEFAULT.getValue();

    /**
     * See {@link Params#REPORTING_JSON_SETTINGS}
     */
    public static final String REPORTING_JSON_SETTINGS = EMPTY;

    /**
     * Method returns default value for field passed by its name. This is implemented
     * using reflection and required to optimize functions like creation of property map with default field values
     * @param fieldName Defaults's public static final String field name like "URL" or "SERVER_SETTINGS"
     * @return Field's default value
     */
    @SneakyThrows
    public static String value(@NonNull final String fieldName) {
        Field field = Defaults.class.getField(fieldName);
        return (String) field.get(null);
    }
}
