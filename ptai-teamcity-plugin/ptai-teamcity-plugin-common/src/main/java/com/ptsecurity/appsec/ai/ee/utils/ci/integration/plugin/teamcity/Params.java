package com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.teamcity;

import lombok.NonNull;
import lombok.SneakyThrows;

import java.lang.reflect.Field;

import static com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.teamcity.Constants.PREFIX;

/**
 * Parameter names that are used in plugin settings
 */
public class Params {
    public static final String ADMIN_INSECURE = PARAM("AdminInsecure");
    public static final String ALLOWED_SERVER_URLS = PARAM("AllowedServerUrls");

    // PT AI connection parameter names
    public static final String URL = PARAM("Url");
    public static final String TOKEN = PARAM("Token");
    public static final String CERTIFICATES = PARAM("Certificates");
    public static final String INSECURE = PARAM("Insecure");

    /**
     * Field that stores scan settings type: UI- or JSON-based. If this
     * field equals to {@link Constants#SERVER_SETTINGS_GLOBAL} then globally defined PT AI
     * server connection settings will be used
     * (see URL..CERTIFICATES). If equals to
     * {@link Constants#SERVER_SETTINGS_LOCAL} then PT AI server connection settings are
     * defined as a build step parameters
     */
    public static final String SERVER_SETTINGS = PARAM("ServerSettings");

    /**
     * Defines how branch name settings are defined. If this field equals to
     * {@link Constants#BRANCH_SETTINGS_FROM_ENVIRONMENT} then settings are defined from
     * pipeline environment, if equals to {@link Constants#BRANCH_SETTINGS_CUSTOM} then
     * settings are defined from the value entered by the user
     */
    public static final String BRANCH_SETTINGS = PARAM("BranchSettings");

    /**
     * PT AI branch name whose branch settings are used if BRANCH_SETTINGS equals
     * to {@link Constants#BRANCH_SETTINGS_CUSTOM}
     */
    public static final String BRANCH_SETTINGS_CUSTOM_BRANCH_NAME = PARAM("BranchSettingsCustomBranchName");

    /**
     * PT AI scan label
     */
    public static final String SCAN_LABEL = PARAM("ScanLabel");

    /**
     * Defines what is scanned. If this field equals to {@link Constants#SCAN_TYPE_SBOM}
     * then SBOM file is scanned, otherwise project sources are scanned. Build steps
     * created before SBOM scan support have no value and scan sources
     */
    public static final String SCAN_TYPE = PARAM("ScanType");

    /**
     * PT AI SBOM project name. This value used if SCAN_TYPE equals to
     * {@link Constants#SCAN_TYPE_SBOM}
     */
    public static final String SBOM_PROJECT_NAME = PARAM("SbomProjectName");

    /**
     * SBOM file path, absolute or relative to a checkout directory. This value used if
     * SCAN_TYPE equals to {@link Constants#SCAN_TYPE_SBOM}
     */
    public static final String SBOM_PATH = PARAM("SbomPath");

    /**
     * SBOM project security policy (optional value) defined via JSON. This value used if
     * SCAN_TYPE equals to {@link Constants#SCAN_TYPE_SBOM}
     */
    public static final String SBOM_JSON_POLICY = PARAM("SbomJsonPolicy");

    /**
     * Defines how code AST settings are defined. If this field equals to
     * {@link Constants#AST_SETTINGS_JSON} then settings are defined via two JSONs, if
     * equals to {@link Constants#AST_SETTINGS_UI} then settings are defined via viewer
     */
    public static final String AST_SETTINGS = PARAM("ScanSettings");

    /**
     * PT AI project name whose AST settings are used if AST_SETTINGS equals
     * to  {@link Constants#AST_SETTINGS_UI}
     */
    public static final String PROJECT_NAME = PARAM("ProjectName");

    /**
     * AST settings defined via JSON. This value used if AST_SETTINGS equals
     * to {@link Constants#AST_SETTINGS_JSON}
     */
    public static final String JSON_SETTINGS = PARAM("JsonSettings");

    /**
     * AST policy (optional value) defined via JSON. This value used if
     * AST_SETTINGS equals to {@link Constants#AST_SETTINGS_JSON}
     */
    public static final String JSON_POLICY = PARAM("JsonPolicy");

    /**
     * Defines how AST job is to be started. If this field equals to {@link Constants#AST_MODE_SYNC}
     * then CI will wait for job to complete. If {@link Constants#AST_MODE_ASYNC} used then plugin
     * will only upload sources to PT AI server, start scan and return control flow to CI
     */
    public static final String AST_MODE = PARAM("AstMode");

    /**
     * What to do if AST policy assessment failed. If equals to {@link Constants#TRUE}
     * then build step will be marked as failed
     */
    public static final String FAIL_IF_FAILED = PARAM("FailIfFailed");

    /**
     * What to do if there were minor warnings during AST (i.e. aic.exe
     * returned exit code 6). If equals to {@link Constants#TRUE} then build
     * step will be marked as failed
     */
    public static final String FAIL_IF_UNSTABLE = PARAM("FailIfUnstable");

    /**
     * Allows execute AST in full (i.e. non-incremental) mode if equals to {@link Constants#TRUE}
     */
    public static final String FULL_SCAN_MODE = PARAM("FullScanMode");

    /**
     * If equals to {@link Constants#TRUE} then plugin will wait in the queue and retry
     * scan start if a scan for the same project branch is already scheduled or running
     */
    public static final String RETRY = PARAM("Retry");

    /**
     * Time window (seconds) during which scan start is retried if {@link Params#RETRY}
     * equals to {@link Constants#TRUE}
     */
    public static final String RETRY_TIME = PARAM("RetryTime");

    /**
     * Allows verbose logging if equals to {@link Constants#TRUE}
     */
    public static final String VERBOSE = PARAM("Verbose");
    public static final String INCLUDES = PARAM("Includes");
    public static final String SOURCE_SYNTAX = PARAM("SourceSyntax");
    public static final String REMOVE_PREFIX = PARAM("RemovePrefix");
    public static final String EXCLUDES = PARAM("Excludes");
    public static final String PATTERN_SEPARATOR = PARAM("PatternSeparator");
    public static final String USE_DEFAULT_EXCLUDES = PARAM("UseDefaultExcludes");
    public static final String FLATTEN = PARAM("Flatten");

    /**
     * If this field value equals to {@link Constants#TRUE} then generic HTML report
     * will be generated. User also need to provide report file name, template, format, locale and optional filters
     */
    public static final String REPORTING_REPORT = PARAM("ReportingReport");

    /**
     * If this field value equals to {@link Constants#TRUE} a data flow diagram will be added to the HTML report
     */
    public static final String REPORTING_REPORT_DATAFLOW = PARAM("ReportingReportDataflow");

    /**
     * If this field value equals to {@link Constants#TRUE} a vulnerability summary will be added to the HTML report
     */
    public static final String REPORTING_REPORT_SUMMARY = PARAM("ReportingReportSummary");

    /**
     * If this field value equals to {@link Constants#TRUE} then raw vulnerabilities data will be exported as
     * JSON file. User also need to provide output file name
     */
    public static final String REPORTING_RAWDATA = PARAM("ReportingRawData");

    /**
     * If this field value equals to {@link Constants#TRUE} then raw vulnerabilities data will be exported as
     * SARIF JSON file. User also need to provide output file name
     */
    public static final String REPORTING_SARIF = PARAM("ReportingSarif");

    /**
     * If this field value equals to {@link Constants#TRUE} then JSON-defined
     * reports and data exports will be done
     */
    public static final String REPORTING_JSON = PARAM("ReportingJson");

    /**
     * If {@link Params#REPORTING_REPORT} is on then this field is to
     * contain name of the file where report will be saved to
     */
    public static final String REPORTING_REPORT_FILE = PARAM("ReportingReportFile");

    /**
     * If {@link Params#REPORTING_REPORT} is on then this field is to
     * contain name of the report template
     */
    public static final String REPORTING_REPORT_TEMPLATE = PARAM("ReportingReportTemplate");

    /**
     * If {@link Params#REPORTING_REPORT} is on then this field may
     * contain JSON filter to define vulnerabilities to be included in the generated report file
     */
    public static final String REPORTING_REPORT_FILTER = PARAM("ReportingReportFilter");

    /**
     * If {@link Params#REPORTING_REPORT} is on then this field is to
     * contain the language PT AI renders the report in
     */
    public static final String REPORTING_REPORT_LOCALE = PARAM("ReportingReportLocale");

    /**
     * If {@link Params#REPORTING_RAWDATA} is on then this field is to
     * contain name of the file where raw AST data will be saved to
     */
    public static final String REPORTING_RAWDATA_FILE = PARAM("ReportingRawDataFile");

    /**
     * If {@link Params#REPORTING_RAWDATA} is on then this field may
     * contain JSON filter to define vulnerabilities to be included in the generated raw data export file
     */
    public static final String REPORTING_RAWDATA_FILTER = PARAM("ReportingRawDataFilter");

    /**
     * If {@link Params#REPORTING_RAWDATA} is on then this field is to
     * contain the language PT AI renders the exported data in
     */
    public static final String REPORTING_RAWDATA_LOCALE = PARAM("ReportingRawDataLocale");

    /**
     * If {@link Params#REPORTING_SARIF} is on then this field is to
     * contain name of the file where raw SARIF JSON data will be saved to
     */
    public static final String REPORTING_SARIF_FILE = PARAM("ReportingSarifFile");

    /**
     * If {@link Params#REPORTING_SARIF} is on then this field may
     * contain JSON filter to define vulnerabilities to be included in the generated SARIF export file
     */
    public static final String REPORTING_SARIF_FILTER = PARAM("ReportingSarifFilter");

    /**
     * If {@link Params#REPORTING_SARIF} is on then this field is to
     * contain the language PT AI renders the exported data in
     */
    public static final String REPORTING_SARIF_LOCALE = PARAM("ReportingSarifLocale");

    /**
     * If {@link Params#REPORTING_JSON} is on then this field is to
     * contain JSON definition of reports or data exports to be generated
     */
    public static final String REPORTING_JSON_SETTINGS = PARAM("ReportingJsonSettings");

    public static String PARAM(final String field) {
        return PREFIX + String.valueOf(field.charAt(0)).toUpperCase() + field.substring(1);
    }

    /**
     * Method returns parameter name for field passed by its name. This is implemented
     * using reflection and required to optimize functions like creation of property map with default field values
     * @param fieldName Defaults's public static final String field name like "URL" or "SERVER_SETTINGS"
     * @return Parameter name
     */
    @SneakyThrows
    public static String value(@NonNull final String fieldName) {
        Field field = Params.class.getField(fieldName);
        return (String) field.get(null);
    }

}
