<%@ page import="com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.teamcity.*" %>

<c:set var="SERVER_SETTINGS_GLOBAL_URL" value="<%=Params.URL%>"/>
<c:set var="LABEL_SERVER_SETTINGS_GLOBAL_URL" value="<%=Labels.URL%>"/>
<c:set var="HINT_SERVER_SETTINGS_GLOBAL_URL" value="<%=Hints.URL%>"/>

<c:set var="SERVER_SETTINGS_GLOBAL_TOKEN" value="<%=Params.TOKEN%>"/>
<c:set var="LABEL_SERVER_SETTINGS_GLOBAL_TOKEN" value="<%=Labels.TOKEN%>"/>
<c:set var="HINT_SERVER_SETTINGS_GLOBAL_TOKEN" value="<%=Hints.TOKEN%>"/>

<c:set var="SERVER_SETTINGS_GLOBAL_CERTIFICATES" value="<%=Params.CERTIFICATES%>"/>
<c:set var="LABEL_SERVER_SETTINGS_GLOBAL_CERTIFICATES" value="<%=Labels.CERTIFICATES%>"/>
<c:set var="HINT_SERVER_SETTINGS_GLOBAL_CERTIFICATES" value="<%=Hints.CERTIFICATES%>"/>

<c:set var="SERVER_SETTINGS_GLOBAL_INSECURE" value="<%=Params.INSECURE%>"/>
<c:set var="LABEL_SERVER_SETTINGS_GLOBAL_INSECURE" value="<%=Labels.INSECURE%>"/>
<c:set var="HINT_SERVER_SETTINGS_GLOBAL_INSECURE" value="<%=Hints.INSECURE%>"/>

<c:set var="SERVER_SETTINGS" value="<%=Params.SERVER_SETTINGS%>"/>
<c:set var="LABEL_SERVER_SETTINGS" value="<%=Labels.SERVER_SETTINGS%>"/>
<c:set var="HINT_SERVER_SETTINGS" value="<%=Hints.SERVER_SETTINGS%>"/>
<%-- Server settings combobox content --%>
<c:set var="LABEL_SERVER_SETTINGS_GLOBAL" value="<%=Labels.SERVER_SETTINGS_GLOBAL%>"/>
<c:set var="HINT_SERVER_SETTINGS_GLOBAL" value="<%=Hints.SERVER_SETTINGS_GLOBAL%>"/>
<c:set var="SERVER_SETTINGS_GLOBAL" value="<%=Constants.SERVER_SETTINGS_GLOBAL%>"/>
<c:set var="LABEL_SERVER_SETTINGS_LOCAL" value="<%=Labels.SERVER_SETTINGS_LOCAL%>"/>
<c:set var="HINT_SERVER_SETTINGS_LOCAL" value="<%=Hints.SERVER_SETTINIGS_LOCAL%>"/>
<c:set var="SERVER_SETTINGS_LOCAL" value="<%=Constants.SERVER_SETTINGS_LOCAL%>"/>

<c:set var="SERVER_SETTINGS_LOCAL_URL" value="<%=Params.URL%>"/>
<c:set var="LABEL_SERVER_SETTINGS_LOCAL_URL" value="<%=Labels.URL%>"/>
<c:set var="HINT_SERVER_SETTINGS_LOCAL_URL" value="<%=Hints.URL%>"/>

<c:set var="SERVER_SETTINGS_LOCAL_TOKEN" value="<%=Params.TOKEN%>"/>
<c:set var="LABEL_SERVER_SETTINGS_LOCAL_TOKEN" value="<%=Labels.TOKEN%>"/>
<c:set var="HINT_SERVER_SETTINGS_LOCAL_TOKEN" value="<%=Hints.TOKEN%>"/>

<c:set var="SERVER_SETTINGS_LOCAL_CERTIFICATES" value="<%=Params.CERTIFICATES%>"/>
<c:set var="LABEL_SERVER_SETTINGS_LOCAL_CERTIFICATES" value="<%=Labels.CERTIFICATES%>"/>
<c:set var="HINT_SERVER_SETTINGS_LOCAL_CERTIFICATES" value="<%=Hints.CERTIFICATES%>"/>

<c:set var="SERVER_SETTINGS_LOCAL_INSECURE" value="<%=Params.INSECURE%>"/>
<c:set var="LABEL_SERVER_SETTINGS_LOCAL_INSECURE" value="<%=Labels.INSECURE%>"/>
<c:set var="HINT_SERVER_SETTINGS_LOCAL_INSECURE" value="<%=Hints.INSECURE%>"/>

<c:set var="BRANCH_SETTINGS" value="<%=Params.BRANCH_SETTINGS%>"/>
<c:set var="LABEL_BRANCH_SETTINGS" value="<%=Labels.BRANCH_SETTINGS%>"/>
<c:set var="HINT_BRANCH_SETTINGS" value="<%=Hints.BRANCH_SETTINGS%>"/>
<%-- Branch settings combobox content --%>
<c:set var="BRANCH_SETTINGS_FROM_ENVIRONMENT" value="<%=Constants.BRANCH_SETTINGS_FROM_ENVIRONMENT%>"/>
<c:set var="LABEL_BRANCH_SETTINGS_FROM_ENVIRONMENT" value="<%=Labels.BRANCH_SETTINGS_FROM_ENVIRONMENT%>"/>
<c:set var="HINT_BRANCH_SETTINGS_FROM_ENVIRONMENT" value="<%=Hints.BRANCH_SETTINGS_FROM_ENVIRONMENT%>"/>
<c:set var="BRANCH_SETTINGS_CUSTOM" value="<%=Constants.BRANCH_SETTINGS_CUSTOM%>"/>
<c:set var="LABEL_BRANCH_SETTINGS_CUSTOM" value="<%=Labels.BRANCH_SETTINGS_CUSTOM%>"/>
<c:set var="HINT_BRANCH_SETTINGS_CUSTOM" value="<%=Hints.BRANCH_SETTINGS_CUSTOM%>"/>

<c:set var="BRANCH_SETTINGS_CUSTOM_BRANCH_NAME" value="<%=Params.BRANCH_SETTINGS_CUSTOM_BRANCH_NAME%>"/>
<c:set var="LABEL_BRANCH_SETTINGS_CUSTOM_BRANCH_NAME" value="<%=Labels.BRANCH_SETTINGS_CUSTOM_BRANCH_NAME%>"/>
<c:set var="HINT_BRANCH_SETTINGS_CUSTOM_BRANCH_NAME" value="<%=Hints.BRANCH_SETTINGS_CUSTOM_BRANCH_NAME%>"/>

<c:set var="SCAN_LABEL" value="<%=Params.SCAN_LABEL%>"/>
<c:set var="LABEL_SCAN_LABEL" value="<%=Labels.SCAN_LABEL%>"/>
<c:set var="HINT_SCAN_LABEL" value="<%=Hints.SCAN_LABEL%>"/>

<c:set var="SCAN_TYPE" value="<%=Params.SCAN_TYPE%>"/>
<c:set var="LABEL_SCAN_TYPE" value="<%=Labels.SCAN_TYPE%>"/>
<c:set var="HINT_SCAN_TYPE" value="<%=Hints.SCAN_TYPE%>"/>

<c:set var="SCAN_TYPE_STANDARD" value="<%=Constants.SCAN_TYPE_STANDARD%>"/>
<c:set var="LABEL_SCAN_TYPE_STANDARD" value="<%=Labels.SCAN_TYPE_STANDARD%>"/>
<c:set var="SCAN_TYPE_SBOM" value="<%=Constants.SCAN_TYPE_SBOM%>"/>
<c:set var="LABEL_SCAN_TYPE_SBOM" value="<%=Labels.SCAN_TYPE_SBOM%>"/>

<c:set var="SBOM_PROJECT_NAME" value="<%=Params.SBOM_PROJECT_NAME%>"/>
<c:set var="LABEL_SBOM_PROJECT_NAME" value="<%=Labels.SBOM_PROJECT_NAME%>"/>
<c:set var="HINT_SBOM_PROJECT_NAME" value="<%=Hints.SBOM_PROJECT_NAME%>"/>

<c:set var="SBOM_PATH" value="<%=Params.SBOM_PATH%>"/>
<c:set var="LABEL_SBOM_PATH" value="<%=Labels.SBOM_PATH%>"/>
<c:set var="HINT_SBOM_PATH" value="<%=Hints.SBOM_PATH%>"/>

<c:set var="SBOM_JSON_POLICY" value="<%=Params.SBOM_JSON_POLICY%>"/>
<c:set var="LABEL_SBOM_JSON_POLICY" value="<%=Labels.SBOM_JSON_POLICY%>"/>
<c:set var="HINT_SBOM_JSON_POLICY" value="<%=Hints.SBOM_JSON_POLICY%>"/>

<c:set var="AST_SETTINGS" value="<%=Params.AST_SETTINGS%>"/>
<c:set var="LABEL_AST_SETTINGS" value="<%=Labels.AST_SETTINGS%>"/>
<c:set var="HINT_AST_SETTINGS" value="<%=Hints.AST_SETTINGS%>"/>
<%-- Scan settings combobox content --%>
<c:set var="AST_SETTINGS_UI" value="<%=Constants.AST_SETTINGS_UI%>"/>
<c:set var="LABEL_AST_SETTINGS_UI" value="<%=Labels.AST_SETTINGS_UI%>"/>
<c:set var="HINT_AST_SETTINGS_UI" value="<%=Hints.AST_SETTINGS_UI%>"/>
<c:set var="AST_SETTINGS_JSON" value="<%=Constants.AST_SETTINGS_JSON%>"/>
<c:set var="LABEL_AST_SETTINGS_JSON" value="<%=Labels.AST_SETTINGS_JSON%>"/>
<c:set var="HINT_AST_SETTINGS_JSON" value="<%=Hints.AST_SETTINGS_JSON%>"/>

<c:set var="AST_SETTINGS_UI_PROJECT_NAME" value="<%=Params.PROJECT_NAME%>"/>
<c:set var="LABEL_AST_SETTINGS_UI_PROJECT_NAME" value="<%=Labels.PROJECT_NAME%>"/>
<c:set var="HINT_AST_SETTINGS_UI_PROJECT_NAME" value="<%=Hints.PROJECT_NAME%>"/>

<c:set var="AST_SETTINGS_JSON_SETTINGS" value="<%=Params.JSON_SETTINGS%>"/>
<c:set var="LABEL_AST_SETTINGS_JSON_SETTINGS" value="<%=Labels.JSON_SETTINGS%>"/>
<c:set var="HINT_AST_SETTINGS_JSON_SETTINGS" value="<%=Hints.JSON_SETTINGS%>"/>

<c:set var="AST_SETTINGS_JSON_POLICY" value="<%=Params.JSON_POLICY%>"/>
<c:set var="LABEL_AST_SETTINGS_JSON_POLICY" value="<%=Labels.JSON_POLICY%>"/>
<c:set var="HINT_AST_SETTINGS_JSON_POLICY" value="<%=Hints.JSON_POLICY%>"/>

<c:set var="AST_MODE" value="<%=Params.AST_MODE%>"/>
<c:set var="LABEL_AST_MODE" value="<%=Labels.AST_MODE%>"/>
<c:set var="HINT_AST_MODE" value="<%=Hints.AST_MODE%>"/>
<%-- AST mode combobox content --%>
<c:set var="AST_MODE_SYNC" value="<%=Constants.AST_MODE_SYNC%>"/>
<c:set var="LABEL_AST_MODE_SYNC" value="<%=Labels.AST_MODE_SYNC%>"/>
<c:set var="HINT_AST_MODE_SYNC" value="<%=Hints.AST_MODE_SYNC%>"/>
<c:set var="AST_MODE_ASYNC" value="<%=Constants.AST_MODE_ASYNC%>"/>
<c:set var="LABEL_AST_MODE_ASYNC" value="<%=Labels.AST_MODE_ASYNC%>"/>
<c:set var="HINT_AST_MODE_ASYNC" value="<%=Hints.AST_MODE_ASYNC%>"/>

<c:set var="LABEL_STEP_FAIL_CONDITIONS" value="<%=Labels.STEP_FAIL_CONDITIONS%>"/>

<c:set var="FAIL_IF_FAILED" value="<%=Params.FAIL_IF_FAILED%>"/>
<c:set var="LABEL_FAIL_IF_FAILED" value="<%=Labels.FAIL_IF_FAILED%>"/>
<c:set var="HINT_FAIL_IF_FAILED" value="<%=Hints.FAIL_IF_FAILED%>"/>

<c:set var="FAIL_IF_UNSTABLE" value="<%=Params.FAIL_IF_UNSTABLE%>"/>
<c:set var="LABEL_FAIL_IF_UNSTABLE" value="<%=Labels.FAIL_IF_UNSTABLE%>"/>
<c:set var="HINT_FAIL_IF_UNSTABLE" value="<%=Hints.FAIL_IF_UNSTABLE%>"/>


<c:set var="REPORTING_REPORT" value="<%=Params.REPORTING_REPORT%>"/>
<c:set var="LABEL_REPORTING_REPORT" value="<%=Labels.REPORTING_REPORT%>"/>
<c:set var="HINT_REPORTING_REPORT" value="<%=Hints.REPORTING_REPORT%>"/>

<c:set var="REPORTING_REPORT_FILE" value="<%=Params.REPORTING_REPORT_FILE%>"/>
<c:set var="LABEL_REPORTING_REPORT_FILE" value="<%=Labels.REPORTING_REPORT_FILE%>"/>
<c:set var="HINT_REPORTING_REPORT_FILE" value="<%=Hints.REPORTING_REPORT_FILE%>"/>
<c:set var="DEFAULT_REPORTING_REPORT_FILE" value="<%=Defaults.REPORTING_REPORT_FILE%>"/>

<c:set var="REPORTING_REPORT_TEMPLATE" value="<%=Params.REPORTING_REPORT_TEMPLATE%>"/>
<c:set var="LABEL_REPORTING_REPORT_TEMPLATE" value="<%=Labels.REPORTING_REPORT_TEMPLATE%>"/>
<c:set var="HINT_REPORTING_REPORT_TEMPLATE" value="<%=Hints.REPORTING_REPORT_TEMPLATE%>"/>
<c:set var="DEFAULT_REPORTING_REPORT_TEMPLATE" value="<%=ReportsHelper.getDefaultTemplate()%>"/>
<c:set var="DEFAULT_REPORTING_REPORT_TEMPLATE_ENGLISH" value="<%=ReportsHelper.getDefaultTemplate(Constants.REPORTING_LOCALE_ENGLISH)%>"/>
<c:set var="DEFAULT_REPORTING_REPORT_TEMPLATE_RUSSIAN" value="<%=ReportsHelper.getDefaultTemplate(Constants.REPORTING_LOCALE_RUSSIAN)%>"/>

<c:set var="REPORTING_REPORT_DATAFLOW" value="<%=Params.REPORTING_REPORT_DATAFLOW%>"/>
<c:set var="LABEL_REPORTING_REPORT_DATAFLOW" value="<%=Labels.REPORTING_REPORT_DATAFLOW%>"/>
<c:set var="HINT_REPORTING_REPORT_DATAFLOW" value="<%=Hints.REPORTING_REPORT_DATAFLOW%>"/>

<c:set var="REPORTING_REPORT_SUMMARY" value="<%=Params.REPORTING_REPORT_SUMMARY%>"/>
<c:set var="LABEL_REPORTING_REPORT_SUMMARY" value="<%=Labels.REPORTING_REPORT_SUMMARY%>"/>
<c:set var="HINT_REPORTING_REPORT_SUMMARY" value="<%=Hints.REPORTING_REPORT_SUMMARY%>"/>

<%-- Valid locale values and labels --%>
<c:set var="REPORTING_LOCALE_ENGLISH" value="<%=Constants.REPORTING_LOCALE_ENGLISH%>"/>
<c:set var="LABEL_REPORTING_LOCALE_ENGLISH" value="<%=Labels.REPORTING_LOCALE_ENGLISH%>"/>
<c:set var="REPORTING_LOCALE_RUSSIAN" value="<%=Constants.REPORTING_LOCALE_RUSSIAN%>"/>
<c:set var="LABEL_REPORTING_LOCALE_RUSSIAN" value="<%=Labels.REPORTING_LOCALE_RUSSIAN%>"/>

<c:set var="REPORTING_REPORT_FILTER" value="<%=Params.REPORTING_REPORT_FILTER%>"/>
<c:set var="LABEL_REPORTING_REPORT_FILTER" value="<%=Labels.REPORTING_REPORT_FILTER%>"/>
<c:set var="HINT_REPORTING_REPORT_FILTER" value="<%=Hints.REPORTING_REPORT_FILTER%>"/>
<c:set var="REPORTING_REPORT_LOCALE" value="<%=Params.REPORTING_REPORT_LOCALE%>"/>
<c:set var="LABEL_REPORTING_REPORT_LOCALE" value="<%=Labels.REPORTING_REPORT_LOCALE%>"/>
<c:set var="HINT_REPORTING_REPORT_LOCALE" value="<%=Hints.REPORTING_REPORT_LOCALE%>"/>
<c:set var="DEFAULT_REPORTING_REPORT_LOCALE" value="<%=Defaults.REPORTING_REPORT_LOCALE%>"/>


<c:set var="REPORTING_RAWDATA" value="<%=Params.REPORTING_RAWDATA%>"/>
<c:set var="LABEL_REPORTING_RAWDATA" value="<%=Labels.REPORTING_RAWDATA%>"/>
<c:set var="HINT_REPORTING_RAWDATA" value="<%=Hints.REPORTING_RAWDATA%>"/>

<c:set var="REPORTING_RAWDATA_FILE" value="<%=Params.REPORTING_RAWDATA_FILE%>"/>
<c:set var="LABEL_REPORTING_RAWDATA_FILE" value="<%=Labels.REPORTING_RAWDATA_FILE%>"/>
<c:set var="HINT_REPORTING_RAWDATA_FILE" value="<%=Hints.REPORTING_RAWDATA_FILE%>"/>
<c:set var="DEFAULT_REPORTING_RAWDATA_FILE" value="<%=Defaults.REPORTING_RAWDATA_FILE%>"/>

<c:set var="REPORTING_RAWDATA_FILTER" value="<%=Params.REPORTING_RAWDATA_FILTER%>"/>
<c:set var="LABEL_REPORTING_RAWDATA_FILTER" value="<%=Labels.REPORTING_RAWDATA_FILTER%>"/>
<c:set var="HINT_REPORTING_RAWDATA_FILTER" value="<%=Hints.REPORTING_RAWDATA_FILTER%>"/>
<c:set var="REPORTING_RAWDATA_LOCALE" value="<%=Params.REPORTING_RAWDATA_LOCALE%>"/>
<c:set var="LABEL_REPORTING_RAWDATA_LOCALE" value="<%=Labels.REPORTING_RAWDATA_LOCALE%>"/>
<c:set var="HINT_REPORTING_RAWDATA_LOCALE" value="<%=Hints.REPORTING_RAWDATA_LOCALE%>"/>
<c:set var="DEFAULT_REPORTING_RAWDATA_LOCALE" value="<%=Defaults.REPORTING_RAWDATA_LOCALE%>"/>


<c:set var="REPORTING_SARIF" value="<%=Params.REPORTING_SARIF%>"/>
<c:set var="LABEL_REPORTING_SARIF" value="<%=Labels.REPORTING_SARIF%>"/>
<c:set var="HINT_REPORTING_SARIF" value="<%=Hints.REPORTING_SARIF%>"/>

<c:set var="REPORTING_SARIF_FILE" value="<%=Params.REPORTING_SARIF_FILE%>"/>
<c:set var="LABEL_REPORTING_SARIF_FILE" value="<%=Labels.REPORTING_SARIF_FILE%>"/>
<c:set var="HINT_REPORTING_SARIF_FILE" value="<%=Hints.REPORTING_SARIF_FILE%>"/>
<c:set var="DEFAULT_REPORTING_SARIF_FILE" value="<%=Defaults.REPORTING_SARIF_FILE%>"/>

<c:set var="REPORTING_SARIF_FILTER" value="<%=Params.REPORTING_SARIF_FILTER%>"/>
<c:set var="LABEL_REPORTING_SARIF_FILTER" value="<%=Labels.REPORTING_SARIF_FILTER%>"/>
<c:set var="HINT_REPORTING_SARIF_FILTER" value="<%=Hints.REPORTING_SARIF_FILTER%>"/>
<c:set var="REPORTING_SARIF_LOCALE" value="<%=Params.REPORTING_SARIF_LOCALE%>"/>
<c:set var="LABEL_REPORTING_SARIF_LOCALE" value="<%=Labels.REPORTING_SARIF_LOCALE%>"/>
<c:set var="HINT_REPORTING_SARIF_LOCALE" value="<%=Hints.REPORTING_SARIF_LOCALE%>"/>
<c:set var="DEFAULT_REPORTING_SARIF_LOCALE" value="<%=Defaults.REPORTING_SARIF_LOCALE%>"/>

<c:set var="REPORTING_JSON" value="<%=Params.REPORTING_JSON%>"/>
<c:set var="LABEL_REPORTING_JSON" value="<%=Labels.REPORTING_JSON%>"/>
<c:set var="HINT_REPORTING_JSON" value="<%=Hints.REPORTING_JSON%>"/>

<c:set var="REPORTING_JSON_SETTINGS" value="<%=Params.REPORTING_JSON_SETTINGS%>"/>
<c:set var="LABEL_REPORTING_JSON_SETTINGS" value="<%=Labels.REPORTING_JSON_SETTINGS%>"/>
<c:set var="HINT_REPORTING_JSON_SETTINGS" value="<%=Hints.REPORTING_JSON_SETTINGS%>"/>


<c:set var="FULL_SCAN_MODE" value="<%=Params.FULL_SCAN_MODE%>"/>
<c:set var="LABEL_FULL_SCAN_MODE" value="<%=Labels.FULL_SCAN_MODE%>"/>
<c:set var="HINT_FULL_SCAN_MODE" value="<%=Hints.FULL_SCAN_MODE%>"/>

<c:set var="RETRY" value="<%=Params.RETRY%>"/>
<c:set var="LABEL_RETRY" value="<%=Labels.RETRY%>"/>
<c:set var="HINT_RETRY" value="<%=Hints.RETRY%>"/>

<c:set var="RETRY_TIME" value="<%=Params.RETRY_TIME%>"/>
<c:set var="LABEL_RETRY_TIME" value="<%=Labels.RETRY_TIME%>"/>
<c:set var="HINT_RETRY_TIME" value="<%=Hints.RETRY_TIME%>"/>
<c:set var="DEFAULT_RETRY_TIME" value="<%=Defaults.RETRY_TIME%>"/>
<c:set var="MAX_RETRY_TIME_LENGTH" value="<%=com.ptsecurity.appsec.ai.ee.utils.ci.integration.jobs.ScanStartRetry.MAX_RETRY_TIME_LENGTH%>"/>

<c:set var="VERBOSE" value="<%=Params.VERBOSE%>"/>
<c:set var="LABEL_VERBOSE" value="<%=Labels.VERBOSE%>"/>
<c:set var="HINT_VERBOSE" value="<%=Hints.VERBOSE%>"/>

<c:set var="INCLUDES" value="<%=Params.INCLUDES%>"/>
<c:set var="LABEL_INCLUDES" value="<%=Labels.INCLUDES%>"/>
<c:set var="HINT_INCLUDES" value="<%=Hints.INCLUDES%>"/>

<c:set var="SOURCE_SYNTAX" value="<%=Params.SOURCE_SYNTAX%>"/>
<c:set var="LABEL_SOURCE_SYNTAX" value="<%=Labels.SOURCE_SYNTAX%>"/>
<c:set var="HINT_SOURCE_SYNTAX" value="<%=Hints.SOURCE_SYNTAX%>"/>
<c:set var="SOURCE_SYNTAX_GITIGNORE" value="<%=Constants.SOURCE_SYNTAX_GITIGNORE%>"/>
<c:set var="LABEL_SOURCE_SYNTAX_GITIGNORE" value="<%=Labels.SOURCE_SYNTAX_GITIGNORE%>"/>
<c:set var="SOURCE_SYNTAX_ANT" value="<%=Constants.SOURCE_SYNTAX_ANT%>"/>
<c:set var="LABEL_SOURCE_SYNTAX_ANT" value="<%=Labels.SOURCE_SYNTAX_ANT%>"/>

<c:set var="REMOVE_PREFIX" value="<%=Params.REMOVE_PREFIX%>"/>
<c:set var="LABEL_REMOVE_PREFIX" value="<%=Labels.REMOVE_PREFIX%>"/>
<c:set var="HINT_REMOVE_PREFIX" value="<%=Hints.REMOVE_PREFIX%>"/>

<c:set var="EXCLUDES" value="<%=Params.EXCLUDES%>"/>
<c:set var="LABEL_EXCLUDES" value="<%=Labels.EXCLUDES%>"/>
<c:set var="HINT_EXCLUDES" value="<%=Hints.EXCLUDES%>"/>

<c:set var="PATTERN_SEPARATOR" value="<%=Params.PATTERN_SEPARATOR%>"/>
<c:set var="LABEL_PATTERN_SEPARATOR" value="<%=Labels.PATTERN_SEPARATOR%>"/>
<c:set var="HINT_PATTERN_SEPARATOR" value="<%=Hints.PATTERN_SEPARATOR%>"/>

<c:set var="USE_DEFAULT_EXCLUDES" value="<%=Params.USE_DEFAULT_EXCLUDES%>"/>
<c:set var="LABEL_USE_DEFAULT_EXCLUDES" value="<%=Labels.USE_DEFAULT_EXCLUDES%>"/>
<c:set var="HINT_USE_DEFAULT_EXCLUDES" value="<%=Hints.USE_DEFAULT_EXCLUDES%>"/>

<c:set var="FLATTEN" value="<%=Params.FLATTEN%>"/>
<c:set var="LABEL_FLATTEN" value="<%=Labels.FLATTEN%>"/>
<c:set var="HINT_FLATTEN" value="<%=Hints.FLATTEN%>"/>

<c:set var="ADMIN_CONTROLLER_PATH" value="<%=Constants.ADMIN_CONTROLLER_PATH%>"/>
<c:set var="TEST_CONTROLLER_PATH" value="<%=Constants.AST_CONTROLLER_PATH%>"/>

<c:set var="FALSE" value="<%=Constants.FALSE%>"/>
<c:set var="TRUE" value="<%=Constants.TRUE%>"/>
