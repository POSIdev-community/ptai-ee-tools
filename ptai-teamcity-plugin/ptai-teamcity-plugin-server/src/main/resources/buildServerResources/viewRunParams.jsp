<%@ include file="common.jsp" %>
<%@ include file="constants.jsp" %>

<jsp:useBean id="propertiesBean" scope="request" type="jetbrains.buildServer.controllers.BasePropertiesBean"/>

<c:set var="SBOM_SCAN" value="${propertiesBean.properties[SCAN_TYPE] == SCAN_TYPE_SBOM}"/>

<div class="parameter">General AST settings:</div>

<c:choose>
    <c:when test="${SBOM_SCAN}">
        <div class="nestedParameter">
            ${LABEL_SCAN_TYPE}: <strong>${LABEL_SCAN_TYPE_SBOM}</strong>
        </div>
        <div class="nestedParameter">
            ${LABEL_SBOM_PROJECT_NAME}:
            <props:displayValue name="${SBOM_PROJECT_NAME}" emptyValue=""/>
        </div>
        <div class="nestedParameter">
            ${LABEL_SBOM_PATH}:
            <props:displayValue name="${SBOM_PATH}" emptyValue=""/>
        </div>
        <div class="nestedParameter">
            ${LABEL_SBOM_JSON_POLICY}:
            <props:displayValue name="${SBOM_JSON_POLICY}" emptyValue=""/>
        </div>
    </c:when>
    <c:when test="${propertiesBean.properties[AST_SETTINGS] == AST_SETTINGS_UI}">
        <div class="nestedParameter">
            ${LABEL_AST_SETTINGS}: <strong>${HINT_AST_SETTINGS_UI}</strong>
        </div>
        <div class="nestedParameter">
            ${LABEL_PROJECT_NAME}:
            <props:displayValue name="${PROJECT_NAME}" emptyValue=""/>
        </div>
    </c:when>
    <c:otherwise>
        <div class="nestedParameter">
            ${LABEL_AST_SETTINGS}: <strong>${HINT_AST_SETTINGS_JSON}</strong>
        </div>
    </c:otherwise>
</c:choose>

<div class="nestedParameter">
    ${LABEL_FAIL_IF_FAILED}:
    <props:displayValue name="${FAIL_IF_FAILED}" emptyValue="false"/>
</div>

<div class="nestedParameter">
    ${LABEL_FAIL_IF_UNSTABLE}:
    <props:displayValue name="${FAIL_IF_UNSTABLE}" emptyValue="false"/>
</div>

<div class="nestedParameter">
    ${LABEL_RETRY}:
    <props:displayValue name="${RETRY}" emptyValue="false"/>
</div>

<c:if test="${propertiesBean.properties[RETRY] == TRUE}">
    <div class="nestedParameter">
        ${LABEL_RETRY_TIME}:
        <props:displayValue name="${RETRY_TIME}" emptyValue=""/>
    </div>
</c:if>

<c:if test="${not SBOM_SCAN}">
    <div class="parameter">Scan scope:</div>
    <c:set var="fields" value="<%=SourceFields.saved(propertiesBean.getProperties())%>"/>
    <c:set var="antSourceSyntax" value="${propertiesBean.properties[SOURCE_SYNTAX] != SOURCE_SYNTAX_GITIGNORE}"/>

    <div class="nestedParameter">
        ${LABEL_INCLUDES}:
        <props:displayValue name="${fields.includes}" emptyValue=""/>
        <div>
            ${LABEL_SOURCE_SYNTAX}:
            ${antSourceSyntax ? LABEL_SOURCE_SYNTAX_ANT : LABEL_SOURCE_SYNTAX_GITIGNORE}
        </div>
    </div>

    <div class="nestedParameter">
        ${LABEL_EXCLUDES}:
        <props:displayValue name="${fields.excludes}" emptyValue=""/>
    </div>

    <div class="nestedParameter">
        ${LABEL_PATTERN_SEPARATOR}:
        <props:displayValue name="${fields.patternSeparator}" emptyValue=""/>
    </div>

    <div class="nestedParameter">
        ${LABEL_USE_DEFAULT_EXCLUDES}:
        <props:displayValue name="${fields.useDefaultExcludes}" emptyValue="false"/>
    </div>

    <c:if test="${antSourceSyntax}">
        <div class="nestedParameter">
            ${LABEL_REMOVE_PREFIX}:
            <props:displayValue name="${REMOVE_PREFIX}" emptyValue=""/>
        </div>
        <div class="nestedParameter">
            ${LABEL_FLATTEN}:
            <props:displayValue name="${FLATTEN}" emptyValue="false"/>
        </div>
    </c:if>
</c:if>
