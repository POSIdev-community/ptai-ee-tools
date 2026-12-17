package com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.teamcity.admin;

import com.ptsecurity.appsec.ai.ee.utils.ci.integration.Resources;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.teamcity.BaseAstController;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.teamcity.service.AstSettingsService;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.teamcity.service.PropertiesBean;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.utils.ServerUrlAllowlist;
import jetbrains.buildServer.controllers.*;
import jetbrains.buildServer.serverSide.auth.AccessDeniedException;
import jetbrains.buildServer.serverSide.auth.Permission;
import jetbrains.buildServer.web.openapi.PluginDescriptor;
import jetbrains.buildServer.web.openapi.WebControllerManager;
import lombok.NonNull;
import lombok.extern.slf4j.Slf4j;
import org.jdom.Element;
import org.springframework.web.servlet.ModelAndView;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;

import static com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.teamcity.Constants.ADMIN_CONTROLLER_PATH;
import static com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.teamcity.Params.*;

@Slf4j
public class AstAdminPageController extends BaseAstController {
    private final AstAdminSettings settings;

    public AstAdminPageController(
            @NonNull WebControllerManager manager,
            @NonNull AuthorizationInterceptor authInterceptor,
            AstAdminSettings settings,
            PluginDescriptor descriptor) {
        this.settings = settings;
        manager.registerController(ADMIN_CONTROLLER_PATH, this);

        authInterceptor.addPathBasedPermissionsChecker(ADMIN_CONTROLLER_PATH, (authorityHolder, httpRequest) -> {
            if (!authorityHolder.isPermissionGrantedGlobally(Permission.CHANGE_SERVER_SETTINGS))
                throw new AccessDeniedException(authorityHolder, "You do not have permission to change PT AI global settings");
        });
    }

    @Override
    protected ModelAndView doGet(@NonNull HttpServletRequest request, @NonNull HttpServletResponse response) {
        return null;
    }

    @Override
    protected void doPost(@NonNull HttpServletRequest request, @NonNull HttpServletResponse response, @NonNull Element xml) {
        if (PublicKeyUtil.isPublicKeyExpired(request)) {
            PublicKeyUtil.writePublicKeyExpiredError(xml);
            return;
        }

        PropertiesBean bean = new PropertiesBean()
                .fill(URL, request).fill(CERTIFICATES, request).fill(ADMIN_INSECURE, request)
                .fill(ALLOWED_SERVER_URLS, request).fillSecret(TOKEN, request);

        String mode = request.getParameter("mode");
        if ("modify".equalsIgnoreCase(mode))
            XmlResponseUtil.writeFormModifiedIfNeeded(xml, bean);
        else {
            // Check if settings passed as a subject to save or to test connection are correct
            if ("test".equalsIgnoreCase(mode)) {
                bean.setProperty(INSECURE, bean.get(ADMIN_INSECURE));
                AstSettingsService.VerificationResults results = AstSettingsService.checkConnectionSettings(bean, false);
                saveVerificationResults(xml, results);
            } else if ("save".equals(mode)) {
                ActionErrors errors = new ActionErrors();
                if (!bean.empty(URL) && !ServerUrlAllowlist.isValid(bean.get(URL))) {
                    errors.addError(URL, Resources.i18n_ast_settings_server_url_message_invalid());
                }
                if (errors.hasErrors()) {
                    writeErrors(xml, errors);
                    return;
                }
                try {
                    settings.saveConfig(bean.getProperties());
                } catch (IOException e) {
                    log.error("Failed to persist PT AI global configuration", e);
                    errors.addError(ALLOWED_SERVER_URLS, Resources.i18n_ast_settings_server_save_message_failed());
                    writeErrors(xml, errors);
                    return;
                }
                FormUtil.removeAllFromSession(request.getSession(), bean.getClass());
                writeRedirect(xml, request.getContextPath() + "/admin/admin.html");
            }
        }
    }
}
