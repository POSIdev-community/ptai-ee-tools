package com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.jenkins.descriptor;

import com.cloudbees.plugins.credentials.CredentialsMatchers;
import com.cloudbees.plugins.credentials.common.StandardListBoxModel;
import com.cloudbees.plugins.credentials.domains.DomainRequirement;
import com.ptsecurity.appsec.ai.ee.ServerCheckResult;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.Resources;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.aictl.AictlClient;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.aictl.Factory;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.domain.AdvancedSettings;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.domain.ConnectionSettings;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.domain.TokenCredentials;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.exceptions.PTAIClientTokenIsEmptyException;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.jenkins.aictl.ControllerEnvironment;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.jenkins.credentials.Credentials;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.jenkins.credentials.CredentialsImpl;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.jenkins.serversettings.ServerSettings;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.jenkins.utils.Validator;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.tasks.CheckServerTask;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.utils.ServerUrlAllowlist;
import hudson.Extension;
import hudson.model.*;
import hudson.model.queue.Tasks;
import hudson.security.ACL;
import hudson.util.FormValidation;
import hudson.util.ListBoxModel;
import jenkins.model.Jenkins;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.lang3.StringUtils;
import org.jenkinsci.Symbol;
import org.kohsuke.stapler.AncestorInPath;
import org.kohsuke.stapler.QueryParameter;
import org.kohsuke.stapler.interceptor.RequirePOST;

import java.util.Collections;
import java.util.Optional;
import java.util.UUID;

@Extension
@Symbol("serverSettings")
@Slf4j
public class ServerSettingsDescriptor extends Descriptor<ServerSettings> {
    public ServerSettingsDescriptor() {
        super(ServerSettings.class);
    }

    public FormValidation doCheckServerUrl(@AncestorInPath Item item, @QueryParameter String value) {
        if (!Validator.doCheckFieldNotEmpty(value)) {
            return FormValidation.error(Resources.i18n_ast_settings_server_url_message_empty());
        }

        if (!ServerUrlAllowlist.isValid(value)) {
            return FormValidation.error(Resources.i18n_ast_settings_server_url_message_invalid());
        }

        if (item != null && item.hasPermission(Item.CONFIGURE)
                && !Jenkins.get().getDescriptorByType(PluginDescriptor.class).isServerUrlAllowed(value)) {
            return FormValidation.error(Resources.i18n_ast_settings_server_url_message_not_allowed());
        }

        return FormValidation.ok();
    }

    @RequirePOST
    public FormValidation doTestServer(
            @AncestorInPath Item item,
            @QueryParameter("serverUrl") final String serverUrl,
            @QueryParameter("serverCredentialsId") final String serverCredentialsId) {
        if (item == null) {
            Jenkins.get().checkPermission(Jenkins.ADMINISTER);
        } else {
            item.checkPermission(Item.CONFIGURE);
        }

        FormValidation validation = doCheckServerUrl(item, serverUrl);
        if (validation.kind == FormValidation.Kind.ERROR) {
            return validation;
        }
        if (!Validator.doCheckFieldNotEmpty(serverCredentialsId)) {
            return FormValidation.error(Resources.i18n_ast_settings_server_credentials_message_empty());
        }

        try {
            log.trace("Test PT AI server {} connection", serverUrl);
            Credentials credentials = CredentialsImpl.getCredentialsById(item, serverCredentialsId);

            String ptAiToken = Optional.ofNullable(credentials.getToken())
                    .orElseThrow(() -> new PTAIClientTokenIsEmptyException(
                            Resources.i18n_ast_settings_server_token_message_empty()))
                    .getPlainText();

            PluginDescriptor pluginDescriptor = Jenkins.get().getDescriptorByType(PluginDescriptor.class);
            AdvancedSettings advancedSettings = new AdvancedSettings();
            advancedSettings.apply(pluginDescriptor.getAdvancedSettings());

            AictlClient client = Factory.client(
                    ControllerEnvironment.get(),
                    ConnectionSettings.builder()
                            .url(serverUrl.trim())
                            .credentials(TokenCredentials.builder().token(ptAiToken).build())
                            .insecure(pluginDescriptor.isServerInsecure())
                            .caCertsPem(credentials.getServerCaCertificates())
                            .build(),
                    advancedSettings);

            ServerCheckResult res = new CheckServerTask(client).check();
            return ServerCheckResult.State.ERROR.equals(res.getState())
                    ? FormValidation.error(res.text())
                    : FormValidation.ok(res.text());
        } catch (Exception e) {
            return Validator.error(e);
        }
    }

    public ListBoxModel doFillServerUrlItems(
            @AncestorInPath Item item,
            @QueryParameter String serverUrl) {
        ListBoxModel items = new ListBoxModel();

        boolean canView = item == null
                ? Jenkins.get().hasPermission(Jenkins.ADMINISTER)
                : item.hasPermission(Item.EXTENDED_READ) || item.hasPermission(Item.CONFIGURE);

        if (canView) {
            PluginDescriptor pluginDescriptor = Jenkins.get().getDescriptorByType(PluginDescriptor.class);
            for (String url : pluginDescriptor.getAllowedServerUrlsList()) {
                items.add(url, url);
            }
        }

        String current = StringUtils.trimToEmpty(serverUrl);
        if (!current.isEmpty() && items.stream().noneMatch(option -> option.value.equals(current))) {
            items.add(current, current);
        }
        return items;
    }

    private static final Class<Credentials> BASE_CREDENTIAL_TYPE = Credentials.class;

    // Include any additional contextual parameters that you need in order to refine the
    // credentials list. For example, if the credentials will be used to connect to a remote server,
    // you might include the server URL form element as a @QueryParameter so that the domain
    // requirements can be built from that URL
    public ListBoxModel doFillServerCredentialsIdItems(
            @AncestorInPath Item item,
            @QueryParameter String serverCredentialsId) {
        if (item == null && !Jenkins.get().hasPermission(Jenkins.ADMINISTER) ||
                item != null && !item.hasPermission(Item.CONFIGURE)) {
            return new StandardListBoxModel().includeCurrentValue(serverCredentialsId);
        }

        if (item == null) {
            // Construct a fake project
            item = new FreeStyleProject((ItemGroup) Jenkins.get(), "fake-" + UUID.randomUUID());
        }

        return new StandardListBoxModel()
                .includeEmptyValue()
                .includeMatchingAs(
                        item instanceof Queue.Task
                                ? Tasks.getAuthenticationOf((Queue.Task) item)
                                : ACL.SYSTEM,
                        item,
                        BASE_CREDENTIAL_TYPE,
                        Collections.<DomainRequirement>emptyList(),
                        CredentialsMatchers.always())
                .includeCurrentValue(serverCredentialsId);
    }
}
