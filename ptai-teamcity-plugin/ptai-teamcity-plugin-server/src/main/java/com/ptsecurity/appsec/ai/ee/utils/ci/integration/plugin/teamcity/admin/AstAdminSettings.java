package com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.teamcity.admin;

import com.ptsecurity.appsec.ai.ee.utils.ci.integration.jobs.AbstractJob;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.teamcity.Defaults;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.utils.ServerUrlAllowlist;
import jetbrains.buildServer.serverSide.ServerPaths;
import jetbrains.buildServer.serverSide.crypt.EncryptUtil;
import jetbrains.buildServer.util.PropertiesUtil;
import jetbrains.buildServer.util.StringUtil;
import lombok.NonNull;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.*;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.stream.Collectors;

import static com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.teamcity.Constants.TRUE;
import static com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.teamcity.Params.*;

public class AstAdminSettings {
    private volatile Properties properties = new Properties();

    /**
     * Teamcity server paths. Constructor uses getConfigDir from that paths to
     * load global plugin settings from file
     */
    private final ServerPaths serverPaths;

    public void init() throws IOException {
        loadConfig();
    }

    /**
     * Constructor tries to load global plugin settings from configuration file. If file
     * not exists, constructor fills it with default parameter values
     * @param serverPaths Teamcity server paths. Constructor uses getConfigDir
     *                    from that paths to load global plugin settings from file
     * @throws IOException
     */
    public AstAdminSettings(@NonNull ServerPaths serverPaths) throws IOException {
        this.serverPaths = serverPaths;
        Path config = getConfigFile();
        if (!Files.exists(config))
            initConfig(config);
        loadConfig(config);
    }

    /**
     * @return Path to plugin configuration file
     */
    private Path getConfigFile() {
        return Paths.get(serverPaths.getConfigDir()).resolve("ptai-plugin.properties");
    }

    /**
     * Method initializes plugin configuration file with default global settings like URL, token etc.
     * @param path Plugin configuration file
     * @throws IOException
     */
    private void initConfig(@NonNull final Path path) throws IOException {
        Properties defaults = new Properties();
        defaults.setProperty(URL, Defaults.URL);
        defaults.setProperty(TOKEN, scramble(Defaults.TOKEN));
        defaults.setProperty(CERTIFICATES, Defaults.CERTIFICATES);
        defaults.setProperty(ADMIN_INSECURE, Defaults.ADMIN_INSECURE);
        defaults.setProperty(ALLOWED_SERVER_URLS, Defaults.ALLOWED_SERVER_URLS);
        getConfigFile().toFile().getParentFile().mkdirs();
        PropertiesUtil.storeProperties(defaults, path.toFile(), "PT AI EE");
    }

    private void loadConfig() throws IOException {
        Path path = getConfigFile();
        loadConfig(path);
    }

    private void loadConfig(@NonNull final Path path) throws IOException {
        Properties loaded = new Properties();
        try (InputStream stream = Files.newInputStream(path)) {
            loaded.load(stream);
        }
        loaded.setProperty(TOKEN, unscramble(loaded.getProperty(TOKEN, "")));
        if (AbstractJob.DEFAULT_PTAI_URL.equals(loaded.getProperty(URL))
                && "P@ssw0rd".equals(loaded.getProperty(TOKEN))
                && StringUtil.isEmpty(loaded.getProperty(CERTIFICATES))
                && TRUE.equals(loaded.getProperty(INSECURE))) {
            loaded.setProperty(URL, Defaults.URL);
            loaded.setProperty(TOKEN, Defaults.TOKEN);
        }
        // Older versions saved the legacy TLS flag as enabled by default.
        loaded.putIfAbsent(ADMIN_INSECURE, Defaults.ADMIN_INSECURE);
        properties = loaded;
    }

    public synchronized void saveConfig(final Map<String, String> values) throws IOException {
        Properties updated = getProperties();
        values.forEach((key, value) -> updated.setProperty(key, StringUtil.emptyIfNull(value)));
        Properties persisted = (Properties) updated.clone();
        persisted.setProperty(TOKEN, scramble(updated.getProperty(TOKEN, "")));

        Path config = getConfigFile();
        Path temp = Files.createTempFile(config.getParent(), "ptai-plugin-", ".properties");
        try {
            PropertiesUtil.storeProperties(persisted, temp.toFile(), "PT AI");
            try {
                Files.move(temp, config, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(temp, config, StandardCopyOption.REPLACE_EXISTING);
            }
            properties = updated;
        } finally {
            Files.deleteIfExists(temp);
        }
    }

    public String getValue(String key) {
        return properties.getProperty(key, "");
    }

    public Properties getProperties() {
        return (Properties) properties.clone();
    }

    public static List<String> getAllowedServerUrls(final Properties settings) {
        List<String> urls = new ArrayList<>(ServerUrlAllowlist.parse(settings.getProperty(ALLOWED_SERVER_URLS)));
        String globalUrl = settings.getProperty(URL);
        if (ServerUrlAllowlist.isValid(globalUrl)) {
            urls.add(globalUrl.trim());
        }

        return urls.stream().filter(ServerUrlAllowlist::isValid).distinct().collect(Collectors.toCollection(ArrayList::new));
    }

    public static boolean isServerUrlAllowed(final Properties settings, final String url) {
        return ServerUrlAllowlist.contains(getAllowedServerUrls(settings), url);
    }

    private String scramble(String value) {
        return StringUtil.isEmpty(value) ? value : EncryptUtil.scramble(value);
    }

    private String unscramble(String value) {
        return StringUtil.isEmpty(value) ? value : EncryptUtil.unscramble(value);
    }
}
