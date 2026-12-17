package com.ptsecurity.appsec.ai.ee.utils.ci.integration.utils;

import org.apache.commons.lang3.StringUtils;

import java.net.URI;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.stream.Collectors;

public final class ServerUrlAllowlist {
    private ServerUrlAllowlist() {
    }

    public static List<String> parse(final String value) {
        if (StringUtils.isBlank(value)) {
            return Collections.emptyList();
        }
        return Arrays.stream(value.split("\\R"))
                .map(String::trim)
                .filter(url -> !url.isEmpty())
                .collect(Collectors.toList());
    }

    public static boolean isValid(final String value) {
        return endpoint(value) != null;
    }

    public static boolean contains(final Iterable<String> urls, final String value) {
        URI candidate = endpoint(value);
        if (candidate == null) {
            return false;
        }

        for (String url : urls) {
            if (candidate.equals(endpoint(url))) {
                return true;
            }
        }
        return false;
    }

    private static URI endpoint(final String value) {
        if (StringUtils.isBlank(value)) {
            return null;
        }

        try {
            URI uri = URI.create(StringUtils.removeEnd(value.trim(), "/"));
            if (("https".equalsIgnoreCase(uri.getScheme()) || "http".equalsIgnoreCase(uri.getScheme()))
                    && uri.getHost() != null && uri.getPort() <= 65535
                    && uri.getRawUserInfo() == null && uri.getRawQuery() == null && uri.getRawFragment() == null) {
                return uri;
            }
        } catch (IllegalArgumentException e) {
            return null;
        }
        return null;
    }
}
