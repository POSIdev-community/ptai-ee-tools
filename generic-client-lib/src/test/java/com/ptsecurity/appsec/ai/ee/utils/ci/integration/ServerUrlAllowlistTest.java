package com.ptsecurity.appsec.ai.ee.utils.ci.integration;

import com.ptsecurity.appsec.ai.ee.utils.ci.integration.utils.ServerUrlAllowlist;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class ServerUrlAllowlistTest {
    @Test
    void matchesConfiguredEndpoint() {
        List<String> urls = ServerUrlAllowlist.parse(" https://scan.example/ptai/  \r\n\r\nhttps://other.example:8443 ");
        assertEquals(2, urls.size());
        assertTrue(ServerUrlAllowlist.contains(urls, "https://SCAN.example/ptai"));
        assertTrue(ServerUrlAllowlist.contains(urls, "https://other.example:8443/"));
        assertFalse(ServerUrlAllowlist.contains(urls, "https://scan.example"));
        assertFalse(ServerUrlAllowlist.contains(urls, "https://other.example"));
        assertFalse(ServerUrlAllowlist.contains(urls, "http://scan.example/ptai"));
        assertFalse(ServerUrlAllowlist.contains(urls, "https://unlisted.example/ptai"));
    }

    @Test
    void requiresAnHttpServerUrl() {
        assertTrue(ServerUrlAllowlist.isValid("http://localhost:9000"));
        assertFalse(ServerUrlAllowlist.isValid(""));
        assertFalse(ServerUrlAllowlist.isValid("scan.example"));
        assertFalse(ServerUrlAllowlist.isValid("file:///data"));
        assertFalse(ServerUrlAllowlist.isValid("https://scan.example?option=value"));
        assertFalse(ServerUrlAllowlist.isValid("https://scan.example:65536"));
    }
}
