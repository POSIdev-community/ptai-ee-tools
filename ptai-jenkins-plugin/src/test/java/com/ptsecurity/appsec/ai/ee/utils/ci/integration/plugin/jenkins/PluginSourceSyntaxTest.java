package com.ptsecurity.appsec.ai.ee.utils.ci.integration.plugin.jenkins;

import hudson.util.XStream2;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;

import static org.junit.jupiter.api.Assertions.*;

class PluginSourceSyntaxTest {
    private static Plugin step() {
        return new Plugin(null, null, null, null, null, null, false, false, new ArrayList<>());
    }

    private static Plugin reload(Plugin plugin) {
        XStream2 xml = new XStream2();
        return (Plugin) xml.fromXML(xml.toXML(plugin));
    }

    @Test
    void keepsBothSyntaxesAcrossSaves() {
        Plugin plugin = step();
        plugin.setSourceSyntax("GITIGNORE");
        plugin.setGitignoreTransfer(new Transfer("*.java", "generated/", "", false, false, ";"));
        plugin.getTransfers().add(new Transfer());

        plugin = reload(plugin);
        plugin.setSourceSyntax("ANT");
        plugin.getTransfers().set(0, new Transfer("src/**/*.xml", "**/test/**", "src", true, true, ","));
        plugin.getTransfers().add(new Transfer("docs/**", "", "", false, true, ","));

        plugin = reload(plugin);
        plugin.setSourceSyntax("GITIGNORE");
        assertEquals(1, plugin.activeTransfers().size());
        Transfer gitignore = plugin.activeTransfers().get(0);
        assertEquals("*.java", gitignore.getIncludes());
        assertEquals("generated/", gitignore.getExcludes());
        assertEquals(";", gitignore.getPatternSeparator());
        assertFalse(gitignore.isUseDefaultExcludes());

        plugin = reload(plugin);
        plugin.setSourceSyntax("ANT");
        assertEquals(2, plugin.activeTransfers().size());
        Transfer ant = plugin.activeTransfers().get(0);
        assertEquals("src/**/*.xml", ant.getIncludes());
        assertEquals("**/test/**", ant.getExcludes());
        assertEquals(",", ant.getPatternSeparator());
        assertTrue(ant.isUseDefaultExcludes());
        assertTrue(ant.isFlatten());
        assertEquals("src", ant.getRemovePrefix());
        assertEquals("docs/**", plugin.activeTransfers().get(1).getIncludes());
    }

    @Test
    void readsLegacyTransfersWithoutSharingTheEditableInstance() {
        Plugin plugin = step();
        Transfer original = new Transfer("*.pl", "*.tmp", "src", true, false, ";");
        plugin.getTransfers().add(original);
        assertSame(original, plugin.activeTransfers().get(0));

        plugin.setSourceSyntax("GITIGNORE");
        assertEquals("*.pl", plugin.activeTransfers().get(0).getIncludes());
        Transfer gitignore = plugin.getGitignoreTransfer();
        assertFalse(gitignore.isFlatten());
        gitignore.setIncludes("*.java");
        plugin.setGitignoreTransfer(gitignore);
        plugin.setSourceSyntax("ANT");
        assertEquals("*.pl", plugin.activeTransfers().get(0).getIncludes());
    }
}
