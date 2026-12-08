package com.ptsecurity.appsec.ai.ee.utils.ci.integration.aictl;

import com.ptsecurity.appsec.ai.ee.scan.sources.Transfer;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.utils.FileCollector;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class AictlSourceUploadTest {
    @TempDir
    Path temp;

    @Test
    @DisplayName("A file reference in the includes field restricts selection to the file's rules")
    void includeFileUsesItsOwnRules() throws IOException {
        Path includeFile = Files.createFile(temp.resolve("scan.include"));
        Transfer transfer = Transfer.builder().includes("@file:scan.include").useDefaultExcludes(true).build();

        AictlSourceUpload upload = AictlSourceUpload.fromTransfer(temp.toFile(), transfer);

        assertTrue(upload.getIncludes().isEmpty());
        assertEquals(Arrays.asList(includeFile.toRealPath().toString()), upload.getIncludeFiles());
        assertTrue(upload.getExcludes().contains(Transfer.DEFAULT_EXCLUDES));
        assertTrue(upload.getExcludes().containsAll(Arrays.asList(FileCollector.defaultExcludes())));
    }

    @Test
    @DisplayName("An include file path is relative to the checkout")
    void rejectsPathsOutsideCheckout() {
        Transfer includes = Transfer.builder().includes("@file:../scan.include").build();
        Transfer excludes = Transfer.builder().excludes("@file:" + temp.resolve("scan.exclude")).build();

        assertThrows(IOException.class, () -> AictlSourceUpload.fromTransfer(temp.toFile(), includes));
        assertThrows(IOException.class, () -> AictlSourceUpload.fromTransfer(temp.toFile(), excludes));
    }

    @Test
    @DisplayName("Gitignore upload uses the first set and leaves Ant-specific settings available")
    void retainsAntSettings() throws IOException {
        Transfer first = Transfer.builder().includes("*.pl").removePrefix("src").flatten(true).build();
        Transfer second = Transfer.builder().includes("*.pm").build();
        List<Transfer> transfers = Arrays.asList(first, second);

        AictlSourceUpload upload = AictlSourceUpload.fromTransfer(temp.toFile(), AictlSourceUpload.firstTransfer(transfers));

        assertEquals(Arrays.asList("*.pl"), upload.getIncludes());
        assertEquals("src", first.getRemovePrefix());
        assertTrue(first.isFlatten());
        assertEquals(Arrays.asList(first, second), transfers);
    }
}
