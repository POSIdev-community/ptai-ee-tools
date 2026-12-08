package com.ptsecurity.appsec.ai.ee.utils.ci.integration.utils;

import com.ptsecurity.appsec.ai.ee.scan.sources.Transfer;
import com.ptsecurity.appsec.ai.ee.scan.sources.Transfers;
import com.ptsecurity.appsec.ai.ee.utils.ci.integration.AbstractTool;
import com.ptsecurity.misc.tools.TempFile;
import com.ptsecurity.misc.tools.exceptions.GenericException;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NonNull;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.compress.archivers.ArchiveException;
import org.apache.commons.compress.archivers.zip.ZipArchiveEntry;
import org.apache.commons.compress.archivers.zip.ZipArchiveOutputStream;
import org.apache.commons.io.FilenameUtils;
import org.apache.commons.io.IOUtils;
import org.apache.commons.lang3.StringUtils;
import org.apache.tools.ant.DirectoryScanner;
import org.apache.tools.ant.Project;
import org.apache.tools.ant.types.FileSet;

import java.io.BufferedInputStream;
import java.io.File;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.text.DecimalFormat;
import java.util.*;

import static com.ptsecurity.misc.tools.helpers.CallHelper.call;
import static org.joor.Reflect.on;

@Slf4j
@RequiredArgsConstructor
public class FileCollector {

    /**
     * Need to get scanned directories list for debugging purposes, but
     * getScannedDirs is package-private method, so we need to use
     * reflection
     * @param ds Directory scanner that was used for file scanning
     * @return Array of scanned directories names
     */
    private String[] getScannedDirs(DirectoryScanner ds) {
        Set<String> res = on(ds).call ("getScannedDirs").get();
        return res.toArray(new String[0]);
    }

    @AllArgsConstructor
    @Getter
    public static class Entry {
        @NonNull
        private final Path path;
        @NonNull
        private final String entryName;
    }

    private final Transfers transfers;

    private final AbstractTool owner;

    public void collect(@NonNull final File dir, @NonNull final File zip) throws GenericException {
        List<Entry> fileEntries = collectFiles(dir);
        call(
                () -> packCollectedFiles(zip, sourceRoot(dir), fileEntries),
                "Collected files pack error");
    }

    public static File collect(Transfers transfers, final File dir, @NonNull AbstractTool owner) throws GenericException {
        File zip = TempFile.createFile().toFile();
        return collect(transfers, dir, zip, owner);
    }

    public static File collect(Transfers transfers, @NonNull final File dir, @NonNull final File zip, @NonNull AbstractTool owner) throws GenericException {
        return call(() -> {
            owner.fine("Environment variables:");
            final Map<String, String> environmentVariables = System.getenv();
            environmentVariables.keySet().stream().sorted().forEach(key -> owner.fine("%s = %s", key, environmentVariables.get(key)));
            owner.fine("Properties:");
            Properties properties = System.getProperties();
            properties.stringPropertyNames().forEach(key -> owner.fine("%s = %s", key, properties.getProperty(key)));

            owner.fine("Create file collector");
            FileCollector collector = new FileCollector(transfers, owner);

            if (!dir.exists() || !dir.canRead()) {
                String reason = "Unknown problem with source folder " + dir.getAbsolutePath();
                if (!dir.exists())
                    reason = "Source folder " + dir.getAbsolutePath() + " does not exist";
                else if (!dir.canRead())
                    reason = "Source folder " + dir.getAbsolutePath() + " can not be read";
                throw GenericException.raise("File collect failed", new IllegalArgumentException(reason));
            } else
                owner.info("Folder to collect files from is %s", dir.getAbsolutePath());
            owner.info("Sources will be zipped to %s", zip.getAbsolutePath());
            List<Entry> fileEntries = collector.collectFiles(dir);
            if (fileEntries.isEmpty())
                throw new IllegalArgumentException("No files are match defined transfer settings");
            collector.packCollectedFiles(zip, sourceRoot(dir), fileEntries);
            owner.info("Zipped sources size is %s (%d bytes)", bytesToString(zip.length()), zip.length());
            return zip;
        }, "File collect failed");
    }

    public static File collectToFolder(
            Transfers transfers,
            @NonNull final File dir,
            @NonNull final File target,
            @NonNull final AbstractTool owner) throws GenericException {
        return call(() -> {
            owner.fine("Create file collector");
            FileCollector collector = new FileCollector(transfers, owner);

            checkSourceFolder(dir, owner);
            owner.info("Sources will be staged to %s", target.getAbsolutePath());

            List<Entry> fileEntries = collector.collectFiles(dir);
            if (fileEntries.isEmpty()) {
                throw new IllegalArgumentException("No files are match defined transfer settings");
            }

            long size = collector.copyCollectedFiles(target, sourceRoot(dir), fileEntries);
            owner.info("Staged sources size is %s (%d bytes)", bytesToString(size), size);
            return target;
        }, "File collect failed");
    }

    private static void checkSourceFolder(@NonNull final File dir, @NonNull final AbstractTool owner) throws GenericException {
        if (!dir.exists() || !dir.canRead()) {
            String reason = "Unknown problem with source folder " + dir.getAbsolutePath();
            if (!dir.exists()) {
                reason = "Source folder " + dir.getAbsolutePath() + " does not exist";
            } else if (!dir.canRead()) {
                reason = "Source folder " + dir.getAbsolutePath() + " can not be read";
            }

            throw GenericException.raise("File collect failed", new IllegalArgumentException(reason));
        }
        owner.info("Folder to collect files from is %s", dir.getAbsolutePath());
    }

    private static Path sourceFolder(final File dir) {
        File absolute = dir.getAbsoluteFile();
        return (absolute.isDirectory() ? absolute : absolute.getParentFile()).toPath();
    }

    private static Path sourceRoot(final File dir) throws IOException {
        return sourceFolder(dir).toRealPath();
    }

    private Path resolveSource(final Path file, final Path root) {
        try {
            Path source = file.toRealPath();
            if (source.startsWith(root)) {
                return source;
            }
        } catch (IOException e) {
            verbose("Skip %s as its source cannot be resolved", file);
            return null;
        }
        verbose("Skip %s as its source is outside the checkout", file);
        return null;
    }

    private long copyCollectedFiles(@NonNull final File target, final Path sourceRoot, final List<Entry> files) throws IOException {
        Path root = target.toPath().toAbsolutePath().normalize();
        Files.createDirectories(root);
        long total = 0;

        for (Entry entry : files) {
            if (entry.entryName.isEmpty()) {
                continue;
            }

            Path destination = root.resolve(entry.entryName).toAbsolutePath().normalize();
            if (!destination.startsWith(root)) {
                verbose("Skip %s as its entry name %s escapes staging folder", entry.path, entry.entryName);
                continue;
            }

            Path source = resolveSource(entry.path, sourceRoot);
            if (source == null) {
                continue;
            }
            if (Files.isDirectory(source, LinkOption.NOFOLLOW_LINKS)) {
                Files.createDirectories(destination);
                continue;
            }
            if (!Files.isRegularFile(source, LinkOption.NOFOLLOW_LINKS)) {
                continue;
            }

            Files.createDirectories(destination.getParent());
            if (Files.exists(destination)) {
                verbose("Entry name %s is not unique, %s overwrites an already staged file", entry.entryName, entry.path);
            }

            try {
                Files.deleteIfExists(destination);
                Files.createLink(destination, source);
            } catch (IOException | UnsupportedOperationException e) {
                Files.copy(source, destination, StandardCopyOption.REPLACE_EXISTING, LinkOption.NOFOLLOW_LINKS);
            }
            if (!Files.isRegularFile(destination, LinkOption.NOFOLLOW_LINKS)) {
                Files.deleteIfExists(destination);
                continue;
            }

            total += Files.size(destination);
            verbose("File %s staged as %s", entry.path, entry.entryName);
        }

        return total;
    }

    private static final int MAX_DETAILS = 20;

    private void verboseCollectionDetails(String[] items, String prefix) {
        if (null == owner) return;
        if (null == items || 0 == items.length)
            verbose("=== %s list is empty ===", prefix);
        else {
            verbose("=== %s [%d] list begin ===", prefix, items.length);
            int total = Math.min(items.length, MAX_DETAILS);
            int pre = total >> 1;
            int post = total - pre;
            for (int i = 0 ; i < pre ; i++)
                verbose("%d: %s", i, items[i]);
            if (items.length != pre + post)
                verbose("... Skipping %d entries ...", items.length - pre - post);
            for (int i = items.length - post ; i < items.length ; i++)
                verbose("%d: %s", i, items[i]);
            verbose("==== %s [%d] list end ====", prefix, items.length);
        }
    }

    protected void verbose(String format, Object ... data) {
        if (null != owner) owner.fine(format, data);
    }

    public List<Entry> collectFiles(@NonNull final File dir) throws GenericException {
        verbose("collectFiles called for %s", dir.getAbsolutePath());
        List<Entry> res = new ArrayList<>();

        Transfers transfers = this.transfers;
        if (null == transfers) {
            log.debug("Transfers is null, use default transfers list");
            transfers = new Transfers().addTransfer(new Transfer());
        }

        for (Transfer transfer : transfers) {
            // Normalize prefix
            String removePrefix = Optional.ofNullable(
                    FilenameUtils.separatorsToUnix(
                            FilenameUtils.normalize(transfer.getRemovePrefix() + "/")))
                    .orElse("");
            if (!removePrefix.isEmpty() && '/' == removePrefix.charAt(0))
                removePrefix = removePrefix.substring(1);
            verbose("Pattern separator = %s", transfer.getPatternSeparator().isEmpty() ? "[empty]" : transfer.getPatternSeparator());
            verbose("Remove prefix = %s", removePrefix.isEmpty() ? "[empty]" : removePrefix);
            verbose("Includes = %s", transfer.getIncludes().isEmpty() ? "[empty]" : transfer.getIncludes());
            verbose("Use default excludes = %s", transfer.isUseDefaultExcludes());

            final FileSet fileSet = new FileSet();
            if (dir.isDirectory())
                fileSet.setDir(dir);
            else
                fileSet.setFile(dir);
            fileSet.setProject(new Project());
            if (null != transfer.getIncludes())
                for (String pattern : transfer.getIncludes().split(transfer.getPatternSeparator())) {
                    fileSet.createInclude().setName(pattern);
                    verbose("Include pattern = %s", pattern);
                }
            verbose("Excludes = %s", transfer.getExcludes().isEmpty() ? "[empty]" : transfer.getExcludes());
            if (null != transfer.getExcludes())
                for (String pattern : transfer.getExcludes().split(transfer.getPatternSeparator())) {
                    fileSet.createExclude().setName(pattern);
                    verbose("Exclude pattern = %s", pattern);
                }

            fileSet.setDefaultexcludes(transfer.isUseDefaultExcludes());
            fileSet.setFollowSymlinks(false);
            DirectoryScanner scanner = fileSet.getDirectoryScanner();
            String[] dirs = scanner.getIncludedDirectories();
            String[] files = scanner.getIncludedFiles();
            verboseCollectionDetails(files, "Included files");
            verboseCollectionDetails(getScannedDirs(scanner), "Scanned dirs");
            verboseCollectionDetails(scanner.getNotIncludedFiles(), "Not included files");
            verboseCollectionDetails(scanner.getDeselectedFiles(), "Deselected files");
            verboseCollectionDetails(scanner.getExcludedFiles(), "Excluded files");
            Path parentFolder = sourceFolder(dir);
            for (String item : dirs) {
                addEntry(res, transfer, parentFolder, removePrefix, parentFolder.resolve(item), true);
            }

            for (String item : files) {
                addEntry(res, transfer, parentFolder, removePrefix, parentFolder.resolve(item), false);
            }

            Path root = call(() -> sourceRoot(dir), "File collect failed");
            for (String item : scanner.getNotFollowedSymlinks()) {
                Path link = parentFolder.resolve(item);
                Path source = resolveSource(link, root);
                if (source != null && Files.isRegularFile(source, LinkOption.NOFOLLOW_LINKS)) {
                    addEntry(res, transfer, parentFolder, removePrefix, link, false);
                }
            }
        }
        return res;
    }

    private void addEntry(final List<Entry> entries, final Transfer transfer, final Path parentFolder,
                          final String removePrefix, final Path itemPath, final boolean directory) throws GenericException {
        String relativePath = itemPath.toUri().normalize().getPath();
        relativePath = StringUtils.removeStart(relativePath, parentFolder.toUri().normalize().getPath());
        String entryName;
        if (transfer.isFlatten()) {
            if (directory) return;
            entryName = itemPath.getFileName().toString();
        } else if (relativePath.equals(removePrefix)) {
            return;
        } else {
            if (!relativePath.startsWith(removePrefix)) {
                throw GenericException.raise("File collect failed", new IllegalArgumentException(
                        String.format("File's %s does not starts with prefix %s", relativePath, removePrefix)));
            }
            entryName = StringUtils.removeStart(relativePath, removePrefix);
        }
        entryName = StringUtils.removeStart(entryName, "/");
        verbose("File %s will be added as %s", itemPath, entryName);
        entries.add(new Entry(itemPath, entryName));
    }

    /*
    There's no need to create multipart Zip-archive during this stage as technically such an archive
    is a single-part archive splitted after creation. That may be checked by opening zip parts starting
    from 2: those files does not contain any headers.
    So if multipart file upload will be implemented, than it is easier to create single-part archive
    and "split" it immediately during upload
    This also means that there's no need to use Zip4J library: it does support multipart archives
    but doesn't allow us to use custom file names as custom file name may be passed only by
    ZipParameter.setFileNameInZip, but there's no way to pass array of ZipParameters into createSplitZipFile
    method.
     */
    private void packCollectedFiles(@NonNull final File zip, final Path sourceRoot, final List<Entry> files) throws IOException, ArchiveException {
        verbose("Pack collected files to %s", zip.getAbsolutePath());
        File destDir = zip.getParentFile();

        if (!destDir.exists()) {
            verbose("Destination folder %s doesn't exist, creating", destDir.getAbsolutePath());
            destDir.mkdirs();
        }
        OutputStream zfs = Files.newOutputStream(zip.toPath());
        ZipArchiveOutputStream as = new ZipArchiveOutputStream(zfs);
        verbose("Zip stream created");

        for (Entry entry : files) {
            verbose("Add %s file as %s to zip stream", entry.path, entry.entryName);
            Path source = resolveSource(entry.path, sourceRoot);
            if (source == null) {
                continue;
            }

            boolean directory = Files.isDirectory(source, LinkOption.NOFOLLOW_LINKS);
            if (!directory && !Files.isRegularFile(source, LinkOption.NOFOLLOW_LINKS)) {
                continue;
            }

            as.putArchiveEntry(new ZipArchiveEntry(entry.entryName));
            if (!directory) {
                try (BufferedInputStream is = new BufferedInputStream(Files.newInputStream(source, LinkOption.NOFOLLOW_LINKS))) {
                    int size = IOUtils.copy(is, as);
                    verbose("%s zipped", bytesToString(size));
                }
            }
            as.closeArchiveEntry();
            verbose("File %s added as %s", entry.path, entry.entryName);
        }
        verbose("Closing zip stream");
        as.finish();
        zfs.close();
    }

    private static final double LOG1024 = Math.log10(1024);

    public static String bytesToString(long byteCount) {
        String[] suf = new String[]{ "B", "KB", "MB", "GB", "TB", "PB", "EB" }; // Longs run out around EB
        if (0 == byteCount) return "0 " + suf[0];
        long bytes = Math.abs(byteCount);
        int idx = (int)(Math.floor(Math.log10(bytes) / LOG1024));
        double num = bytes / Math.pow(1024, idx);
        return (byteCount < 0 ? "-" : "") + new DecimalFormat("#.##").format(num) + " " + suf[idx];
    }

    public static String[] defaultExcludes() {
        return DirectoryScanner.getDefaultExcludes();
    }
}
