package com.ptsecurity.appsec.ai.ee.scan.sources;

public enum SourceSyntax {
    GITIGNORE,
    ANT;

    public static SourceSyntax fromString(final String value) {
        return GITIGNORE.name().equals(value) ? GITIGNORE : ANT;
    }
}
