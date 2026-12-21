package io.github.ronkatz72.fixfirst.packages;

import io.github.ronkatz72.fixfirst.model.Finding;

import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The package ecosystem of a dependency finding: {@code maven}, {@code npm} and so on.
 *
 * <p>The scanner's own statement comes first, when its message makes one (Grype names the
 * package type, Checkmarx One the package manager). Otherwise the name of the manifest tells:
 * a finding in {@code pom.xml} is about Maven. When neither does, the ecosystem is unknown, and
 * the package is then only grouped with an identical name, never with a similar one.
 */
final class Ecosystem {

    /** Grype: "A High vulnerability in java-archive package: lib, version 1.2.3 was found at: ...". */
    private static final Pattern GRYPE = Pattern.compile("vulnerability in (\\S+) package:");

    /** Checkmarx One SCA: "Maven-org.example:lib-1.2.3 (CVE-2024-1234)". */
    private static final Pattern CHECKMARX = Pattern.compile("^([A-Za-z]+)-.+-\\d[^\\s()]*\\s+\\((?:CVE|GHSA|Cx)");

    /** Grype's package types, only those that are an ecosystem of a package registry. */
    private static final Map<String, String> GRYPE_TYPES = Map.ofEntries(
            Map.entry("java-archive", "maven"),
            Map.entry("jenkins-plugin", "maven"),
            Map.entry("npm", "npm"),
            Map.entry("python", "pypi"),
            Map.entry("go-module", "go"),
            Map.entry("gem", "rubygems"),
            Map.entry("rust-crate", "cargo"),
            Map.entry("dotnet", "nuget"),
            Map.entry("php-composer", "packagist"));

    /** Checkmarx One's package managers, lower case. */
    private static final Map<String, String> CHECKMARX_MANAGERS = Map.ofEntries(
            Map.entry("maven", "maven"),
            Map.entry("npm", "npm"),
            Map.entry("pypi", "pypi"),
            Map.entry("pip", "pypi"),
            Map.entry("nuget", "nuget"),
            Map.entry("go", "go"),
            Map.entry("golang", "go"),
            Map.entry("rubygems", "rubygems"),
            Map.entry("cargo", "cargo"),
            Map.entry("composer", "packagist"),
            Map.entry("packagist", "packagist"));

    private static final Map<String, String> MANIFESTS = Map.ofEntries(
            Map.entry("pom.xml", "maven"),
            Map.entry("build.gradle", "maven"),
            Map.entry("build.gradle.kts", "maven"),
            Map.entry("gradle.lockfile", "maven"),
            Map.entry("package.json", "npm"),
            Map.entry("package-lock.json", "npm"),
            Map.entry("npm-shrinkwrap.json", "npm"),
            Map.entry("yarn.lock", "npm"),
            Map.entry("pnpm-lock.yaml", "npm"),
            Map.entry("requirements.txt", "pypi"),
            Map.entry("pipfile.lock", "pypi"),
            Map.entry("poetry.lock", "pypi"),
            Map.entry("go.mod", "go"),
            Map.entry("go.sum", "go"),
            Map.entry("cargo.lock", "cargo"),
            Map.entry("gemfile.lock", "rubygems"),
            Map.entry("composer.lock", "packagist"),
            Map.entry("packages.lock.json", "nuget"),
            Map.entry("packages.config", "nuget"));

    private Ecosystem() {
    }

    static Optional<String> of(Finding f) {
        String message = f.message() == null ? "" : f.message().strip();
        Matcher grype = GRYPE.matcher(message);
        if (grype.find() && GRYPE_TYPES.containsKey(grype.group(1))) {
            return Optional.of(GRYPE_TYPES.get(grype.group(1)));
        }
        Matcher checkmarx = CHECKMARX.matcher(message);
        if (checkmarx.find() && CHECKMARX_MANAGERS.containsKey(checkmarx.group(1).toLowerCase(Locale.ROOT))) {
            return Optional.of(CHECKMARX_MANAGERS.get(checkmarx.group(1).toLowerCase(Locale.ROOT)));
        }
        String ecosystem = MANIFESTS.get(fileName(f.location().uri()).toLowerCase(Locale.ROOT));
        if (ecosystem == null && fileName(f.location().uri()).toLowerCase(Locale.ROOT).endsWith(".csproj")) {
            ecosystem = "nuget";
        }
        return Optional.ofNullable(ecosystem);
    }

    /** The last part of a path or URI, for either kind of slash. */
    static String fileName(String uri) {
        if (uri == null) {
            return "";
        }
        int cut = Math.max(uri.lastIndexOf('/'), uri.lastIndexOf('\\'));
        return uri.substring(cut + 1);
    }
}
