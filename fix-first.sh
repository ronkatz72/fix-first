#!/usr/bin/env bash
#
# Runs fix-first with today's CISA KEV catalog and EPSS scores.
#
#   ./fix-first.sh semgrep.sarif trivy.sarif
#
# Downloads the two data files into a cache directory once a day, then runs the jar with
# --kev and --epss pointing at them. Every argument is passed on unchanged, so all of
# fix-first's own options work as usual. If you pass --kev or --epss yourself, the script
# does not add its own.
#
# The data is never read from the current directory: in CI that is usually the repository
# being scanned, and files there should not be able to change the ranking.
#
# Environment:
#   FIX_FIRST_JAR      path to the jar      (default: target/fix-first.jar next to this script)
#   FIX_FIRST_CACHE    data file directory  (default: $XDG_CACHE_HOME/fix-first, else ~/.cache/fix-first)
#   FIX_FIRST_OFFLINE  set to 1 to never download; cached files are used if present
#   FIX_FIRST_KEV_URL, FIX_FIRST_EPSS_URL
#                      HTTPS mirrors of the data files, for networks that cannot reach the sources

set -euo pipefail

readonly KEV_URL="${FIX_FIRST_KEV_URL:-https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json}"
readonly EPSS_URL="${FIX_FIRST_EPSS_URL:-https://epss.empiricalsecurity.com/epss_scores-current.csv.gz}"
readonly MAX_AGE_MINUTES=$((24 * 60))
# Same limit as the tool applies when it reads a KEV file. The real files are a few MB.
readonly MAX_DOWNLOAD_BYTES=$((50 * 1024 * 1024))

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
jar="${FIX_FIRST_JAR:-$script_dir/target/fix-first.jar}"
cache="${FIX_FIRST_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/fix-first}"

warn() { printf 'fix-first.sh: %s\n' "$*" >&2; }
die() { warn "$*"; exit 3; }

command -v java >/dev/null 2>&1 || die "java not found; fix-first needs Java 21 or later"
[[ -f "$jar" ]] || die "jar not found at $jar; build it with './mvnw package' or set FIX_FIRST_JAR"

# Did the caller already choose a KEV or EPSS file? Only options before "--" count, and
# --epss-threshold is a different option.
user_kev=0
user_epss=0
for arg in "$@"; do
    [[ "$arg" == "--" ]] && break
    case "$arg" in
        --kev | --kev=*) user_kev=1 ;;
        --epss | --epss=*) user_epss=1 ;;
    esac
done

# Prints nothing and returns 0 when the file is younger than MAX_AGE_MINUTES.
is_fresh() {
    [[ -f "$1" ]] && [[ -z "$(find "$1" -mmin "+$MAX_AGE_MINUTES" 2>/dev/null)" ]]
}

# fetch URL FILE: downloads over HTTPS only, size and time limited, to a temporary file
# first so an interrupted download never replaces a good cached copy. The temporary file is
# in the same directory, so mv is a rename. curl runs without --remote-time, so the file's
# modification time is the download time, which is what the daily freshness check needs.
# mv replaces a symlink at the target path; it never writes through it.
fetch() {
    local url="$1" target="$2" tmp
    tmp="$(mktemp "$target.XXXXXX")"
    if curl --silent --show-error --fail --location \
            --proto '=https' --proto-redir '=https' --tlsv1.2 \
            --max-time 120 --max-filesize "$MAX_DOWNLOAD_BYTES" \
            --output "$tmp" "$url"; then
        mv -f "$tmp" "$target"
        return 0
    fi
    rm -f "$tmp"
    return 1
}

# ensure NAME URL FILE: makes FILE current, or explains what will be used instead.
# Returns 1 when no file is available at all.
ensure() {
    local name="$1" url="$2" file="$3"
    if is_fresh "$file"; then
        return 0
    fi
    if [[ "${FIX_FIRST_OFFLINE:-0}" == "1" ]]; then
        if [[ -f "$file" ]]; then
            warn "offline: using cached $name data older than a day ($file)"
            return 0
        fi
        warn "offline and no cached $name data; ranking without it"
        return 1
    fi
    if fetch "$url" "$file"; then
        return 0
    fi
    if [[ -f "$file" ]]; then
        warn "could not download $name data; using the cached copy older than a day ($file)"
        return 0
    fi
    die "could not download $name data from $url and there is no cached copy. Set FIX_FIRST_OFFLINE=1 to rank without it."
}

mkdir -p "$cache"
intel_args=()
if [[ $user_kev == 0 ]] && ensure "CISA KEV" "$KEV_URL" "$cache/kev.json"; then
    intel_args+=(--kev "$cache/kev.json")
fi
if [[ $user_epss == 0 ]] && ensure "EPSS" "$EPSS_URL" "$cache/epss.csv.gz"; then
    intel_args+=(--epss "$cache/epss.csv.gz")
fi

# The ${a[@]+...} form keeps an empty array working under "set -u" in bash 3.2 (macOS).
exec java -jar "$jar" ${intel_args[@]+"${intel_args[@]}"} "$@"
