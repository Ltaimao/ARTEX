#!/bin/sh
# nuclei-fp-scan — fingerprint-first nuclei scan for ARTEX workers.
#
# Usage: nuclei-fp-scan <target-url> [output.jsonl] [extra nuclei flags...]
#
# 1. Fingerprints the target (httpx -tech-detect, whatweb fallback) and maps
#    the detected stack to nuclei tags.
# 2. Runs nuclei with only those tags plus the generic web checks
#    (misconfig/exposure/default-login) and the generic fuzz templates
#    (http/vulnerabilities/generic + http/fuzzing x xss/sqli/lfi/rce/ssti/ssrf).
# 3. Falls back to a FULL nuclei scan when no fingerprint is found, so a
#    missed fingerprint can never silently drop coverage. The fallback is on
#    by default; set NUCLEI_FP_NO_FULL_FALLBACK=1 to skip it instead (the
#    scan then reports mode=skipped, hits=0 and exits 0 — the caller decides
#    what an un-fingerprinted target means; a skipped scan proves nothing).
# 4. Prints one NUCLEI_FP_SCAN summary line (mode/tags/templates/duration/hits).
#
# Worker-network notes (measured 2026-12-05 against DVWA):
# - A task worker reaches the target ONLY through the egress proxy
#   ($HTTP_PROXY); direct connections fail. The proxy is passed to
#   nuclei/httpx with -proxy when the env var is set.
# - nuclei's own resolver cannot resolve single-label hostnames (it queries
#   public resolvers and loses the race to Docker DNS, then skips the target
#   as "unresponsive permanently"), so the host is resolved with getent first
#   and nuclei is pointed at the IP.
#   Do NOT re-add a -H "Host: <name>" override: measured 2026-12-06, it
#   breaks detection — dvwa-default-login and http-missing-security-headers
#   return 0 hits with it and fire without it (nuclei already sets Host
#   from the template/URL; the extra -H produces a duplicate Host header
#   and Apache answers 400). The IP URL alone is sufficient for DVWA
#   (default vhost). Name-based vhosts behind a shared IP are a known
#   limitation of the IP-URL path; the hostname-URL fallback (getent
#   fails in task workers) keeps the Host header intact there.
# - httpx needs an explicit port in the URL (http://dvwa/ fails,
#   http://dvwa:80/ works).
# - nuclei templates are baked into the worker image twice: the writable
#   copy at $HOME/nuclei-templates and a root-owned read-only copy at
#   /opt/nuclei-templates-baked. This script uses ONLY the baked copy
#   (via $NUCLEI_TEMPLATES, default /opt/nuclei-templates-baked) and
#   passes it to every nuclei call with -t — it never relies on nuclei's
#   default template directory. Template updates are NEVER attempted at
#   runtime: the egress proxy blocks github.com from task workers, so an
#   update can never succeed — and nuclei's update wipes the template
#   directory first, so a failed update destroys the baked templates
#   (seen live 2026-12-05/06: worker-11's $HOME/nuclei-templates ended
#   up empty, and every scan then failed with no-nuclei-templates).
#   Missing/few templates are a loud fatal error at startup, never a
#   silent retry: the script counts *.yaml under $TPL_DIR and exits 2
#   unless there are at least 10,000.
# - Through the egress proxy, nuclei finishes ~98% of its requests in
#   ~10-15 s and then stalls ~140 s on a handful of straggler requests
#   (same scan direct takes 8 s for 297 templates, 130 s full; via proxy
#   156 s for 297 templates, independent of -timeout/-retries/-ni and of
#   IP-vs-hostname/-r). Hits are written to the JSONL incrementally, so each
#   nuclei call is wrapped in `timeout` (1200 s main scan, 120 s generic
#   fuzzers) to bound the stall; a timeout keeps the hits found so far and
#   is reported as truncated=... in the summary line.
#   1200 s, not 300 s: a filtered run through the egress proxy takes ~300 s
#   for ~2,500 templates when run alone (task 12 live-worker DVWA scan:
#   358 s total), but six concurrent triage scans push run1 to ~950 s:
#   nuclei fires ~7,000 requests in a ~60 s burst, then stalls ~121 s
#   seven times on straggler requests (egress audit, task 20:
#   7,029 reqs in 61 s, then 7 gaps of ~121 s). The 300 s bound killed
#   every run (tasks 14-19); the 900 s bound still missed by ~50 s
#   (tasks 20-25, scan 954-963 s, all truncated=run1). 1200 s clears the
#   measured ~950-1000 s with headroom; the triage Exec budget (25 min)
#   covers fingerprint + 1200 s run1 + 120 s run2.
#
# Measured on DVWA (nuclei v3.11.1, templates v10.5.4, -c 25):
#   full scan      130s  24 hits (11,734 templates loaded)
#   filtered (this script)  54s  19 hits (2,754 templates)
#   the 5 hits dropped are info-level fingerprint/discovery templates
#   (tech-detect, waf-detect, robots-txt) whose job httpx already does;
#   critical/high/medium hits are unchanged (dvwa-default-login,
#   dvwa-setup, configuration-listing).

# Generic web checks that run in every filtered scan: misconfiguration,
# exposure and default-login templates are the ones that actually detect
# things on custom apps (cookie flags, missing headers, exposed files,
# default credentials). The vuln-class fuzzers (xss/sqli/lfi/rce/ssti/ssrf)
# run separately against the small generic/fuzzing template directories, not
# against the thousands of product-specific templates carrying those tags.
BASE_TAGS="misconfig exposure default-login"
VULN_TAGS="xss sqli lfi rce ssti ssrf"
GENERIC_DIRS="http/vulnerabilities/generic http/fuzzing"

TARGET=${1:-}
OUT=${2:-nuclei-fp.jsonl}
if [ $# -ge 2 ]; then shift 2; elif [ $# -eq 1 ]; then shift 1; fi
# Remaining "$@" are extra nuclei flags (e.g. -rate-limit 2 -c 1).

if [ -z "$TARGET" ]; then
    echo "usage: nuclei-fp-scan <target-url> [output.jsonl] [extra nuclei flags...]" >&2
    exit 2
fi

START=$(date +%s)
CONC=${NUCLEI_FP_CONCURRENCY:-25}
RATE_ARGS=""
if [ -n "${NUCLEI_FP_RATE_LIMIT:-}" ]; then RATE_ARGS="-rate-limit $NUCLEI_FP_RATE_LIMIT"; fi
PROXY=${HTTP_PROXY:-${http_proxy:-}}
PROXY_ARGS=""
if [ -n "$PROXY" ]; then PROXY_ARGS="-proxy $PROXY"; fi

# --- Normalize the URL: scheme + explicit port + path. ---
U=$TARGET
case "$U" in
    http://*|https://*) ;;
    *) U="http://$U" ;;
esac
SCHEME=${U%%://*}
REST=${U#*://}
case "$REST" in
    */*) HOSTPORT=${REST%%/*}; UPATH="/${REST#*/}" ;;
    *) HOSTPORT=$REST; UPATH="/" ;;
esac
case "$HOSTPORT" in
    *:*) UHOST=${HOSTPORT%%:*}; UPORT=${HOSTPORT##*:} ;;
    *) UHOST=$HOSTPORT; UPORT="" ;;
esac
if [ -z "$UPORT" ]; then
    if [ "$SCHEME" = "https" ]; then UPORT=443; else UPORT=80; fi
fi
NORM_URL="$SCHEME://$UHOST:$UPORT$UPATH"

# --- Templates must exist (baked into the image, root-owned read-only).
# NEVER attempt a template update here: the egress proxy blocks
# github.com, so it can never succeed, and nuclei wipes the template
# directory before re-downloading — a failed update destroys the baked
# templates (live 2026-12-05/06: worker-11's template dir ended up
# empty). Missing or suspiciously few templates are a loud fatal error.
TPL_DIR=${NUCLEI_TEMPLATES:-/opt/nuclei-templates-baked}
TPL_MIN=10000
TPL_COUNT=0
if [ -d "$TPL_DIR" ]; then
    TPL_COUNT=$(find "$TPL_DIR" -name '*.yaml' 2>/dev/null | wc -l | tr -d ' ')
fi
if [ "$TPL_COUNT" -lt "$TPL_MIN" ]; then
    echo "nuclei-fp-scan: FATAL: only $TPL_COUNT nuclei templates at $TPL_DIR (need >= $TPL_MIN); baked templates missing or wiped — not attempting any update (egress blocks github.com)" >&2
    echo "NUCLEI_FP_SCAN mode=error tags=none techs=none templates=$TPL_COUNT duration_s=0 scan_s=0 hits=0 output=$OUT error=no-nuclei-templates" >&2
    exit 2
fi

# --- Fingerprint: httpx -tech-detect first, whatweb fallback. ---
FP_JSON="$OUT.fp.json"
TECHS_FILE=$(mktemp)
trap 'rm -f "$TECHS_FILE"' EXIT INT TERM
timeout 90 httpx -u "$NORM_URL" -tech-detect -json -silent -follow-redirects -timeout 60 $PROXY_ARGS -o "$FP_JSON" > /dev/null 2>&1 || true
if [ -s "$FP_JSON" ]; then
    python3 -c '
import json, sys
try:
    for line in open(sys.argv[1]):
        line = line.strip()
        if not line:
            continue
        try:
            d = json.loads(line)
        except Exception:
            continue
        for t in d.get("tech") or []:
            print(t)
except Exception:
    pass
' "$FP_JSON" 2>/dev/null > "$TECHS_FILE" || true
fi
if [ ! -s "$TECHS_FILE" ]; then
    WW_JSON="$OUT.ww.json"
    timeout 120 whatweb --log-json="$WW_JSON" --no-errors -q "$NORM_URL" >/dev/null 2>&1 || true
    if [ -s "$WW_JSON" ]; then
        python3 -c '
import json, sys
try:
    d = json.load(open(sys.argv[1]))
except Exception:
    sys.exit(0)
if isinstance(d, dict):
    d = [d]
for row in d:
    if not isinstance(row, dict):
        continue
    plugins = row.get("plugins") or {}
    for name in plugins:
        print(name)
' "$WW_JSON" 2>/dev/null > "$TECHS_FILE" || true
    fi
fi

# --- Map detected tech names to nuclei tags (case-insensitive substring). ---
TAG_LIST=" "
add_tag() {
    case "$TAG_LIST" in
        *" $1 "*) ;;
        *) TAG_LIST="$TAG_LIST$1 " ;;
    esac
}
TECHS_SEEN=""
while IFS= read -r TECH; do
    [ -z "$TECH" ] && continue
    TECHS_SEEN="$TECHS_SEEN$TECH; "
    LOW=$(printf '%s' "$TECH" | tr 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' 'abcdefghijklmnopqrstuvwxyz')
    case "$LOW" in
        *php*) add_tag php ;;
    esac
    case "$LOW" in
        *apache*) add_tag apache ;;
    esac
    case "$LOW" in
        *nginx*) add_tag nginx ;;
    esac
    case "$LOW" in
        *wordpress*) add_tag wordpress ;;
    esac
    case "$LOW" in
        *joomla*) add_tag joomla ;;
    esac
    case "$LOW" in
        *drupal*) add_tag drupal ;;
    esac
    case "$LOW" in
        *laravel*) add_tag laravel ;;
    esac
    case "$LOW" in
        *django*) add_tag django ;;
    esac
    case "$LOW" in
        *flask*) add_tag flask ;;
    esac
    case "$LOW" in
        *rails*|*ruby*) add_tag rails ;;
    esac
    case "$LOW" in
        *asp.net*|*aspnet*) add_tag aspnet ;;
    esac
    case "$LOW" in
        *iis*) add_tag iis ;;
    esac
    case "$LOW" in
        *tomcat*) add_tag tomcat ;;
    esac
    case "$LOW" in
        *jboss*) add_tag jboss ;;
    esac
    case "$LOW" in
        *weblogic*) add_tag weblogic ;;
    esac
    case "$LOW" in
        *websphere*) add_tag websphere ;;
    esac
    case "$LOW" in
        *mysql*) add_tag mysql ;;
    esac
    case "$LOW" in
        *postgres*) add_tag postgresql ;;
    esac
    case "$LOW" in
        *mssql*|*microsoft*sql*) add_tag mssql ;;
    esac
    case "$LOW" in
        *oracle*) add_tag oracle ;;
    esac
    case "$LOW" in
        *mongo*) add_tag mongodb ;;
    esac
    case "$LOW" in
        *redis*) add_tag redis ;;
    esac
    case "$LOW" in
        *elastic*) add_tag elastic ;;
    esac
    case "$LOW" in
        *jenkins*) add_tag jenkins ;;
    esac
    case "$LOW" in
        *gitlab*) add_tag gitlab ;;
    esac
    case "$LOW" in
        *grafana*) add_tag grafana ;;
    esac
    case "$LOW" in
        *dvwa*) add_tag dvwa ;;
    esac
done < "$TECHS_FILE"

# --- Resolve the host to an IP for nuclei (see header notes). ---
SCAN_URL=$NORM_URL
RESOLVED=$(getent hosts "$UHOST" 2>/dev/null | awk '{print $1; exit}')
if [ -n "$RESOLVED" ] && [ "$RESOLVED" != "$UHOST" ]; then
    SCAN_URL="$SCHEME://$RESOLVED:$UPORT$UPATH"
fi

count_templates() {
    # $1 = tags csv (empty = all); $2... = template dirs relative to $TPL_DIR.
    # Always points nuclei at $TPL_DIR explicitly with -t; never relies on
    # nuclei's default template directory.
    CTAGS=$1
    shift
    if [ "$#" -gt 0 ]; then
        TDIR_ARGS=""
        for d in "$@"; do TDIR_ARGS="$TDIR_ARGS -t $TPL_DIR/$d"; done
        # shellcheck disable=SC2086
        nuclei -tags "$CTAGS" $TDIR_ARGS -tl -silent -duc 2>/dev/null | wc -l
    elif [ -n "$CTAGS" ]; then
        nuclei -tags "$CTAGS" -t "$TPL_DIR" -tl -silent -duc 2>/dev/null | wc -l
    else
        nuclei -t "$TPL_DIR" -tl -silent -duc 2>/dev/null | wc -l
    fi
}

# run_nuclei <timeout_s> <tag> <nuclei args...>: bounded nuclei run. Exit
# 124 (timeout) is NOT fatal — hits are already in the output file — it only
# marks TRUNCATED. Any other non-zero exit fails the scan.
TRUNCATED="none"
run_nuclei() {
    TO_S=$1; TO_TAG=$2; shift 2
    # shellcheck disable=SC2086
    timeout "$TO_S" nuclei "$@" > /dev/null 2>>"$OUT.nuclei.err"
    RC=$?
    if [ $RC -eq 124 ]; then
        echo "nuclei-fp-scan: nuclei hit the ${TO_S}s bound ($TO_TAG); keeping hits found so far" >&2
        TRUNCATED=$TO_TAG
        return 0
    fi
    return $RC
}

# --- Run nuclei: filtered (tech tags + generic checks + generic fuzzers),
# --- or full when the fingerprint came back empty. ---
: > "$OUT.nuclei.err"
if [ "$TAG_LIST" = " " ]; then
    if [ -n "${NUCLEI_FP_NO_FULL_FALLBACK:-}" ]; then
        # Full-scan fallback switched off: no fingerprint, no scan. Report
        # skipped (not an error) so the caller can fail open to manual/LLM
        # work instead of treating an unscanned target as clean.
        echo "NUCLEI_FP_SCAN mode=skipped tags=none techs=none templates=$TPL_COUNT duration_s=$(( $(date +%s) - START )) scan_s=0 hits=0 truncated=none output=$OUT error=no-fingerprint-full-fallback-off" >&2
        exit 0
    fi
    MODE=full
    TAGS_CSV="all"
    TECHS_CSV="none"
    TEMPLATES=$(count_templates "")
    S1=$(date +%s)
    # shellcheck disable=SC2086
    run_nuclei 1200 full -u "$SCAN_URL" -t "$TPL_DIR" -jsonl -o "$OUT" -silent -duc -c "$CONC" $RATE_ARGS $PROXY_ARGS "$@" || {
        echo "NUCLEI_FP_SCAN mode=error tags=all techs=none templates=$TEMPLATES duration_s=$(( $(date +%s) - START )) scan_s=0 hits=0 output=$OUT error=nuclei-failed" >&2
        exit 1
    }
    E1=$(date +%s)
    SCAN_S=$((E1 - S1))
else
    MODE=filtered
    for t in $BASE_TAGS; do add_tag "$t"; done
    TAGS_CSV=$(printf '%s' "$TAG_LIST" | tr -s ' ' | tr ' ' ',' | sed 's/^,//;s/,$//')
    TECHS_CSV=$(printf '%s' "$TECHS_SEEN" | tr 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' 'abcdefghijklmnopqrstuvwxyz' | tr ';' ',' | sed 's/, */,/g;s/^ *//;s/ *$//;s/,$//;s/ /-/g')
    [ -z "$TECHS_CSV" ] && TECHS_CSV="none"
    VULN_CSV=$(printf '%s' "$VULN_TAGS" | tr ' ' ',')
    T1=$(count_templates "$TAGS_CSV")
    T2=$(count_templates "$VULN_CSV" $GENERIC_DIRS)
    TEMPLATES=$((T1 + T2))
    S1=$(date +%s)
    # shellcheck disable=SC2086
    run_nuclei 1200 run1 -u "$SCAN_URL" -t "$TPL_DIR" -tags "$TAGS_CSV" -jsonl -o "$OUT" -silent -duc -c "$CONC" $RATE_ARGS $PROXY_ARGS "$@" || {
        echo "NUCLEI_FP_SCAN mode=error tags=$TAGS_CSV techs=$TECHS_CSV templates=$TEMPLATES duration_s=$(( $(date +%s) - START )) scan_s=0 hits=0 output=$OUT error=nuclei-failed" >&2
        exit 1
    }
    # Generic fuzz templates: tiny directories, vuln-class tags only.
    GEN_OUT="$OUT.generic"
    TDIR_ARGS=""
    for d in $GENERIC_DIRS; do TDIR_ARGS="$TDIR_ARGS -t $TPL_DIR/$d"; done
    # shellcheck disable=SC2086
    run_nuclei 120 run2 -u "$SCAN_URL" -tags "$VULN_CSV" $TDIR_ARGS -jsonl -o "$GEN_OUT" -silent -duc -c "$CONC" $RATE_ARGS $PROXY_ARGS "$@" || true
    if [ -s "$GEN_OUT" ]; then cat "$GEN_OUT" >> "$OUT"; fi
    rm -f "$GEN_OUT"
    E1=$(date +%s)
    SCAN_S=$((E1 - S1))
fi

HITS=0
[ -f "$OUT" ] && HITS=$(wc -l < "$OUT" | tr -d ' ')
DUR=$(( $(date +%s) - START ))
echo "NUCLEI_FP_SCAN mode=$MODE tags=$TAGS_CSV techs=$TECHS_CSV templates=$TEMPLATES duration_s=$DUR scan_s=$SCAN_S hits=$HITS truncated=$TRUNCATED output=$OUT"
exit 0
