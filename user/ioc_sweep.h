/*
 * ioc_sweep.h - Bounded on-disk IOC file sweep.
 *
 * Walks a set of directory roots iteratively (explicit stack, no recursion),
 * streams SHA-256 over every eligible file, and reports files whose digest
 * matches an indicator from an operator-supplied threat-intel feed. This is
 * the standalone "did any file on this host match the new intel?" responder
 * workflow: no EventBus, no config, no rules, no alert chain, no globals and
 * no logging side effects. It is usable from a console one-shot (see
 * RunIocSweepCli) as well as from the agent.
 *
 * Boundaries and policy (mirrors file_reputation's path policy):
 *   - The traversal is bounded by max_files (hard cap on processed file
 *     entries; the cap sentinel can add one to files_seen) and
 *     max_directories (hard cap on directory entries, including roots),
 *     max_file_bytes (larger files are counted, not read),
 *     max_depth (directory levels counted from each root; 1 = only the root
 *     itself; zero capacity options are rejected), and an optional cancel
 *     callback checked during enumeration and between file read chunks.
 *   - Reparse points (directories and files) are never followed or hashed
 *     when skip_reparse is set (default); with skip_reparse=false the
 *     operator explicitly allows following them, and cycles stay bounded by
 *     max_depth, max_directories and max_files. With the default, a reparse
 *     root is not swept.
 *   - Relative roots are resolved against the process working directory.
 *     UNC roots are skipped and counted as errors when skip_unc is set
 *     (default); setting it false explicitly permits read-only network reads.
 *     Device-path roots are always rejected as errors.
 *   - Files are opened read-only and deny concurrent write/delete sharing
 *     while their identity and contents are checked. Directory handles stay
 *     pinned on the DFS stack for each active subtree and deny write/delete
 *     sharing, preventing path replacement or reparse mutation mid-walk.
 *     The sweep never writes, deletes, or moves anything.
 *   - Permission and I/O failures are silent: they increment `errors` and
 *     the first ten affected paths are recorded (each truncated to MAX_PATH
 *     wide characters) in stats.sample_errors.
 *
 * Feed loading (LoadSha256Indicators) accepts the same JSON shape as
 * ThreatIntelDetector's feed:
 *   { "feed": "name", "indicators": [
 *       { "id": "TI-0001", "type": "sha256", "value": "<64 hex>",
 *         "confidence": "high", "source": "vendor" },
 *       { "id": "TI-0002", "type": "pattern", "value": "<2..512 hex>" } ] }
 * and also a top-level indicators array. Only the sha256 subset is returned;
 * entries of other types are ignored. id, type, and value are required;
 * other keys are tolerated. A malformed feed, an oversized (>4 MiB) feed, or
 * a feed with no usable sha256 indicator fails the whole load.
 *
 * Content-pattern indicators (type "pattern"; see LoadSweepIndicators and
 * IocSweepPatternIndicator) give hash-less intel a first-class sweep path:
 * when pattern indicators are supplied to RunIocSweep, the scan rides along
 * automatically in the SAME single read pass that feeds the SHA-256 — the
 * stream is also matched against every hex byte pattern (magic strings,
 * config markers) with a non-overlapping forward scan and cross-chunk carry,
 * semantics identical to response_triage.cpp's ScanFileForPatterns. A file
 * matches when its sha256 hits an indicator OR any pattern occurs in its
 * content; there is no separate CLI flag, a feed carrying patterns simply
 * enables the content scan. Oversized files are skipped whole (no pattern
 * scan either), and the process check remains hash-only.
 *
 * Running-process image check (RunIocProcessCheck, CLI --ioc-processes):
 * complements the on-disk sweep with the responder's "is anything infected
 * currently executing?" question. One process snapshot is taken, every image
 * path is resolved with query-only process access, and the ON-DISK image file
 * is hashed with the same SHA-256 (never the in-memory image), so the check
 * detects known-bad files that are currently mapped and executed — not
 * memory-only injection or hollowing. It is read-only end to end: it never
 * terminates, suspends, injects, or writes anything, keeps no global state,
 * and does not touch the alert chain or configuration.
 */
#ifndef EDR_IOC_SWEEP_H
#define EDR_IOC_SWEEP_H

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace edr {

struct IocSweepOptions {
    std::vector<std::wstring> roots;           /* directories to sweep */
    size_t max_files = 20000;                  /* hard cap on files visited */
    size_t max_directories = 10000;            /* includes roots and skipped dirs */
    uint64_t max_file_bytes = 64ull * 1024 * 1024; /* larger: counted, skipped */
    uint32_t max_depth = 8;                    /* must be >=1; 1 = each root */
    bool skip_reparse = true;                  /* never follow reparse points */
    bool skip_unc = true;                      /* UNC roots count as errors */
};

struct IocSweepIndicator {
    std::string id;                            /* non-empty feed indicator id */
    std::string sha256_hex;                    /* lowercase, 64 hex digits */
};

/* Content-pattern indicator: a hex-encoded byte pattern matched against
 * file CONTENT by the sweep. `hex` carries 2..512 hex characters (even
 * length, i.e. 1..256 bytes) normalized to lowercase by the feed loader. */
struct IocSweepPatternIndicator {
    std::string id;                            /* non-empty feed indicator id */
    std::string hex;                           /* lowercase, even-length hex */
};

struct IocSweepMatch {
    std::wstring path;
    uint64_t size_bytes = 0;
    std::string sha256_hex;                    /* lowercase, 64 hex digits */
    std::vector<std::string> ioc_ids;          /* unique, feed order */
    /* Pattern indicator ids whose byte pattern occurred in the file content
     * (>=1 occurrence; counts are not reported). Unique, feed order. Empty
     * when the sweep ran without pattern indicators or none of them hit. */
    std::vector<std::string> pattern_ids;
};

struct IocSweepStats {
    uint64_t files_seen = 0;            /* every file entry enumerated */
    uint64_t files_hashed = 0;
    uint64_t files_skipped_large = 0;
    uint64_t files_skipped_reparse = 0; /* reparse files AND directories */
    uint64_t dirs_seen = 0;             /* roots entered + directory entries */
    uint64_t errors = 0;                /* I/O, permission, rejected roots */
    uint64_t depth_skipped = 0;         /* directories beyond max_depth */
    uint64_t pattern_matches = 0;       /* files with >=1 pattern hit */
    bool invalid_options = false;
    bool file_cap_reached = false;
    bool directory_cap_reached = false;
    bool stopped_by_cancel = false;
    /* First ten error paths, each truncated to MAX_PATH characters. */
    std::vector<std::wstring> sample_errors;
};

struct IocSweepResult {
    IocSweepStats stats;
    std::vector<IocSweepMatch> matches;  /* capped by run_options.max_matches */
};

struct IocSweepRunOptions {
    size_t max_matches = 1000;   /* cap on result.matches; on_match sees all */
};

/* Runs the sweep. indicators are matched by lowercase sha256 value; entries
 * with the same value merge their ids into one match's ioc_ids. When
 * pattern_indicators is non-empty the same single read pass that feeds the
 * running SHA-256 also scans the content for every pattern (no extra I/O,
 * no separate flag): a file matches when its sha256 hits an indicator OR
 * any pattern occurs in its content, and pattern_ids lists the hitting
 * pattern ids (feed order, one entry per id). Files above max_file_bytes
 * are skipped whole, so neither hash nor pattern scan runs for them.
 * should_cancel is checked while enumerating entries and before each file
 * read chunk (null/empty = never cancel); returning true stops cleanly with
 * stopped_by_cancel. on_match, when set, is invoked for every match even
 * after result.matches reached max_matches. Callback exceptions propagate. */
/* Legacy sha-only entry point (pattern scanning disabled). */
IocSweepResult RunIocSweep(const IocSweepOptions& options,
                           const std::vector<IocSweepIndicator>& indicators,
                           const IocSweepRunOptions& run_options,
                           const std::function<bool()>& should_cancel,
                           const std::function<void(const IocSweepMatch&)>& on_match);

/* Full entry point: when pattern_indicators is non-empty the same single
 * read pass that feeds the running SHA-256 also scans the content for every
 * pattern (no extra I/O); a file matches when its sha256 hits an indicator
 * OR any pattern occurs in its content. Callers that want pure sha
 * semantics pass an explicitly empty vector. */
IocSweepResult RunIocSweep(const IocSweepOptions& options,
                           const std::vector<IocSweepIndicator>& indicators,
                           const IocSweepRunOptions& run_options,
                           const std::function<bool()>& should_cancel,
                           const std::function<void(const IocSweepMatch&)>& on_match,
                           const std::vector<IocSweepPatternIndicator>& pattern_indicators);

/* Minimal feed reader: parses the threat-intel feed JSON shape (bounded to
 * 4 MiB, same as the native detector) and returns only the sha256
 * indicators, normalized to lowercase hex. Duplicated (id, value) pairs are
 * collapsed; the same value under different ids is kept so the sweep can
 * merge them. Returns false and fills `error` when the file cannot be read,
 * exceeds 4 MiB, is not valid JSON of the expected shape, contains embedded
 * NUL or oversized values, or yields no sha256 indicator. */
bool LoadSha256Indicators(const std::string& feed_path,
                          std::vector<IocSweepIndicator>& out,
                          std::string& error);

/* Combined feed reader for the sweep: same JSON shape, 4 MiB bound and
 * strict rejection rules (embedded NUL, oversized ids/values, malformed
 * entries) as LoadSha256Indicators, but additionally extracts
 * "type":"pattern" entries into pattern_out. A pattern value must be 2..512
 * hex characters (even length, [0-9a-fA-F]) after trimming; it is
 * normalized to lowercase. Exact (id, value) duplicates collapse in both
 * lists, and mixed sha256/pattern feeds are fine. The load fails when the
 * feed yields NEITHER a sha256 NOR a pattern indicator (the "no usable
 * indicator" rule); a feed with only pattern indicators succeeds and
 * leaves sha_out empty. */
bool LoadSweepIndicators(const std::string& feed_path,
                         std::vector<IocSweepIndicator>& sha_out,
                         std::vector<IocSweepPatternIndicator>& pattern_out,
                         std::string& error);

/* ------------------------------------------------------------------ */
/* Running-process image check.                                        */
/* ------------------------------------------------------------------ */

/* One entry of the process snapshot as delivered by an IIocProcessSource. */
struct IocProcessEntry {
    uint32_t pid = 0;
    /* Full image path; empty when the process could not be opened (query
     * access denied) or the path was not resolvable. */
    std::wstring image_path;
    /* Process creation time in 100ns FILETIME ticks; 0 when unavailable. */
    uint64_t create_time_100ns = 0;
};

/* Process-enumeration seam so the check runs headless against fakes (same
 * pattern as response_triage's ITriagePlatform). Tests inject fake process
 * lists whose image paths point at real files; production uses
 * NativeIocProcessSource. */
class IIocProcessSource {
public:
    virtual ~IIocProcessSource() = default;
    /* Delivers one entry per snapshot process (Toolhelp32 order); a sink
     * returning false stops enumeration early. Returns false and sets
     * `error` (Win32 error code) when the snapshot cannot be created or
     * read. */
    virtual bool EnumerateProcesses(
        const std::function<bool(const IocProcessEntry&)>& sink,
        uint32_t& error) = 0;
};

/* Real Windows source: one Toolhelp32 snapshot, OpenProcess with
 * PROCESS_QUERY_LIMITED_INFORMATION only (never VM_READ/WRITE, TERMINATE or
 * SUSPEND), QueryFullProcessImageNameW and GetProcessTimes. The agent's own
 * process is enumerated like any other entry (it is data). */
class NativeIocProcessSource final : public IIocProcessSource {
public:
    bool EnumerateProcesses(
        const std::function<bool(const IocProcessEntry&)>& sink,
        uint32_t& error) override;
};

struct IocProcessCheckOptions {
    uint32_t max_processes = 4096;          /* scan cap, mirrors triage */
    uint64_t max_image_bytes = 64ull*1024*1024;
    bool skip_reparse = true;               /* never hash reparse-point images */
};

struct IocProcessMatch {
    std::wstring image_path;
    uint32_t pid = 0;
    uint64_t create_time_100ns = 0;
    std::string sha256_hex;                    /* empty for too_large entries */
    std::vector<std::string> ioc_ids;          /* unique, feed order */
    /* size_bytes omitted when the image was too large to hash: */
    bool too_large = false;
};

struct IocProcessCheckStats {
    uint64_t processes_seen = 0;        /* every snapshot entry delivered */
    uint64_t images_hashed = 0;
    uint64_t images_skipped_large = 0;
    uint64_t images_skipped_reparse = 0;
    uint64_t errors = 0;                /* unopenable, unresolved, I/O */
    uint64_t system_idle_skipped = 0;   /* pid 0 (System Idle) entries */
    bool cap_reached = false;
    bool stopped_by_cancel = false;
    /* First ten error paths (when a path is known), each truncated to
     * MAX_PATH wide characters. Pids are never recorded here. */
    std::vector<std::wstring> sample_errors;
};

struct IocProcessCheckResult {
    IocProcessCheckStats stats;
    std::vector<IocProcessMatch> matches;
};

/* Answers "did any RUNNING process's on-disk image match the IOC hashes?".
 * The on-disk image file is hashed (never the in-memory image), so the
 * check detects known-bad files that are currently mapped and executed —
 * not memory-only injection or hollowing. Purely read-only: query-only
 * process handles, read-only file handles; never terminates, suspends, or
 * writes anything; no alert chain, no config.
 *
 * Per process: pid 0 (System Idle) is counted in system_idle_skipped.
 * Processes that cannot be opened or whose image path cannot be resolved
 * count as errors. Images are opened read-only (FILE_READ_DATA, sharing
 * READ|DELETE) and, with skip_reparse set (default), never hashed when the
 * opened handle is a reparse point. Images above max_image_bytes are not
 * hashed; they are listed in matches with too_large=true and an empty
 * sha256_hex/ioc_ids so the operator can see which running images could
 * not be verified. The scan stops cleanly at max_processes with cap_reached
 * (a zero option scans nothing and reports cap_reached). should_cancel
 * (null/empty = never) is checked between processes and between read
 * chunks; a true return stops cleanly with stopped_by_cancel. On a
 * completed run every seen process lands in exactly one of
 * system_idle_skipped / images_hashed / images_skipped_large /
 * images_skipped_reparse / errors. Matches are sorted by create time, then
 * pid (the image path breaks ties a single snapshot cannot produce). A
 * failed snapshot counts as one error. Matching merges indicator ids by
 * lowercase sha256 value exactly like RunIocSweep. */
IocProcessCheckResult RunIocProcessCheck(const IocProcessCheckOptions& options,
                                         const std::vector<IocSweepIndicator>& indicators,
                                         const std::function<bool()>& should_cancel);

/* Same check over an injected process source (test seam). Non-const like
 * response_triage's ITriagePlatform& parameters. */
IocProcessCheckResult RunIocProcessCheckWithSource(
    const IocProcessCheckOptions& options, IIocProcessSource& source,
    const std::vector<IocSweepIndicator>& indicators,
    const std::function<bool()>& should_cancel);

/* Renders one process-check report line — the exact bytes RunIocSweepCli
 * appends to the report file, minus the trailing newline: a JSON object with
 * "kind":"process", image_path, pid, create_time_100ns (quoted string, so
 * 64-bit ticks survive JSON consumers), sha256 (empty for too-large
 * images), ioc_ids, and too_large. Exposed so callers and tests can
 * validate the report shape without stdio. */
std::string FormatIocProcessMatchLine(const IocProcessMatch& match);

/* One-shot CLI convenience used by main.cpp (--ioc-scan). Loads the feed
 * (LoadSweepIndicators: sha256 plus optional "type":"pattern" entries; no
 * new flag — a feed carrying patterns enables the content scan), runs the
 * sweep once, prints a single JSON summary object to stdout, and writes one
 * JSON object per match to report_path (when non-empty; the file is
 * truncated). File match lines carry "kind":"file"; pattern-only matches
 * report the file's actual "sha256" with "ioc_ids":[] and the hitting
 * "pattern_ids":[...], and files hitting both lists carry both. When the
 * feed carries pattern indicators the stdout summary additionally gains
 * "pattern_indicators":N and "pattern_matches":N; a feed without patterns
 * keeps the summary and report lines byte-identical to the sha256-only
 * format. With check_processes set, the running-process image check
 * (RunIocProcessCheck with default options, hash-only as before) runs after
 * the directory sweep: its matches are appended to the same report file
 * with "kind":"process" and the stdout summary gains processes_seen,
 * process_images_hashed and process_matches. Never performs response
 * actions. Returns the process exit code: 0 = sweep ran (regardless of
 * matches), 2 = invalid arguments or an unreadable/invalid feed or report
 * path. A failing process snapshot is reported through the summary stats,
 * never as an exit code. */
struct IocSweepCliOptions {
    std::vector<std::wstring> roots;
    std::string feed_path;
    std::string report_path;         /* empty = no report file */
    size_t max_files = 20000;
    size_t max_directories = 10000;
    uint64_t max_file_mb = 64;       /* converted to bytes internally */
    /* When true, the running-process image check (RunIocProcessCheck with
     * default options) runs after the directory sweep: process matches are
     * appended to the same report file with "kind":"process" (file match
     * lines carry "kind":"file") and the stdout summary gains
     * processes_seen, process_images_hashed and process_matches. */
    bool check_processes = false;
};

int RunIocSweepCli(const IocSweepCliOptions& cli);

} /* namespace edr */

#endif /* EDR_IOC_SWEEP_H */
