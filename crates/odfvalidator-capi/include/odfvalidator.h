/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/*
 * C ABI of the odfvalidator product, implemented by the odfvalidator-capi
 * static library. Hand-written: keep it in step with
 * crates/odfvalidator-capi/src/lib.rs.
 *
 * Threads: any thread may create, use and free a validator. Validation does
 * not run on the calling thread: each validator owns one thread of its own,
 * with a fixed stack of 8 MiB, and odfv_validate_path hands the work to it
 * and waits for the report. odfv_validate_path opens the file on the
 * calling thread first; calls on one validator whose file is open run one
 * after another, in the order they arrive. A caller blocked in the open
 * (for example on a FIFO without a writer) does not hold up later calls. A
 * validator starts its thread when it is created, so a validator per call
 * costs a thread start. Reports hold only plain data and are not bound to a
 * thread, but one report must not be freed while another thread still reads
 * it.
 *
 * Strings: every path is UTF-8. A const char * returned by a report getter
 * is borrowed from the report and stays valid until odfv_report_free.
 *
 * Panics never cross this boundary: each entry point catches them and
 * answers with an undetermined report (cause VALIDATOR_PANIC), NULL, or 0.
 * A panic on a validator's own thread is caught there and answered the
 * same way. This library installs its own Rust panic hook on the first
 * call into this library made outside a Rust panic hook (a call from a
 * thread that is already panicking skips the install); caught panics print
 * nothing while it stays installed.
 * Stack overflow and out-of-memory are not caught; they end the process.
 *
 * Decide on the integers only: status, undetermined kind, severity, region.
 * The code, cause and message strings and the JSON are for display and logs,
 * and their wording can change.
 * Every returned string is NUL-terminated UTF-8.
 * A report does not depend on its validator and stays valid after
 * odfv_validator_free. Different validators can be used on different threads
 * at the same time.
 */
#ifndef ODFVALIDATOR_H
#define ODFVALIDATOR_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct odfv_validator odfv_validator;
typedef struct odfv_report    odfv_report;

/* odfv_report_status. 0 is the value a caller must not act on. */
#define ODFV_STATUS_UNDETERMINED 0
#define ODFV_STATUS_VALID        1
#define ODFV_STATUS_INVALID      2

/* odfv_report_undetermined_kind */
#define ODFV_UNDETERMINED_NONE    0 /* the status is not ODFV_STATUS_UNDETERMINED */
#define ODFV_UNDETERMINED_OTHER   1 /* any cause that has no value of its own below */
#define ODFV_UNDETERMINED_NOT_ODF 2 /* the package's media type is not an ODF one */

/* odfv_validate_path's conformance */
#define ODFV_CONFORMANCE_STRICT   0 /* conforming document (the ODF Toolkit validator's -c, not its -s) */
#define ODFV_CONFORMANCE_EXTENDED 1 /* extended conforming document (-e): foreign elements and attributes filtered out first */

/* odfv_validate_path's force_version */
#define ODFV_FORCE_VERSION_NONE 0  /* validate against the version the document declares */
#define ODFV_FORCE_VERSION_1_0  10
#define ODFV_FORCE_VERSION_1_1  11
#define ODFV_FORCE_VERSION_1_2  12
#define ODFV_FORCE_VERSION_1_3  13
#define ODFV_FORCE_VERSION_1_4  14

/* odfv_diagnostic.severity */
#define ODFV_SEVERITY_ERROR   0
#define ODFV_SEVERITY_WARNING 1

/* odfv_diagnostic.region */
#define ODFV_REGION_OTHER    0 /* neither of the two below */
#define ODFV_REGION_MANIFEST 1 /* META-INF/manifest.xml */
#define ODFV_REGION_MIMETYPE 2 /* the mimetype entry */

typedef struct odfv_diagnostic {
    const char *code;     /* for example "ODF_SCHEMA_INVALID"; never NULL */
    const char *message;  /* never NULL. For a schema error, the validation
                             engine's own wording when the engine gave one:
                             it may quote the document (element and attribute
                             names, attribute values, text), is at most 512
                             bytes and holds no control characters and no
                             line or paragraph separators (U+2028, U+2029).
                             Otherwise a fixed sentence, for example for a
                             manifest refused before the engine runs */
    const char *part;     /* package part, for example "content.xml"; NULL if none */
    const char *cause;    /* machine-readable detail; NULL if none */
    uint32_t    line;     /* 1-based; 0 if unknown */
    uint32_t    column;   /* 1-based; 0 if unknown */
    int         severity; /* ODFV_SEVERITY_* */
    int         region;   /* ODFV_REGION_* */
} odfv_diagnostic;

/* The version of this header. odfv_version() always starts with "odfvalidator " ODFV_VERSION ";". */
#define ODFV_VERSION "0.5.2"

/*
 * Creates a validator and starts its own thread. Returns NULL only if
 * creation fails, including when the thread cannot be started. The ODF
 * schemas are built into the library; a validator compiles each schema the
 * first time it needs it and keeps it until it is freed, except that a
 * panic caught on its thread outside the schema engine drops every
 * compiled schema, and each is compiled again when next needed.
 */
odfv_validator *odfv_validator_new(void);

/*
 * Frees a validator and waits for its thread to end. NULL is a no-op. Any
 * thread may call it, but it must not run concurrently with any other call
 * on the same validator, and no call on it may start afterwards.
 */
void odfv_validator_free(odfv_validator *validator);

/*
 * Validates the file at utf8_path on the validator's own thread; the calling
 * thread waits for it. The file is opened, and checked to be a regular
 * file, on the calling thread first, so a relative path is taken from the
 * calling thread's working directory at the call, and a FIFO without a
 * writer blocks the calling thread in the open. Always returns a report,
 * which the caller frees with odfv_report_free. An undetermined report
 * carries one diagnostic that says why: for example ODF_MIMETYPE_NOT_ODF
 * when the package is not an ODF package, a ZIP or XML code when it cannot
 * be read, or ODF_VALIDATOR_FAILURE with a cause such as PATH_NOT_UTF8,
 * SOURCE_OPEN_FAILED, VALIDATOR_PANIC or WORKER_UNAVAILABLE (the file
 * opened, but the validator's thread is gone) when the validator itself
 * could not run. Branch on the
 * status and the undetermined kind, not on the code.
 *
 * Sizes, CRC-32 and deflate completeness are checked only for the entries
 * the report reads: mimetype, the manifest, the root document's content,
 * styles, meta and settings, and those of the sub-documents it validates.
 * The other entries are not decoded or checked against their sizes and
 * CRC-32, but the raw ZIP pass may still read their bytes, and a failure to
 * read them stops validation. A valid report does not mean that every entry
 * can be decoded.
 *
 * conformance:   ODFV_CONFORMANCE_STRICT or ODFV_CONFORMANCE_EXTENDED.
 * force_version: ODFV_FORCE_VERSION_*. ODFV_FORCE_VERSION_1_0 to _1_4
 *                select the schemas of that version, whatever the document
 *                declares; any value other than the six gives an
 *                undetermined report, cause FORCE_VERSION_UNSUPPORTED.
 * deadline_ms:   time budget for this call in milliseconds, counted from
 *                entry, so time spent waiting behind another call on the
 *                same validator counts; 0 means the fixed default (60
 *                seconds). It is checked between steps, and the schema run
 *                on one XML part is not interrupted, so the call can return
 *                later than the budget. A call found over budget gives an
 *                undetermined report.
 */
odfv_report *odfv_validate_path(odfv_validator *validator, const char *utf8_path,
                                int conformance, int force_version, uint32_t deadline_ms);

/*
 * Cancels the validation currently running on validator's thread; that call
 * then returns an undetermined report. Calls waiting behind it are not
 * cancelled. A cancel while no validation runs has no effect and is not
 * remembered. Any thread may call it, but the caller must make sure it
 * cannot run concurrently with, or after, odfv_validator_free on the same
 * validator.
 * Takes effect at the next such check. Not async-signal-safe: do not call it
 * from a signal handler.
 */
void odfv_cancel(odfv_validator *validator);

/* ODFV_STATUS_*. NULL gives ODFV_STATUS_UNDETERMINED. */
int odfv_report_status(const odfv_report *report);

/* ODFV_UNDETERMINED_*. NULL gives ODFV_UNDETERMINED_OTHER. */
int odfv_report_undetermined_kind(const odfv_report *report);

/*
 * The ODF version the root document declares, for example "1.3";
 * force_version does not change it. NULL if the document declares none, or
 * if validation stopped before the declaration was read. Unless
 * force_version forces a version, a document that declares none, or an
 * empty one, is validated against the ODF 1.1 schemas.
 */
const char *odfv_report_odf_version(const odfv_report *report);

/*
 * The package media type as read, also when the report is undetermined
 * because it is not an ODF media type. NULL if it was not established or is
 * not UTF-8.
 */
const char *odfv_report_mimetype(const odfv_report *report);

/*
 * The generator text from the root document's meta.xml, with leading and
 * trailing white space removed; otherwise unchanged. NULL if there is none
 * or it was not established.
 */
const char *odfv_report_generator(const odfv_report *report);

/* The number of diagnostics. NULL gives 0. */
size_t odfv_report_diagnostic_count(const odfv_report *report);

/*
 * Fills *out with diagnostic index. Returns 0, or -1 (leaving *out
 * untouched) for a NULL argument or an index out of range.
 */
int odfv_report_diagnostic(const odfv_report *report, size_t index, odfv_diagnostic *out);

/*
 * The whole report as JSON, for debugging. Free it with odfv_string_free.
 * NULL gives NULL. The format is not part of this interface.
 */
char *odfv_report_to_json(const odfv_report *report);

/* Frees a report. NULL is a no-op. */
void odfv_report_free(odfv_report *report);

/* Frees a string from odfv_report_to_json. NULL is a no-op. */
void odfv_string_free(char *text);

/*
 * "odfvalidator " ODFV_VERSION "; engine <engine>; schemas <lock revision>".
 * Fields after the first ';' are informational and can change. Static; do
 * not free.
 */
const char *odfv_version(void);

#ifdef __cplusplus
}
#endif

#endif /* ODFVALIDATOR_H */
