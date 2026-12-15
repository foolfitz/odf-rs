/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/*
 * C ABI of the odfvalidator product, implemented by the odfvalidator-capi
 * static library. Hand-written: keep it in step with
 * crates/odfvalidator-capi/src/lib.rs.
 *
 * Threads: a validator is created, used and freed on one thread. A call on
 * it from any other thread is refused (an undetermined report, or nothing
 * for odfv_validator_free), except odfv_cancel. Reports hold only plain data
 * and are not bound to a thread, but one report must not be freed while
 * another thread still reads it.
 *
 * Strings: every path is UTF-8. A const char * returned by a report getter
 * is borrowed from the report and stays valid until odfv_report_free.
 *
 * Panics never cross this boundary: each entry point catches them and
 * answers with an undetermined report (cause VALIDATOR_PANIC), NULL, or 0.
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
#define ODFV_UNDETERMINED_NOT_ODF 2 /* the package's media type is not an ODF one; never produced in this version */

/* odfv_validate_path's conformance */
#define ODFV_CONFORMANCE_STRICT   0 /* conforming document (the ODF Toolkit validator's -c, not its -s) */
#define ODFV_CONFORMANCE_EXTENDED 1 /* extended conforming document (-e): foreign elements and attributes filtered out first */

/* odfv_validate_path's force_version. Only ODFV_FORCE_VERSION_NONE is supported in this version. */
#define ODFV_FORCE_VERSION_NONE 0  /* validate against the version the document declares */
#define ODFV_FORCE_VERSION_1_1  11
#define ODFV_FORCE_VERSION_1_2  12
#define ODFV_FORCE_VERSION_1_3  13
#define ODFV_FORCE_VERSION_1_4  14

/* odfv_diagnostic.severity */
#define ODFV_SEVERITY_ERROR   0
#define ODFV_SEVERITY_WARNING 1

/* odfv_diagnostic.region */
#define ODFV_REGION_OTHER    0 /* neither of the two below; every diagnostic in this version */
#define ODFV_REGION_MANIFEST 1 /* META-INF/manifest.xml */
#define ODFV_REGION_MIMETYPE 2 /* the mimetype entry */

typedef struct odfv_diagnostic {
    const char *code;     /* for example "ODF_SCHEMA_INVALID"; never NULL */
    const char *message;  /* never NULL */
    const char *part;     /* package part, for example "content.xml"; NULL if none */
    const char *cause;    /* machine-readable detail; NULL if none */
    uint32_t    line;     /* 1-based; 0 if unknown */
    uint32_t    column;   /* 1-based; 0 if unknown */
    int         severity; /* ODFV_SEVERITY_* */
    int         region;   /* ODFV_REGION_* */
} odfv_diagnostic;

/* The version of this header. odfv_version() always starts with "odfvalidator " ODFV_VERSION ";". */
#define ODFV_VERSION "0.1.0"

/*
 * Creates a validator bound to the calling thread. Returns NULL only if
 * creation itself fails.
 *
 * Development only, until the schemas are embedded: reads the environment
 * variable ODFVALIDATOR_DEV_SCHEMA_ROOT once, here. Its value must be the
 * absolute path of an odf-rs checkout (holding schemas/schema-lock.json and
 * schemas/odf/). Unset, empty or relative means no schemas: every
 * validation is then undetermined with ODF_SCHEMA_ASSET_MISSING (cause
 * SCHEMA_ROOT_UNSET). There is no fallback to the current directory or an
 * install directory.
 */
odfv_validator *odfv_validator_new(void);

/*
 * Frees a validator. NULL is a no-op. From a thread other than the creating
 * one it does nothing: the validator is leaked, not freed. Must not run
 * concurrently with odfv_cancel on the same validator.
 */
void odfv_validator_free(odfv_validator *validator);

/*
 * Validates the file at utf8_path. Always returns a report, which the caller
 * frees with odfv_report_free; every failure is an undetermined report whose
 * diagnostics say why (code ODF_VALIDATOR_FAILURE with a cause such as
 * WRONG_THREAD, PATH_NOT_UTF8, SOURCE_OPEN_FAILED or VALIDATOR_PANIC).
 *
 * conformance:   ODFV_CONFORMANCE_STRICT or ODFV_CONFORMANCE_EXTENDED.
 * force_version: ODFV_FORCE_VERSION_*. Only ODFV_FORCE_VERSION_NONE is
 *                supported in this version; any other value gives an
 *                undetermined report, cause FORCE_VERSION_UNSUPPORTED.
 * deadline_ms:   time budget for this call in milliseconds, counted from
 *                entry; 0 means the fixed default (60 seconds). It is checked
 *                between steps, and the schema run on one XML part is not
 *                interrupted, so the call can return later than the budget.
 *                A call found over budget gives an undetermined report.
 */
odfv_report *odfv_validate_path(odfv_validator *validator, const char *utf8_path,
                                int conformance, int force_version, uint32_t deadline_ms);

/*
 * Cancels the validation currently running on validator; it then returns an
 * undetermined report. The only function that may be called from another
 * thread. A cancel while no validation runs has no effect and is not
 * remembered. The caller must make sure it cannot run concurrently with, or
 * after, odfv_validator_free on the same validator.
 * Takes effect at the next such check. Not async-signal-safe: do not call it
 * from a signal handler.
 */
void odfv_cancel(odfv_validator *validator);

/* ODFV_STATUS_*. NULL gives ODFV_STATUS_UNDETERMINED. */
int odfv_report_status(const odfv_report *report);

/* ODFV_UNDETERMINED_*. NULL gives ODFV_UNDETERMINED_OTHER. */
int odfv_report_undetermined_kind(const odfv_report *report);

/*
 * The ODF version the root document declares, as the validator resolved it,
 * for example "1.3"; force_version does not change it. NULL if it was not
 * established (in this version: whenever the report is undetermined).
 */
const char *odfv_report_odf_version(const odfv_report *report);

/*
 * The package media type. NULL if it was not established (in this version:
 * whenever the report is undetermined).
 */
const char *odfv_report_mimetype(const odfv_report *report);

/*
 * The generator text from the root document's meta.xml, unchanged. NULL if
 * there is none or it was not established. Always NULL in this version.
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
 * "odfvalidator " ODFV_VERSION "; engine <engine>". Fields after the first
 * ';' are informational and can change. Static; do not free.
 */
const char *odfv_version(void);

#ifdef __cplusplus
}
#endif

#endif /* ODFVALIDATOR_H */
