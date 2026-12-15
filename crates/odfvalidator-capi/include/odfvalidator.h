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

/* odfv_report_status */
#define ODFV_STATUS_VALID        0
#define ODFV_STATUS_INVALID      1
#define ODFV_STATUS_UNDETERMINED 2

/* odfv_validate_path's conformance */
#define ODFV_CONFORMANCE_STRICT   0
#define ODFV_CONFORMANCE_EXTENDED 1 /* foreign elements and attributes filtered out first */

/* odfv_diagnostic.severity */
#define ODFV_SEVERITY_ERROR   0
#define ODFV_SEVERITY_WARNING 1

typedef struct odfv_diagnostic {
    const char *code;    /* for example "ODF_SCHEMA_INVALID"; never NULL */
    const char *message; /* never NULL */
    const char *part;    /* package part, for example "content.xml"; NULL if none */
    const char *region;  /* always NULL in this version */
    const char *cause;   /* machine-readable detail; NULL if none */
    uint32_t    line;    /* 1-based; 0 if unknown */
    uint32_t    column;  /* 1-based; 0 if unknown */
    int         severity; /* ODFV_SEVERITY_* */
} odfv_diagnostic;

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
 * force_version: must be 0 (validate against the version the document
 *                declares). Any other value is not supported yet and gives
 *                an undetermined report, cause FORCE_VERSION_UNSUPPORTED.
 * deadline_ms:   wall-clock limit for this call; 0 means the fixed default
 *                (60 seconds).
 */
odfv_report *odfv_validate_path(odfv_validator *validator, const char *utf8_path,
                                int conformance, int force_version, uint32_t deadline_ms);

/*
 * Cancels the validation currently running on validator; it then returns an
 * undetermined report. The only function that may be called from another
 * thread. A cancel while no validation runs has no effect and is not
 * remembered. The caller must make sure it cannot run concurrently with, or
 * after, odfv_validator_free on the same validator.
 */
void odfv_cancel(odfv_validator *validator);

/* ODFV_STATUS_*. NULL gives ODFV_STATUS_UNDETERMINED. */
int odfv_report_status(const odfv_report *report);

/* The ODF version validated against, for example "1.3". NULL when undetermined. */
const char *odfv_report_odf_version(const odfv_report *report);

/* The package media type. NULL when undetermined. */
const char *odfv_report_mimetype(const odfv_report *report);

/* The generator named in meta.xml. Always NULL in this version. */
const char *odfv_report_generator(const odfv_report *report);

/* The number of diagnostics. NULL gives 0. */
size_t odfv_report_diagnostic_count(const odfv_report *report);

/*
 * Fills *out with diagnostic index. Returns 0, or -1 (leaving *out
 * untouched) for a NULL argument or an index out of range.
 */
int odfv_report_diagnostic(const odfv_report *report, size_t index, odfv_diagnostic *out);

/* The whole report as JSON, for debugging. Free it with odfv_string_free. NULL gives NULL. */
char *odfv_report_to_json(const odfv_report *report);

/* Frees a report. NULL is a no-op. */
void odfv_report_free(odfv_report *report);

/* Frees a string from odfv_report_to_json. NULL is a no-op. */
void odfv_string_free(char *text);

/* "odfvalidator <version>; engine <engine>". Static; do not free. */
const char *odfv_version(void);

#ifdef __cplusplus
}
#endif

#endif /* ODFVALIDATOR_H */
