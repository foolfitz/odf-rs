/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* pthreads under -std=c11. */
#define _POSIX_C_SOURCE 200809L
/*
 * Smoke test of the odfvalidator C ABI, driven by scripts/capi-smoke.sh.
 *
 *   smoke expect <valid|invalid|undetermined|not-odf> <path> [<code>]
 *       Validates <path> (strict) and checks the status; not-odf is an
 *       undetermined status of kind ODFV_UNDETERMINED_NOT_ODF. invalid needs
 *       at least one diagnostic; <code>, if given, must be the first
 *       diagnostic's code.
 *   smoke same <path-a> <path-b>
 *       Both paths get the same status and the same diagnostic codes.
 *   smoke panic-then-valid <panic-path> <valid-path>
 *       Needs the panic-injection build. <panic-path> is undetermined with
 *       cause VALIDATOR_PANIC (the panic happens on the validator's own
 *       thread); the same validator then finds <valid-path> valid. The
 *       script also requires that nothing was written to stderr.
 *   smoke threads <valid-path>
 *       One validator created on the main thread, used from a second thread
 *       and freed on a third; <valid-path> is valid.
 *   smoke api <valid-path>
 *       Argument handling, forced versions, NULL handling and the version
 *       string. <valid-path> must be a valid ODF 1.4 document with a
 *       generator.
 *
 * Exit status 0 means every check held.
 */
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "odfvalidator.h"

/* The Rust side asserts the same layout (diagnostic_layout_matches_the_header). */
#if UINTPTR_MAX == 0xFFFFFFFFFFFFFFFFu
_Static_assert(sizeof(odfv_diagnostic) == 48, "odfv_diagnostic size");
_Static_assert(offsetof(odfv_diagnostic, cause) == 24, "odfv_diagnostic.cause offset");
_Static_assert(offsetof(odfv_diagnostic, line) == 32, "odfv_diagnostic.line offset");
_Static_assert(offsetof(odfv_diagnostic, severity) == 40, "odfv_diagnostic.severity offset");
_Static_assert(offsetof(odfv_diagnostic, region) == 44, "odfv_diagnostic.region offset");
#endif

static int failures = 0;

#define CHECK(condition)                                                      \
    do {                                                                      \
        if (!(condition)) {                                                   \
            fprintf(stderr, "FAILED %s:%d: %s\n", __FILE__, __LINE__, #condition); \
            failures++;                                                       \
        }                                                                     \
    } while (0)

static const char *status_name(int status)
{
    switch (status) {
    case ODFV_STATUS_VALID: return "valid";
    case ODFV_STATUS_INVALID: return "invalid";
    case ODFV_STATUS_UNDETERMINED: return "undetermined";
    default: return "?";
    }
}

static const char *or_null(const char *text)
{
    return text ? text : "(null)";
}

/* Prints the report and checks what holds for every report. */
static void describe(const char *label, const odfv_report *report)
{
    size_t count = odfv_report_diagnostic_count(report);
    int status = odfv_report_status(report);
    char *json = odfv_report_to_json(report);

    printf("%s: status=%s odfVersion=%s mimetype=%s generator=%s diagnostics=%zu\n",
           label, status_name(status), or_null(odfv_report_odf_version(report)),
           or_null(odfv_report_mimetype(report)), or_null(odfv_report_generator(report)),
           count);
    if (status == ODFV_STATUS_UNDETERMINED) {
        int kind = odfv_report_undetermined_kind(report);
        CHECK(kind == ODFV_UNDETERMINED_OTHER || kind == ODFV_UNDETERMINED_NOT_ODF);
        CHECK(count > 0);
    } else {
        CHECK(odfv_report_undetermined_kind(report) == ODFV_UNDETERMINED_NONE);
        CHECK(odfv_report_odf_version(report) != NULL);
        CHECK(odfv_report_mimetype(report) != NULL);
    }
    for (size_t i = 0; i < count; i++) {
        odfv_diagnostic diagnostic;
        CHECK(odfv_report_diagnostic(report, i, &diagnostic) == 0);
        CHECK(diagnostic.code != NULL && diagnostic.message != NULL);
        CHECK(diagnostic.region == ODFV_REGION_OTHER || diagnostic.region == ODFV_REGION_MANIFEST ||
              diagnostic.region == ODFV_REGION_MIMETYPE);
        CHECK(diagnostic.severity == ODFV_SEVERITY_ERROR || diagnostic.severity == ODFV_SEVERITY_WARNING);
        printf("  [%zu] %s region=%d part=%s line=%u column=%u cause=%s: %s\n", i,
               or_null(diagnostic.code), diagnostic.region, or_null(diagnostic.part),
               (unsigned)diagnostic.line, (unsigned)diagnostic.column, or_null(diagnostic.cause),
               or_null(diagnostic.message));
    }
    CHECK(json != NULL);
    printf("  json: %s\n", or_null(json));
    odfv_string_free(json);
}

static int expect_status(const char *name)
{
    if (strcmp(name, "valid") == 0) return ODFV_STATUS_VALID;
    if (strcmp(name, "invalid") == 0) return ODFV_STATUS_INVALID;
    if (strcmp(name, "undetermined") == 0) return ODFV_STATUS_UNDETERMINED;
    if (strcmp(name, "not-odf") == 0) return ODFV_STATUS_UNDETERMINED;
    return -1;
}

static int first_code_is(const odfv_report *report, const char *code)
{
    odfv_diagnostic diagnostic;
    return odfv_report_diagnostic(report, 0, &diagnostic) == 0 && strcmp(diagnostic.code, code) == 0;
}

static int first_cause_is(const odfv_report *report, const char *cause)
{
    odfv_diagnostic diagnostic;
    return odfv_report_diagnostic(report, 0, &diagnostic) == 0 && diagnostic.cause != NULL &&
           strcmp(diagnostic.cause, cause) == 0;
}

static void run_expect(const char *expected, const char *path, const char *code)
{
    odfv_validator *validator = odfv_validator_new();
    odfv_report *report;
    int status = expect_status(expected);

    CHECK(validator != NULL);
    CHECK(status >= 0);
    report = odfv_validate_path(validator, path, ODFV_CONFORMANCE_STRICT, ODFV_FORCE_VERSION_NONE, 0);
    CHECK(report != NULL);
    describe(path, report);
    CHECK(odfv_report_status(report) == status);
    if (status == ODFV_STATUS_UNDETERMINED)
        CHECK(odfv_report_undetermined_kind(report) == (strcmp(expected, "not-odf") == 0
                                                             ? ODFV_UNDETERMINED_NOT_ODF
                                                             : ODFV_UNDETERMINED_OTHER));
    if (status == ODFV_STATUS_INVALID) CHECK(odfv_report_diagnostic_count(report) >= 1);
    if (code != NULL) CHECK(first_code_is(report, code));
    odfv_report_free(report);
    odfv_validator_free(validator);
}

static void run_same(const char *path_a, const char *path_b)
{
    odfv_validator *validator = odfv_validator_new();
    odfv_report *a = odfv_validate_path(validator, path_a, ODFV_CONFORMANCE_STRICT, ODFV_FORCE_VERSION_NONE, 0);
    odfv_report *b = odfv_validate_path(validator, path_b, ODFV_CONFORMANCE_STRICT, ODFV_FORCE_VERSION_NONE, 0);
    size_t count = odfv_report_diagnostic_count(a);

    describe(path_a, a);
    describe(path_b, b);
    CHECK(odfv_report_status(a) != ODFV_STATUS_UNDETERMINED);
    CHECK(odfv_report_status(a) == odfv_report_status(b));
    CHECK(count == odfv_report_diagnostic_count(b));
    for (size_t i = 0; i < count; i++) {
        odfv_diagnostic left, right;
        CHECK(odfv_report_diagnostic(a, i, &left) == 0);
        CHECK(odfv_report_diagnostic(b, i, &right) == 0);
        CHECK(strcmp(left.code, right.code) == 0);
    }
    odfv_report_free(a);
    odfv_report_free(b);
    odfv_validator_free(validator);
}

static void run_panic_then_valid(const char *panic_path, const char *valid_path)
{
    odfv_validator *validator = odfv_validator_new();
    odfv_report *report = odfv_validate_path(validator, panic_path, ODFV_CONFORMANCE_STRICT, ODFV_FORCE_VERSION_NONE, 0);

    describe(panic_path, report);
    CHECK(odfv_report_status(report) == ODFV_STATUS_UNDETERMINED);
    CHECK(first_code_is(report, "ODF_VALIDATOR_FAILURE"));
    CHECK(first_cause_is(report, "VALIDATOR_PANIC"));
    odfv_report_free(report);

    printf("still running after the panic\n");
    report = odfv_validate_path(validator, valid_path, ODFV_CONFORMANCE_STRICT, ODFV_FORCE_VERSION_NONE, 0);
    describe(valid_path, report);
    CHECK(odfv_report_status(report) == ODFV_STATUS_VALID);
    odfv_report_free(report);
    odfv_validator_free(validator);
}

struct threads_job {
    odfv_validator *validator;
    const char *path;
    int status;
};

static void *validate_on_thread(void *argument)
{
    struct threads_job *job = argument;
    odfv_report *report = odfv_validate_path(job->validator, job->path, ODFV_CONFORMANCE_STRICT,
                                             ODFV_FORCE_VERSION_NONE, 0);
    job->status = odfv_report_status(report);
    odfv_report_free(report);
    return NULL;
}

static void *free_on_thread(void *argument)
{
    odfv_validator_free(argument);
    return NULL;
}

static void run_threads(const char *valid_path)
{
    struct threads_job job = { odfv_validator_new(), valid_path, -1 };
    pthread_t user, freer;

    CHECK(job.validator != NULL);
    CHECK(pthread_create(&user, NULL, validate_on_thread, &job) == 0);
    CHECK(pthread_join(user, NULL) == 0);
    printf("status from the second thread: %s\n", status_name(job.status));
    CHECK(job.status == ODFV_STATUS_VALID);
    CHECK(pthread_create(&freer, NULL, free_on_thread, job.validator) == 0);
    CHECK(pthread_join(freer, NULL) == 0);
}

static void run_api(const char *valid_path)
{
    const char *version = odfv_version();
    odfv_validator *validator = odfv_validator_new();
    odfv_report *report;
    odfv_diagnostic untouched;

    printf("version: %s\n", or_null(version));
    CHECK(version != NULL &&
          strncmp(version, "odfvalidator " ODFV_VERSION ";", strlen("odfvalidator " ODFV_VERSION ";")) == 0);
    CHECK(strstr(version, "; engine ") != NULL);
    CHECK(strstr(version, "; schemas ") != NULL);

    /* A cancel while idle is not remembered. */
    odfv_cancel(validator);
    report = odfv_validate_path(validator, valid_path, ODFV_CONFORMANCE_EXTENDED, ODFV_FORCE_VERSION_NONE, 0);
    describe("extended", report);
    CHECK(odfv_report_status(report) == ODFV_STATUS_VALID);
    CHECK(odfv_report_generator(report) != NULL);
    memset(&untouched, 0, sizeof untouched);
    CHECK(odfv_report_diagnostic(report, 0, &untouched) == -1);
    CHECK(odfv_report_diagnostic(report, 0, NULL) == -1);
    CHECK(untouched.code == NULL);
    odfv_report_free(report);

    report = odfv_validate_path(validator, valid_path, ODFV_CONFORMANCE_STRICT, ODFV_FORCE_VERSION_1_4, 0);
    describe("force_version=14", report);
    CHECK(odfv_report_status(report) == ODFV_STATUS_VALID);
    odfv_report_free(report);

    /* A forced version selects the schemas; the declared version is still reported. */
    report = odfv_validate_path(validator, valid_path, ODFV_CONFORMANCE_STRICT, ODFV_FORCE_VERSION_1_2, 0);
    describe("force_version=12", report);
    CHECK(odfv_report_status(report) == ODFV_STATUS_INVALID);
    CHECK(odfv_report_odf_version(report) != NULL && strcmp(odfv_report_odf_version(report), "1.4") == 0);
    odfv_report_free(report);

    report = odfv_validate_path(validator, valid_path, ODFV_CONFORMANCE_STRICT, 15, 0);
    describe("force_version=15", report);
    CHECK(odfv_report_status(report) == ODFV_STATUS_UNDETERMINED);
    CHECK(first_cause_is(report, "FORCE_VERSION_UNSUPPORTED"));
    odfv_report_free(report);

    report = odfv_validate_path(validator, valid_path, 7, ODFV_FORCE_VERSION_NONE, 0);
    describe("conformance=7", report);
    CHECK(first_cause_is(report, "CONFORMANCE_UNSUPPORTED"));
    odfv_report_free(report);

    report = odfv_validate_path(validator, "\xff\xfe.odt", ODFV_CONFORMANCE_STRICT, ODFV_FORCE_VERSION_NONE, 0);
    describe("non-UTF-8 path", report);
    CHECK(first_cause_is(report, "PATH_NOT_UTF8"));
    odfv_report_free(report);

    report = odfv_validate_path(validator, NULL, ODFV_CONFORMANCE_STRICT, ODFV_FORCE_VERSION_NONE, 0);
    CHECK(first_cause_is(report, "PATH_NULL"));
    odfv_report_free(report);

    report = odfv_validate_path(NULL, valid_path, ODFV_CONFORMANCE_STRICT, ODFV_FORCE_VERSION_NONE, 0);
    CHECK(first_cause_is(report, "VALIDATOR_NULL"));
    odfv_report_free(report);

    CHECK(odfv_report_status(NULL) == ODFV_STATUS_UNDETERMINED);
    CHECK(odfv_report_undetermined_kind(NULL) == ODFV_UNDETERMINED_OTHER);
    CHECK(odfv_report_odf_version(NULL) == NULL);
    CHECK(odfv_report_mimetype(NULL) == NULL);
    CHECK(odfv_report_generator(NULL) == NULL);
    CHECK(odfv_report_diagnostic_count(NULL) == 0);
    CHECK(odfv_report_diagnostic(NULL, 0, &untouched) == -1);
    CHECK(odfv_report_to_json(NULL) == NULL);
    odfv_report_free(NULL);
    odfv_string_free(NULL);
    odfv_cancel(NULL);
    odfv_validator_free(NULL);
    odfv_validator_free(validator);
}

int main(int argc, char **argv)
{
    if (argc >= 4 && argc <= 5 && strcmp(argv[1], "expect") == 0) {
        run_expect(argv[2], argv[3], argc == 5 ? argv[4] : NULL);
    } else if (argc == 4 && strcmp(argv[1], "same") == 0) {
        run_same(argv[2], argv[3]);
    } else if (argc == 4 && strcmp(argv[1], "panic-then-valid") == 0) {
        run_panic_then_valid(argv[2], argv[3]);
    } else if (argc == 3 && strcmp(argv[1], "api") == 0) {
        run_api(argv[2]);
    } else if (argc == 3 && strcmp(argv[1], "threads") == 0) {
        run_threads(argv[2]);
    } else {
        fprintf(stderr, "usage: see the comment at the top of smoke.c\n");
        return 2;
    }
    if (failures != 0) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }
    printf("ok\n");
    return 0;
}
