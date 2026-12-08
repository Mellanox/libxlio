#!/bin/bash
#
# Canary for the CI test steps. A test step can exit 0 without running its
# tests, e.g. when a script takes a skip path or a loop has nothing to iterate.
# Run this after the step, in the same container, to fail the pipeline unless
# the step left the expected number of complete result files.
set -Eeuo pipefail
trap 'printf "ERROR: %s:%s\nFaulty CMD: %s\n" "${BASH_SOURCE[0]}" "$LINENO" "$BASH_COMMAND" >&2' ERR

usage="Usage: $0 <gtest|test|valgrind|unit-test>"
[[ $# -eq 1 ]] || { echo "ERROR: $usage" >&2; exit 1; }
[[ -n "${WORKSPACE:-}" && -d "$WORKSPACE" ]] || { echo "ERROR: WORKSPACE is not a directory: '${WORKSPACE:-}'" >&2; exit 1; }

# test_jenkins.sh runs the "default" target only; see target_list there.
results_dir="$WORKSPACE/jenkins/default"
errors=0
checked=0

# Report one missing or incomplete result file and count it
# $* - error message
function fail()
{
    echo "ERROR: $*" >&2
    errors=$((errors + 1))
}

# Check that a gtest XML report is complete and that at least one test case
# ran without being skipped. <testsuites tests="N"> also counts skipped and
# disabled tests, so count the test cases instead.
# $1 - XML report path
function check_xml()
{
    local report=$1 ran skipped
    checked=$((checked + 1))
    [[ -f "$report" ]] || { fail "missing gtest report $report"; return 0; }
    grep -q '</testsuites>' "$report" || { fail "gtest report $report is incomplete: no </testsuites>"; return 0; }
    ran=$(grep -c 'status="run"' "$report" || true)
    skipped=$(grep -c '<skipped/>' "$report" || true)
    [[ $((ran - skipped)) -gt 0 ]] || fail "gtest report $report ran no test cases (run=$ran, skipped=$skipped)"
}

# Check that a sockperf TAP file reports each verifier test case that test.sh
# selects (tc[1-9]$: tc1 to tc9) exactly once
# $1 - TAP file path
# $2 - address family
# $3 - sockperf test
function check_tap()
{
    local tap=$1 family=$2 test=$3 n count
    checked=$((checked + 1))
    [[ -f "$tap" ]] || { fail "missing TAP file $tap"; return 0; }
    for n in {1..9}; do
        count=$(grep -cE "^(not )?ok ${family}: ${test} tc${n}( |\$)" "$tap" || true)
        [[ "$count" -eq 1 ]] || fail "TAP file $tap reports ${test} tc${n} $count times, expected once"
    done
}

# Check that valgrind ran to completion: it prints ERROR SUMMARY when the
# tested process exits
# $1 - valgrind log path
function check_valgrind_log()
{
    local log=$1
    checked=$((checked + 1))
    [[ -f "$log" ]] || { fail "missing valgrind log $log"; return 0; }
    grep -q 'ERROR SUMMARY:' "$log" || fail "valgrind log $log has no ERROR SUMMARY: valgrind did not finish"
}

# Check that the Gtest step left one runner summary and one complete XML
# report for each run that gtest.sh lists in expected-runs.txt. Each run
# writes to its own <results>/<run>/<timestamp> directory.
function check_gtest()
{
    local run results expected=0
    local -a lists summaries reports
    lists=("$results_dir/gtest"/results.*/expected-runs.txt)
    if [[ ${#lists[@]} -ne 1 || ! -f "${lists[0]}" ]]; then
        fail "expected one gtest.sh run list, found: ${lists[*]}"
        return 0
    fi
    results=$(dirname -- "${lists[0]}")
    while IFS= read -r run; do
        [[ -n "$run" ]] || continue
        expected=$((expected + 1))
        summaries=("$results/$run"/*/summary.txt)
        reports=("$results/$run"/*/*.xml)
        if [[ ${#summaries[@]} -ne 1 || ! -f "${summaries[0]}" || ${#reports[@]} -ne 1 ]]; then
            checked=$((checked + 1))
            fail "expected one runner summary and one XML report for gtest run $run, found: ${summaries[*]} ${reports[*]}"
            continue
        fi
        check_xml "${reports[0]}"
    done < "${lists[0]}"
    [[ "$expected" -gt 0 ]] || fail "gtest.sh run list ${lists[0]} is empty"
}

# Check that the Test step left one TAP file per address family and sockperf
# test
function check_test()
{
    local family test
    for family in eth_ip4 eth_ip6; do
        for test in tcp-pp tcp-tp tcp-ul; do
            check_tap "$results_dir/test-${family}-${test}.tap" "$family" "$test"
        done
    done
}

# Check that the three Valgrind steps left the server (sr) and client (cl)
# valgrind logs of each mode, test and address family in their shared vg
# directory
function check_valgrind()
{
    local name side
    for name in eth_ip4-tcp-r2c eth_ip4-udp-r2c eth_ip6-tcp-r2c eth_ip6-udp-r2c \
            eth_ip4-tcp-worker-threads eth_ip6-tcp-worker-threads eth_ip4-tcp-ultra-api; do
        for side in sr cl; do
            check_valgrind_log "$results_dir/vg/${name}-valgrind-${side}.log"
        done
    done
}

# Check that the Unit Tests step left the XML report that unit_test.sh writes
function check_unit_test()
{
    check_xml "$WORKSPACE/jenkins/unit_tests.xml"
}

case "$1" in
    gtest) check_gtest ;;
    test) check_test ;;
    valgrind) check_valgrind ;;
    unit-test) check_unit_test ;;
    *) echo "ERROR: unknown check '$1'. $usage" >&2; exit 1 ;;
esac

if [[ $errors -gt 0 ]]; then
    echo "CANARY FAILED: $1: $errors problem(s), $checked result files checked" >&2
    exit 1
fi
echo "CANARY OK: $1: $checked result files complete"
