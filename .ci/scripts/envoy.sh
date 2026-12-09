#!/bin/bash
# Per-PR Envoy test for the LIBXLIO-envoy job (.ci/pipeline/envoy_matrix_job.yaml), three pods:
#   client (wrk, VF on port 1) -> proxy (Envoy with XLIO preloaded, VFs on port 2 and port 1) -> server (nginx, port 2)
# Each proxy leg joins VFs of different ports, so its traffic crosses the wire even when the pods share a host.
set -x -o pipefail

WORKSPACE=${WORKSPACE:-$(pwd)}
SCRIPT=$(readlink -f "${BASH_SOURCE[0]}")
RUN_DIR="${WORKSPACE}/jenkins/envoy"
CLIENT_DIR="${RUN_DIR}/client"
PROXY_DIR="${RUN_DIR}/proxy"
SERVER_DIR="${RUN_DIR}/server"
DOWN_IF=${DOWN_IF:-net1}
UP_IF=${UP_IF:-net2}

XLIO_LIB=/usr/local/lib/libxlio.so
ENVOY_WORKERS=2
ADMIN_URL="http://127.0.0.1:9901"
PLAIN_PORT=10000
TLS_PORT=10443
UPSTREAM_PORT=8000
STARTUP_TIMEOUT=30
EXIT_TIMEOUT=10

WRK_SESSIONS=3
WRK_ARGS=(-t2 -c64 -d15s)
MIN_REQUESTS=1000
MIN_LOADED_SAMPLES=3

# Print an error and exit with a failure.
die() {
    echo "ERROR: $*" >&2
    exit 1
}

# Run a command once per second until it succeeds; fail after <timeout> seconds.
retry() {
    local timeout=$1 i
    shift
    for ((i = 0; i < timeout; i++)); do
        "$@" && return 0
        sleep 1
    done
    return 1
}

# Succeed when process <pid> runs. A zombie counts as exited: the pod's PID 1 does not reap the orphans
# that earlier steps leave behind.
running() {
    local state
    state=$(ps -o stat= -p "$1") && [[ "${state}" != Z* ]]
}

# Succeed when process <pid> has exited.
exited() {
    ! running "$1"
}

# Print the IPv4 address of interface <dev>.
if_ip() {
    local addr
    addr=$(ip -f inet addr show "$1" | awk '/inet / {print $2}' | cut -d/ -f1 | head -n1)
    [[ -n "${addr}" ]] || die "no IPv4 address on $1"
    echo "${addr}"
}

# Write the 1 KiB test object to stdout. The server serves it and the client compares against it.
make_object() {
    seq -f '%015g' 1 64
}

# Build and install libxlio from the checked-out PR with Envoy support.
do_build() {
    export jenkins_target="default"
    # shellcheck source=/dev/null
    source "${WORKSPACE}/contrib/jenkins_tests/globals.sh"
    do_check_env
    cd "${WORKSPACE}" || die "no ${WORKSPACE}"
    ./autogen.sh && ./configure --enable-envoy && make "${make_opt:?}" install
}

# Succeed when nginx serves the test object.
upstream_serves() {
    curl -sf --max-time 2 -o /dev/null "http://127.0.0.1:${UPSTREAM_PORT}/obj1k"
}

# Start the nginx upstream in the server pod.
do_upstream() {
    mkdir -p "${SERVER_DIR}/logs" "${SERVER_DIR}/www"
    make_object > "${SERVER_DIR}/www/obj1k"
    nginx -p "${SERVER_DIR}/" -c "${WORKSPACE}/.ci/envoy/nginx-upstream.conf" || die "nginx failed to start"
    retry 10 upstream_serves || die "nginx does not serve /obj1k on :${UPSTREAM_PORT}"
}

# Keep each proxy leg on its own VF: traffic from the address of <dev> leaves through <dev>. Both VFs sit on
# VLAN 11 and can share a subnet, where the main table alone would send both legs out of one VF.
route_from_if() {
    local dev=$1 table=$2 addr prefix
    addr=$(if_ip "${dev}")
    prefix=$(ip -4 route show dev "${dev}" proto kernel scope link | awk '{print $1; exit}')
    [[ -n "${prefix}" ]] || die "no connected route on ${dev}"
    if ! ip route replace "${prefix}" dev "${dev}" src "${addr}" table "${table}" ||
        ! ip rule add from "${addr}" lookup "${table}"; then
        die "policy routing for ${dev} failed"
    fi
}

# Succeed when the kernel routes <dst> from local address <src> out of interface <dev>.
routes_via() {
    ip -4 route get "$1" from "$2" | tee -a "${PROXY_DIR}/logs/routing.log" | grep -q " dev $3 "
}

# Route the two legs of the proxy pod over their own VFs; ARP answers only on the VF that owns the address.
# The sysctls are per network namespace, so they change the pod only.
setup_routing() {
    local down_ip up_ip
    down_ip=$(if_ip "${DOWN_IF}")
    up_ip=$(if_ip "${UP_IF}")
    sysctl -w net.ipv4.conf.all.arp_ignore=1 net.ipv4.conf.all.arp_announce=2 || die "ARP sysctls failed"
    route_from_if "${DOWN_IF}" 101
    route_from_if "${UP_IF}" 102
    { ip rule; ip route show table 101; ip route show table 102; } > "${PROXY_DIR}/logs/routing.log"
    routes_via "${CLIENT_IP}" "${down_ip}" "${DOWN_IF}" || die "client leg does not leave ${DOWN_IF}"
    routes_via "${UPSTREAM_IP}" "${up_ip}" "${UP_IF}" || die "upstream leg does not leave ${UP_IF}"
    probe_upstream "${up_ip}"
    pin_neighbours
}

# Workaround for an XLIO bug (bug: TBD): XLIO resolves a neighbour with rdma_resolve_addr() and no source address,
# so with both VFs in one subnet the ARP request leaves the VF of the main table's first route, while an upstream
# connection waits for the entry on its own VF and times out. Pin the server's MAC on the upstream VF, which the
# kernel probe has just resolved, and fail if the main table would send the client leg out of the other VF.
# Remove once XLIO passes the source address.
pin_neighbours() {
    local mac
    mac=$(ip neigh show "${UPSTREAM_IP}" dev "${UP_IF}" | awk '$2 == "lladdr" {print $3}')
    [[ -n "${mac}" ]] || die "no neighbour entry for ${UPSTREAM_IP} on ${UP_IF}"
    ip neigh replace "${UPSTREAM_IP}" lladdr "${mac}" dev "${UP_IF}" nud permanent || die "cannot pin ${UPSTREAM_IP}"
    ip neigh show "${UPSTREAM_IP}" >> "${PROXY_DIR}/logs/routing.log"
    ip -4 route get "${CLIENT_IP}" | tee -a "${PROXY_DIR}/logs/routing.log" | grep -q " dev ${DOWN_IF} " ||
        die "the main table sends the client leg out of another VF than ${DOWN_IF}"
}

# Fetch the test object from nginx through the upstream VF, once on the kernel path and once with XLIO preloaded
# without the Envoy profile; log both results to probes.log. Fail when the kernel path does not reach nginx.
probe_upstream() {
    local url="http://${UPSTREAM_IP}:${UPSTREAM_PORT}/obj1k" rc
    curl -sS --max-time 5 --interface "$1" -o /dev/null "${url}"
    rc=$?
    echo "kernel ${url} from $1: rc=${rc}" >> "${PROXY_DIR}/logs/probes.log"
    [[ ${rc} -eq 0 ]] || die "kernel path from $1 does not reach nginx, check the VLAN between the ports"
    LD_PRELOAD="${XLIO_LIB}" timeout 20 curl -sS --max-time 5 --interface "$1" -o /dev/null "${url}" \
        > "${PROXY_DIR}/logs/probe-xlio.log" 2>&1
    echo "xlio ${url} from $1: rc=$?" >> "${PROXY_DIR}/logs/probes.log"
}

# Succeed when Envoy reports LIVE; exit with a failure when the Envoy process <pid> is gone.
envoy_live() {
    running "$1" || die "Envoy exited during startup, see envoy.log"
    [[ "$(curl -s --max-time 2 "${ADMIN_URL}/ready")" == "LIVE" ]]
}

# Succeed when Envoy's log has the XLIO version banner, i.e. the preload worked.
xlio_loaded() {
    grep -m1 "XLIO_VERSION:" "${PROXY_DIR}/logs/envoy.log"
}

# Succeed when XLIO reports the Envoy profile with the expected worker count.
envoy_profile_active() {
    grep -m1 -E "Number of Envoy workers[[:space:]]+${ENVOY_WORKERS}[[:space:]]" "${PROXY_DIR}/logs/envoy.log"
}

# Succeed when Envoy has both data listeners bound.
listeners_bound() {
    local listeners
    listeners=$(curl -sf --max-time 2 "${ADMIN_URL}/listeners") || return 1
    echo "${listeners}"
    grep -q ":${PLAIN_PORT}$" <<< "${listeners}" && grep -q ":${TLS_PORT}$" <<< "${listeners}"
}

# Start Envoy with XLIO preloaded in the proxy pod, check the startup gates and start the offload sampler.
do_start() {
    local logs="${PROXY_DIR}/logs" certs="${PROXY_DIR}/certs" config="${PROXY_DIR}/envoy.yaml" pid
    [[ -n "${CLIENT_IP}" ]] || die "CLIENT_IP is not set"
    [[ -n "${UPSTREAM_IP}" ]] || die "UPSTREAM_IP is not set"
    mkdir -p "${logs}" "${certs}"
    ulimit -l unlimited || die "cannot lift the memlock limit"
    setup_routing
    openssl req -x509 -newkey rsa:2048 -keyout "${certs}/key.pem" -out "${certs}/cert.pem" \
        -days 30 -nodes -subj "/CN=envoy-ci" 2> "${logs}/openssl.log" || die "TLS certificate generation failed"
    sed -e "s|__DOWNSTREAM_IP__|$(if_ip "${DOWN_IF}")|" -e "s|__SOURCE_IP__|$(if_ip "${UP_IF}")|" \
        -e "s|__UPSTREAM_IP__|${UPSTREAM_IP}|" -e "s|__CERT_DIR__|${certs}|" \
        "${WORKSPACE}/.ci/envoy/envoy.yaml" > "${config}"
    envoy --mode validate -c "${config}" > "${logs}/envoy-validate.log" 2>&1 || die "Envoy rejected ${config}"

    LD_PRELOAD="${XLIO_LIB}" XLIO_ENVOY_WORKERS_NUM=${ENVOY_WORKERS} XLIO_TCP_QUICKACK=1 \
        XLIO_MEMORY_LIMIT=4294967296 \
        nohup envoy -c "${config}" --concurrency ${ENVOY_WORKERS} --disable-hot-restart \
        --base-id 0 --log-level info > "${logs}/envoy.log" 2>&1 < /dev/null &
    pid=$!
    echo "${pid}" > "${PROXY_DIR}/envoy.pid"

    retry ${STARTUP_TIMEOUT} envoy_live "${pid}" || die "Envoy is not LIVE after ${STARTUP_TIMEOUT}s"
    xlio_loaded || die "no XLIO_VERSION banner in envoy.log: libxlio is not loaded"
    envoy_profile_active || die "XLIO did not report ${ENVOY_WORKERS} Envoy workers: the Envoy profile is off"
    listeners_bound || die "Envoy listeners :${PLAIN_PORT} and :${TLS_PORT} are not bound"
    ss -Hltn > "${logs}/kernel-listen.log"

    rm -f "${PROXY_DIR}/sampler.stop"
    : > "${logs}/offload-samples.log"
    nohup "${SCRIPT}" sample > "${logs}/sampler.log" 2>&1 < /dev/null &
    echo $! > "${PROXY_DIR}/sampler.pid"
}

# Print the number of kernel TCP sockets in ESTABLISHED state that match the ss filter.
count_established() {
    local out
    out=$(ss -Htn state established "$1") || return 1
    if [[ -z "${out}" ]]; then echo 0; else wc -l <<< "${out}"; fi
}

# Print Envoy's active connection count summed over the stats that match the awk regex.
envoy_active() {
    awk -F': ' -v re="$2" '$1 ~ re {sum += $2} END {print sum + 0}' <<< "$1"
}

# Every second until stopped, log Envoy's active connections and the kernel's established sockets per proxy leg.
# Offloaded connections are invisible to the kernel, so under load the kernel count must stay 0.
do_sample() {
    set +x
    local stats down up down_kernel up_kernel
    local samples="${PROXY_DIR}/logs/offload-samples.log"
    local down_re='^http\.(plain|tls)\.downstream_cx_active$' up_re='^cluster\.upstream\.upstream_cx_active$'
    while [[ ! -e "${PROXY_DIR}/sampler.stop" ]]; do
        stats=$(curl -sG --max-time 2 --data-urlencode "filter=${down_re}|${up_re}" "${ADMIN_URL}/stats")
        down=$(envoy_active "${stats}" "${down_re}")
        up=$(envoy_active "${stats}" "${up_re}")
        if ! down_kernel=$(count_established "( sport = :${PLAIN_PORT} or sport = :${TLS_PORT} )") ||
            ! up_kernel=$(count_established "( dport = :${UPSTREAM_PORT} )"); then
            echo "$(date +%T) ss failed" >> "${samples}"
            exit 1
        fi
        echo "$(date +%T) downstream_active=${down} downstream_kernel=${down_kernel}" \
            "upstream_active=${up} upstream_kernel=${up_kernel}" >> "${samples}"
        sleep 1
    done
}

# Run one traffic session, keep its output in <name>.log and its exit code in traffic-rc.log.
run_session() {
    local name=$1
    shift
    "$@" 2>&1 | tee "${CLIENT_DIR}/logs/${name}.log"
    echo "${name} ${PIPESTATUS[0]}" >> "${CLIENT_DIR}/logs/traffic-rc.log"
}

# Drive plaintext and software-TLS traffic through Envoy from the client pod.
do_traffic() {
    local i
    [[ -n "${ENVOY_IP}" ]] || die "ENVOY_IP is not set"
    mkdir -p "${CLIENT_DIR}/logs"
    : > "${CLIENT_DIR}/logs/traffic-rc.log"
    run_session payload-plain curl -sS --fail-with-body --max-time 10 -o "${CLIENT_DIR}/payload-plain.bin" \
        "http://${ENVOY_IP}:${PLAIN_PORT}/obj1k"
    run_session payload-tls curl -sSk --fail-with-body --max-time 10 -o "${CLIENT_DIR}/payload-tls.bin" \
        "https://${ENVOY_IP}:${TLS_PORT}/obj1k"
    for ((i = 1; i <= WRK_SESSIONS; i++)); do
        run_session "wrk-plain-${i}" wrk "${WRK_ARGS[@]}" "http://${ENVOY_IP}:${PLAIN_PORT}/obj1k"
    done
    run_session wrk-tls wrk "${WRK_ARGS[@]}" "https://${ENVOY_IP}:${TLS_PORT}/obj1k"
}

# Stop the sampler, then send SIGTERM to Envoy and record whether it was alive and exited in time.
do_stop() {
    local logs="${PROXY_DIR}/logs" pid alive=0 rc=-1
    touch "${PROXY_DIR}/sampler.stop"
    retry 10 exited "$(cat "${PROXY_DIR}/sampler.pid")" || echo "WARNING: the offload sampler did not stop"
    pid=$(cat "${PROXY_DIR}/envoy.pid")
    if running "${pid}"; then
        alive=1
        # Two cycles: XLIO copies counters to shared memory only after it sees the reader, and the first read
        # (15 ms after attaching) can come before XLIO's 32 ms timer does that and show only zeros.
        timeout 10 xlio_stats -p "${pid}" -v 3 -c 2 > "${logs}/xlio_stats.log" 2>&1
        echo "xlio_stats rc=$?" >> "${logs}/xlio_stats.log"
        curl -sS --max-time 5 "${ADMIN_URL}/stats" > "${logs}/envoy-stats.log"
        curl -sS --max-time 5 "${ADMIN_URL}/clusters" > "${logs}/envoy-clusters.log"
        { ip neigh; ip -s link; ss -tan; } > "${logs}/network.log" 2>&1
        kill -TERM "${pid}"
        if retry ${EXIT_TIMEOUT} exited "${pid}"; then
            rc=0
        else
            rc=124
            kill -KILL "${pid}"
        fi
    fi
    printf 'alive_before_sigterm=%s\nexit_wait_rc=%s\n' "${alive}" "${rc}" | tee "${logs}/exit.log"
}

# Succeed when Envoy's log has no crash report.
no_crash() {
    local log="${PROXY_DIR}/logs/envoy.log"
    local crash="Caught (Segmentation fault|Aborted|Bus error|Illegal instruction)|XLIO PANIC"
    [[ -s "${log}" ]] && ! grep -E "${crash}" "${log}"
}

# Succeed when the <leg> proxy leg had at least MIN_LOADED_SAMPLES samples with active connections
# and the kernel saw none of them.
leg_offloaded() {
    awk -v leg="$1" -v min="${MIN_LOADED_SAMPLES}" '
        /ss failed/ {failed = 1; next}
        {
            split("", v)
            for (i = 2; i <= NF; i++) { split($i, kv, "="); v[kv[1]] = kv[2] }
            if (v[leg "_active"] > 0) { loaded++; if (v[leg "_kernel"] > 0) kernel++ }
        }
        END {
            printf "%s: %d samples under load, %d with kernel sockets\n", leg, loaded, kernel
            exit !(!failed && loaded >= min && kernel == 0)
        }' "${PROXY_DIR}/logs/offload-samples.log"
}

# Print the value of Envoy stat <name> from envoy-stats.log; print nothing when the stat is missing.
envoy_stat() {
    awk -F': ' -v name="$1" '$1 == name {print $2}' "${PROXY_DIR}/logs/envoy-stats.log"
}

# Succeed when Envoy got more than MIN_REQUESTS 2xx responses from nginx and no upstream connect failed.
# Envoy counts connecting sockets as active, so the offload samples alone do not prove the upstream leg works.
upstream_ok() {
    local ok fail
    ok=$(envoy_stat cluster.upstream.upstream_rq_2xx)
    fail=$(envoy_stat cluster.upstream.upstream_cx_connect_fail)
    echo "upstream_rq_2xx=${ok:-missing} upstream_cx_connect_fail=${fail:-missing}"
    [[ "${ok:-0}" -gt ${MIN_REQUESTS} && "${fail}" == "0" ]]
}

# Succeed when Envoy was alive at the end of the traffic and exited within EXIT_TIMEOUT after SIGTERM.
clean_exit() {
    grep -qx "alive_before_sigterm=1" "${PROXY_DIR}/logs/exit.log" &&
        grep -qx "exit_wait_rc=0" "${PROXY_DIR}/logs/exit.log"
}

# Print the exit code that traffic-rc.log recorded for the session <name>.
session_rc() {
    awk -v name="$1" '$1 == name {print $2}' "${CLIENT_DIR}/logs/traffic-rc.log"
}

# Succeed when the session <name> exited 0 and fetched exactly the object the server serves; else print the body.
payload_intact() {
    [[ "$(session_rc "payload-$1")" == "0" ]] && cmp "${CLIENT_DIR}/payload-$1.bin" <(make_object) && return 0
    head -c 300 "${CLIENT_DIR}/payload-$1.bin"
    echo
    return 1
}

# Succeed when the wrk session <name> exited 0, made more than MIN_REQUESTS requests, had no socket errors
# and got only 2xx/3xx responses.
wrk_ok() {
    local log="${CLIENT_DIR}/logs/$1.log" requests
    [[ "$(session_rc "$1")" == "0" ]] || return 1
    requests=$(awk '/ requests in / {print $1}' "${log}")
    echo "$1: ${requests:-no} requests"
    [[ "${requests:-0}" -gt ${MIN_REQUESTS} ]] && ! grep -E "Socket errors|Non-2xx" "${log}"
}

# Run the pass criteria of the <proxy|client> pod, log them to summary.log and return the failure count.
do_analyze() {
    local failed=0 i dir
    case "$1" in
    proxy) dir="${PROXY_DIR}" ;;
    client) dir="${CLIENT_DIR}" ;;
    *) die "analyze: mode must be proxy or client, got '$1'" ;;
    esac

    # Run one check and report it as PASS or FAIL.
    check() {
        local name=$1
        shift
        if "$@"; then echo "PASS: ${name}"; else echo "FAIL: ${name}"; failed=$((failed + 1)); fi
    }

    {
        if [[ "$1" == proxy ]]; then
            check "XLIO loaded" xlio_loaded
            check "Envoy profile active" envoy_profile_active
            check "No crash" no_crash
            check "Downstream offloaded (wrk to Envoy)" leg_offloaded downstream
            check "Upstream requests succeeded (Envoy to nginx)" upstream_ok
            check "Upstream offloaded (Envoy to nginx)" leg_offloaded upstream
            check "Clean exit on SIGTERM" clean_exit
        else
            check "Plaintext payload delivered" payload_intact plain
            check "TLS payload delivered" payload_intact tls
            for ((i = 1; i <= WRK_SESSIONS; i++)); do
                check "Plaintext wrk session ${i}" wrk_ok "wrk-plain-${i}"
            done
            check "TLS wrk session" wrk_ok wrk-tls
        fi
        echo "$1: ${failed} failed check(s)"
        exit "${failed}"
    } 2>&1 | tee "${dir}/logs/summary.log"
    return "${PIPESTATUS[0]}"
}

case "$1" in
build) do_build ;;
ip) if_ip "${2:-${DOWN_IF}}" ;;
upstream) do_upstream ;;
start) do_start ;;
sample) do_sample ;;
traffic) do_traffic ;;
stop) do_stop ;;
analyze) do_analyze "$2" ;;
*) die "usage: $0 build|ip [dev]|upstream|start|sample|traffic|stop|analyze <proxy|client>" ;;
esac
