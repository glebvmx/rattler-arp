#!/usr/bin/env bash
# Run at the root of an independently reviewed checkout, without credentials.
set -euo pipefail
export GOENV=off GOWORK=off GOPROXY=off GOTOOLCHAIN=local
: "${RATTLE_ROOT:?absolute path to the pinned rattle/ tree}"
: "${BAZEL_ROOT:?private Bazel output root}"
: "${BAZEL_CACHE:?offline repository cache}"
: "${LOG_DIR:?new evidence directory outside the checkout}"
: "${EXPECTED_SHA:?full reviewed commit SHA required}"
for path in "$RATTLE_ROOT" "$BAZEL_ROOT" "$BAZEL_CACHE" "$LOG_DIR"; do
    [[ "$path" == /* ]] || { echo 'Use absolute paths' >&2; exit 2; }
done
mkdir -m 700 "$LOG_DIR"
check_pins() {
    local manifest="$PWD/ci/stand/compiler.sha256"
    (cd "$RATTLE_ROOT" && sed "s:  rattle/:  :" "$manifest" | sha256sum --strict -c -)
    echo "7f775b54bbec487efaf0f49ccda1d2ed02cd34f582edfdd6aeeec76e39ef585c  $(command -v bazel)" | sha256sum --strict -c -
    test "$(go env GOVERSION)" = go1.27.5
}
check_pins
[[ "$EXPECTED_SHA" =~ ^[0-9a-f]{40}$ ]]
check_revision() {
    local head changes
    head=$(git rev-parse --verify HEAD)
    test "$head" = "$EXPECTED_SHA"
    changes=$(git status --porcelain)
    test -z "$changes"
}
check_revision

build() {
    bazel --ignore_all_rc_files --output_user_root="$BAZEL_ROOT" \
        --host_jvm_args=-XX:ActiveProcessorCount=8 build \
        --override_module="rattle=$RATTLE_ROOT" --repository_cache="$BAZEL_CACHE" \
        --repository_disable_download --jobs=2 --color=no --curses=no \
        --define checked=off --lockfile_mode=error "$@"
}

# The attestation path must only consume the retained outputs. For a first
# verification on an independent machine, explicitly set FRESH_CHECK=1.
opts=(--check_up_to_date)
if [[ ${FRESH_CHECK:-0} == 1 ]]; then opts=(); fi
build "${opts[@]}" //:proofs //wire:worker >"$LOG_DIR/build.log" 2>&1 || {
    tail -40 "$LOG_DIR/build.log" >&2
    exit 1
}
check_proofs() {
    # The proof rules invoke the Rattler driver. Check its Bazel copy and
    # the exact overridden tree, including the pinned standalone AnTT.
    test "$RATTLE_ROOT" -ef bazel-out/../external/rattle+
    cmp "$RATTLE_ROOT/build/rattle" bazel-bin/external/rattle+/rattle
    cmp "$RATTLE_ROOT/build/cargo/release/antt" bazel-out/../external/rattle+/build/cargo/release/antt
    sha256sum --strict -c ci/stand/proofs.sha256
    cmp bazel-bin/wire/worker bazel-bin/wire/worker.verdict
    test ! -s bazel-bin/wire/worker.verdict.axioms
    for artifact in bazel-bin/arp.{contracts,theorem,typing} bazel-bin/wire/worker{,.theorem,.verdict}; do
        test -s "$artifact"
    done
}
check_proofs
source ci/stand/negative.sh
check_proofs

sha256sum --strict -c --quiet benchmark/results.sha256
export ARP_WORKER="$PWD/bazel-bin/wire/worker"
go vet ./...
go test -count=1 -v ./... >"$LOG_DIR/tests.log" 2>&1 || {
    tail -60 "$LOG_DIR/tests.log" >&2
    exit 1
}
if grep -q -- '--- SKIP:' "$LOG_DIR/tests.log"; then exit 1; fi
for test in HostAdmission HostBounds HostPeers HostLoss HostInspection HostLifetime HostProxyAndTimeout; do
    grep -Fq -- "--- PASS: Test$test " "$LOG_DIR/tests.log"
done
sed -n 's/^.*: runtime-evidence //p' "$LOG_DIR/tests.log" >"$LOG_DIR/runtime.jsonl"
test "$(wc -l <"$LOG_DIR/runtime.jsonl")" -eq 5
go test -race -count=1 ./host ./core
# Exercise the actual streaming worker, including failure and recovery.
for test in SDKLifetime QueuedCancellation Startup StreamFailures SDKLimits SDKReplay/sample-core SDKReplay/core-linux SDKPeers/untagged SDKPeers/tagged; do
    grep -Fq -- "--- PASS: Test$test " "$LOG_DIR/tests.log"
done
sed -n 's/^.*: sdk-evidence //p' "$LOG_DIR/tests.log" >"$LOG_DIR/sdk.jsonl"
test "$(wc -l < "$LOG_DIR/sdk.jsonl")" -eq 4
# Compare the incremental CLI against the exact stream verified by the tests.
for test in LiveFeed LiveDifferences LiveRecovery LiveInvalid LiveShape LiveCancellation LiveDisconnect LiveBrokenPipe/{-live,-diff} LivePortOrder; do
    grep -Fq -- "--- PASS: Test$test " "$LOG_DIR/tests.log"
done
sed -n 's/^.*: live-evidence //p' "$LOG_DIR/tests.log" >"$LOG_DIR/live.jsonl"
test "$(wc -l < "$LOG_DIR/live.jsonl")" -eq 1
go run ./cmd/arp-shadow -live <simulator/sample-live.jsonl >"$LOG_DIR/live.log"
test "$(wc -l < "$LOG_DIR/live.log")" -eq 8
printf '[%s]\n' "$(paste -sd, "$LOG_DIR/live.log")" | cmp "$LOG_DIR/live.jsonl" -
# Require all peer exchanges even when the remaining tests pass.
for vid in 65535 100; do
    grep -Fq -- "--- PASS: TestEthernetPeers/vlan=$vid " "$LOG_DIR/tests.log" || {
        echo "Missing Ethernet peer exchange for VLAN $vid" >&2
        exit 1
    }
done
sed -n 's/^.*: peer-evidence //p' "$LOG_DIR/tests.log" >"$LOG_DIR/peers.jsonl"
test "$(wc -l < "$LOG_DIR/peers.jsonl")" -ge 8
for scenario in loss-and-recovery timeout-and-late-reply replacement-and-mac-change; do
    grep -Fq -- "--- PASS: TestResolverPeers/$scenario " "$LOG_DIR/tests.log"
done
for strict in true false; do
    grep -Fq -- "--- PASS: TestResolverDifferential/strict=$strict " "$LOG_DIR/tests.log"
done
sed -n 's/^.*: resolver-evidence //p' "$LOG_DIR/tests.log" >"$LOG_DIR/resolver.jsonl"
test "$(wc -l < "$LOG_DIR/resolver.jsonl")" -ge 12
for scenario in simultaneous-probes defense-boundaries vid-recovery link-change active-probe jitter-boundaries rate-limit; do
    grep -Fq -- "--- PASS: TestACDPeers/$scenario " "$LOG_DIR/tests.log"
done
for strict in true false; do
    grep -Fq -- "--- PASS: TestACDDifferential/strict=$strict " "$LOG_DIR/tests.log"
done
sed -n 's/^.*: acd-evidence //p' "$LOG_DIR/tests.log" >"$LOG_DIR/acd.jsonl"
test "$(wc -l < "$LOG_DIR/acd.jsonl")" -ge 21
for test in StaticNeighborConflict MulticastIngress CapturedEthernet HostDetector HostProxy ProfileScope SpecialAddresses ProxyPolicy RouterTimeout PacketQueue LinkIndications AddressTimers DHCPDecline LinkLocalConflict Endpoint EndpointBoundaries DefaultEndpoint ProfileAdmission ConformanceMatrix RouterResolution; do
    grep -Fq -- "--- PASS: Test$test " "$LOG_DIR/tests.log"
done
sed -n 's/^.*: endpoint-evidence //p' "$LOG_DIR/tests.log" >"$LOG_DIR/endpoint.jsonl"
test "$(wc -l < "$LOG_DIR/endpoint.jsonl")" -eq 7
for scenario in ProfileDifferential ProfilePeers ProxyDifferential/strict={true,false} ProxyPeers/vlan={65535,100}; do
    grep -Fq -- "--- PASS: Test$scenario " "$LOG_DIR/tests.log"
done
for exchange in profile proxy; do
    sed -n "s/^.*: $exchange-evidence //p" "$LOG_DIR/tests.log" >"$LOG_DIR/$exchange.jsonl"
done
test "$(wc -l < "$LOG_DIR/profile.jsonl")" -eq 5
test "$(wc -l < "$LOG_DIR/proxy.jsonl")" -eq 7
for scenario in untrusted-expiry replacement-revocation trusted-strict trusted-static rate-recovery; do
    grep -Fq -- "--- PASS: TestInspectionPeers/$scenario " "$LOG_DIR/tests.log"
done
for mode in strict={false,true}/trusted={false,true}; do
    grep -Fq -- "--- PASS: TestInspectionDifferential/$mode " "$LOG_DIR/tests.log"
done
grep -Fq -- "--- PASS: TestInspectionBoundaries " "$LOG_DIR/tests.log"
sed -n 's/^.*: inspection-evidence //p' "$LOG_DIR/tests.log" >"$LOG_DIR/inspection.jsonl"
test "$(wc -l < "$LOG_DIR/inspection.jsonl")" -eq 15
# Require independent decisions, complete SDK replay and the live path.
for test in DiffInvalid DiffFailures Differential/{renewal,retry,timeout,move,policy}; do
    grep -Fq -- "--- PASS: Test$test " "$LOG_DIR/tests.log"
done
sed -n 's/^.*: diff-evidence //p' "$LOG_DIR/tests.log" >"$LOG_DIR/differential.jsonl"
test "$(wc -l < "$LOG_DIR/differential.jsonl")" -eq 5
for vid in 65535 0 100 4094; do
    grep -Fq -- "--- PASS: TestSessionDifferential/vlan=$vid " "$LOG_DIR/tests.log"
done
for test in SessionBoundaries SessionInputLimits SessionTranscript SessionRetirement AuxData CaptureBoundary VethNormalization LinkNotices NotificationLoss; do
    grep -Fq -- "--- PASS: Test$test " "$LOG_DIR/tests.log"
done
for test in IndexedBoundaries IndexedLimits ScaleShapes RejectTrial; do
    grep -Fq -- "--- PASS: Test$test " "$LOG_DIR/tests.log"
done
for strict in false true; do
    grep -Fq -- "--- PASS: TestIndexedDifferential/strict=$strict " "$LOG_DIR/tests.log"
    for vid in 65535 100; do
        grep -Fq -- "--- PASS: TestIndexedPeers/vlan=$vid/strict=$strict " "$LOG_DIR/tests.log"
    done
done
sed -n 's/^.*: indexed-evidence //p' "$LOG_DIR/tests.log" >"$LOG_DIR/indexed.jsonl"
test "$(wc -l < "$LOG_DIR/indexed.jsonl")" -eq 12
for test in CoreScope CoreRecovery CoreRetirement CoreInputLimits CoreTranscript CoreBoundaries CaptureValidation ShadowReplay; do
    grep -Fq -- "--- PASS: Test$test " "$LOG_DIR/tests.log"
done
for vid in 65535 0 100 4094 1; do
    grep -Fq -- "--- PASS: TestCoreDifferential/vlan=$vid " "$LOG_DIR/tests.log"
done
for scenario in vlan={65535,100}/strict={true,false} move; do
    grep -Fq -- "--- PASS: TestCorePeers/$scenario " "$LOG_DIR/tests.log"
done
sed -n 's/^.*: core-evidence //p' "$LOG_DIR/tests.log" >"$LOG_DIR/core.jsonl"
test "$(wc -l < "$LOG_DIR/core.jsonl")" -eq 23
# The v1 entry point must reject the sample's nonempty announcement.
for vid in 65535 0 4094; do
    for strict in false true; do
        grep -Fq -- "--- PASS: TestIPv4Peers/vlan=$vid/strict=$strict " "$LOG_DIR/tests.log"
    done
done
for case_name in Transcript Boundaries Differential LinuxTrace; do
    grep -Fq -- "--- PASS: TestIPv4$case_name " "$LOG_DIR/tests.log"
done
sed -n 's/^.*: ipv4-evidence //p' "$LOG_DIR/tests.log" >"$LOG_DIR/ipv4.jsonl"
test "$(wc -l < "$LOG_DIR/ipv4.jsonl")" -eq 19
go run ./cmd/arp-sim -ipv4 -trace simulator/sample-ethernet.json >"$LOG_DIR/ipv4.log"
grep -Fxq 'PASS ipv4 trace="simulator/sample-ethernet.json" strict=true events=6 actions=[1 1 1 1 0 1 1 0]' "$LOG_DIR/ipv4.log"
go run ./cmd/arp-shadow <simulator/sample-core.json >"$LOG_DIR/shadow.json"
# Two disposable namespaces, no named mounts, external peers or host interfaces.
go vet -tags arpe2e ./linuxarp
export ARP_ORIG_NS
ARP_ORIG_NS=$(readlink /proc/self/ns/net)
unshare --user --map-root-user --net -- go test -count=1 -tags arpe2e -run '^TestLinux(Peers|Core)$' -v ./linuxarp >"$LOG_DIR/linux.log" 2>&1 || {
    tail -30 "$LOG_DIR/linux.log" >&2
    exit 1
}
if grep -q -- '--- SKIP:' "$LOG_DIR/linux.log"; then exit 1; fi
for vid in 65535 100; do
    grep -Fq -- "--- PASS: TestLinuxPeers/vlan=$vid " "$LOG_DIR/linux.log"
done
sed -n 's/^.*: linux-evidence //p' "$LOG_DIR/linux.log" >"$LOG_DIR/linux.jsonl"
test "$(wc -l < "$LOG_DIR/linux.jsonl")" -eq 2
grep -Fq -- '--- PASS: TestLinuxCore ' "$LOG_DIR/linux.log"
sed -n 's/^.*: core-linux-evidence //p' "$LOG_DIR/linux.log" >"$LOG_DIR/core-linux.jsonl"
test "$(wc -l < "$LOG_DIR/core-linux.jsonl")" -eq 1
cmp simulator/core-linux.json "$LOG_DIR/core-linux.jsonl"
grep -Fq 'verified early, broadcast, cold and warm UDP delivery' "$LOG_DIR/linux.log"
go run ./cmd/arp-shadow -diff <"$LOG_DIR/core-linux.jsonl" >"$LOG_DIR/differential.log"
grep -Fxq '{"Shadow":true,"Source":"sanitized","CaptureSHA256":"9049936df2e3327f5959ddd547cacab842f7b5e58fa2d224afe8048b5c38f6dc","WorkerSHA256":"38673b1a4f361a1d3965b87159b760a68eeb22ec5d02f74b4d754272ed2081bf","Compared":6,"Differences":[]}' "$LOG_DIR/differential.log"
test "$(wc -l < "$LOG_DIR/differential.log")" -eq 1
sed -n 's/^.*: live-linux-evidence //p' "$LOG_DIR/linux.log" >"$LOG_DIR/live-linux.jsonl"
test "$(wc -l < "$LOG_DIR/live-linux.jsonl")" -eq 1
go run ./cmd/arp-shadow <"$LOG_DIR/core-linux.jsonl" >"$LOG_DIR/shadow-linux.json"
go run ./cmd/arp-sim -trace simulator/sample.json
go run ./cmd/arp-sim -trace simulator/sample-ethernet.json
for seed in 1 826; do
    go run ./cmd/arp-sim -seed "$seed" -steps 100000 | tee "$LOG_DIR/seed-$seed.log"
done
test "$(cat "$LOG_DIR"/*.jsonl | wc -l)" -eq 148
check_pins
check_proofs
check_revision
digest=$(sha256sum ci/stand/proofs.sha256 | cut -d' ' -f1)
[[ "$digest" =~ ^[0-9a-f]{64}$ ]]
printf 'Verified %s proofs=%s\n' "$EXPECTED_SHA" "$digest" | tee "$LOG_DIR/verified"
