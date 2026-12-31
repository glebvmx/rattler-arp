# Sourced by check.sh after the positive proof build. Mutate only a temporary
# Bazel package. The reviewed source and the worker remain untouched.
negative_controls() (
    set -euo pipefail
    local package
    package=$(mktemp -d arp_mutation_XXXXXXXX)
    trap 'rm -rf -- "$package"' EXIT
    cp -r src specs proofs BUILD.bazel "$package"
    reject() {
        local name=$1 func=$2 edit=$3 log="$LOG_DIR/$1.log" goal=returns
        if [[ "$name" = P02 ]]; then goal='in_bounds-b,.*28 <'; fi
        sed "$edit" src/lib.rt > "$package/src/lib.rt"
        if cmp -s src/lib.rt "$package/src/lib.rt"; then echo "Mutation missing: $name" >&2; exit 1; fi
        if build "//$package:proofs" >"$log" 2>&1; then echo "Accepted: $name" >&2; exit 1; fi
        if ! grep -Fq "Checking the theorem of //$package:arp failed" "$log" ||
           ! grep -Fq "error: \`$func\` has goals that its tactic doesn't prove" "$log" ||
           ! grep -Eq "^    goal $goal" "$log" ||
           grep -Eqi '(limit of case|timed out|resource limit|stopped at its own limit|broke off)' "$log"; then
            echo "Inconclusive: $name" >&2
            head -24 "$log" >&2
            exit 1
        fi
        echo "Rejected $name ($func)"
    }
    reject P01 encode '1,100s/a\[2\], a\[3\]/a[3], a[2]/'
    reject P02 header 's/b\[0\] == 0/b[28] == 0/'
    reject P03 step '/^pub fn step(/,/^}/s/s.now = e.now;/s.now = 0;/'
    reject P04 install 's/next.push(v);/next.push(v); next.push(v);/'
    reject P05 commit 's/if !fixed \&\& pinned/if fixed \&\& pinned/'
    reject P06 apply '/^fn apply(/,/^}/s/if !valid_key(e.key) {/if !valid_key(e.key) { s.cache = Vec::new();/'
    reject P07 allowed 's/if !s.strict {/if s.strict {/'
    reject P08 live 's/now - v.at < ttl/now - v.at <= ttl/'
    reject P09 same_link 's/a.iface == b.iface \&\& a.vlan == b.vlan/a.iface == b.iface/'
    reject P10 frame_payload '/^pub fn frame_payload(/,/^}/s/b\[18\.\.46\]/b[18..45]/'
    reject P11 encapsulation 's/b\[14\] % 16/b[14] % 8/'
    reject P12 addressed 's/src == p.sha/src != p.sha/'
    reject P13 encode_frame '/^pub fn encode_frame(/,/^}/s/0u8; 14/0u8; 13/'
    reject P14 adapt 's/return Event { kind: 6/return Event { kind: 5/'
    reject P15 service 's/q.attempts += 1;/q.attempts = 4;/'
    reject P16 admit 's/if q.pending { q.high }/if q.pending { ticket }/'
    reject P17 schedule 's/!equal(q.key, e.key)/!same_link(q.key, e.key)/'
    reject P18 due 's/t - q.at >= 1000/t - q.at >= 999/'
    reject P19 usable 's/q.phase == 5 || q.phase == 6/q.phase == 4 || q.phase == 6/'
    reject P20 acd_timer 's/{ 2000 } else { 1000 + jitter }/{ 1999 } else { 1000 + jitter }/'
    reject P21 acd_observe 's/if !usable(q) { return acd_conflict(q, t); }/if !usable(q) { return (q, signal(8)); }/'
    reject P22 acd_conflict 's/q.defense_at, 10000/q.defense_at, 9999/'
    reject P23 acd_start 's/q.rate_at, 60000/q.rate_at, 59999/'
    reject P24 acd_timer 's/if q.phase == 1 { q.rate_at = t; }/if q.phase == 2 { q.rate_at = t; }/'
    reject P25 profile_length 's/Some(8 + 2 \* (f.hlen/Some(9 + 2 * (f.hlen/'
    reject P26 profile_header 's/b\[4\] == f.hlen/b[4] == f.plen/'
    reject P27 encode_profile 's/append_bytes(sender, \&p.tha)/append_bytes(sender, \&p.sha)/'
    reject P28 route_matches 's/r.vrf == vrf/r.vrf != vrf/'
    reject P29 proxy_sender '/^fn proxy_sender(/,/^}/s/if !allowed/if allowed/'
    reject P30 publish 's/version <= q.version/version < q.version/'
    reject P31 fresh_row 's/v.key.ip > prev/v.key.ip >= prev/'
    reject P32 publish 's/q.local, 0, now, 0/q.local, 0, now, 1/'
    reject P33 authorized '/^fn authorized(/,/^}/s/now < v.until/now <= v.until/'
    reject P34 inspect_frame '/^fn inspect_frame(/,/^}/s/p.sha == q.mac/p.sha != q.mac/'
    reject P35 charge 's/let window = now \/ 1000/let window = now \/ 999/'
    reject P36 inspect_query '/^fn inspect_query(/,/^}/s/\&\& authorized/\&\& !authorized/'
    reject P37 session_step '/^pub fn session_step(/,/^}/s/generation > q.generation/generation >= q.generation/'
    reject P38 retire '/^fn retire(/,/^}/s/s.trusted = Vec::new();//'
    reject P39 session_scope '/^fn session_scope(/,/^}/s/generation == q.generation/generation <= q.generation/'
    reject P40 session_scope '/^fn session_scope(/,/^}/s/e.mac == q.mac/e.mac != q.mac/'
    reject P41 leaf '/^fn leaf(/,/^}/s/q.b, k/q.c, k/'
    reject P42 indexed_allowed '/^fn indexed_allowed(/,/^}/s/v.mac == mac/v.mac != mac/'
    reject P43 indexed_step '/^pub fn indexed_step(/,/^}/s/q.state.now = e.now;/q.state.now = 0;/'
    reject P44 index '/^pub fn index(/,/^}/s/s.capacity > 4096/s.capacity >= 4096/'
    reject P45 bank '/^fn bank(/,/^}/s/parts.a, false/parts.b, false/'
    reject P46 core_scope '/^fn core_scope(/,/^}/s/q.vrf == x.vrf/q.vrf != x.vrf/'
    reject P47 core_current '/^fn core_current(/,/^}/s/x.revision == q.revision/x.revision <= q.revision/'
    reject P48 core_newer '/^fn core_newer(/,/^}/s/x.revision > q.revision/x.revision >= q.revision/'
    reject P49 core_step '/^pub fn core_step(/,/^}/s/q.active = false;/q.active = true;/'
    reject P50 core_cancel '/^pub fn core_cancel(/,/^}/s/slot.pending = false;/slot.sent = false; slot.pending = false;/'
    reject P51 core_target '/^fn core_target(/,/^}/s/== q.local.ip/!= q.local.ip/'
    reject P52 core_data '/^fn core_data(/,/^}/s/e.mac == q.mac/e.mac != q.mac/'
    reject P53 ipv4_frame '/^fn ipv4_frame(/,/^}/s/>= 60/>= 59/'
    reject P54 ipv4_envelope '/^fn ipv4_envelope(/,/^}/s/if e.kind == 7 {/if e.kind == 6 { return true; } if e.kind == 7 {/'
    reject P55 ipv4_step '/^pub fn ipv4_step(/,/^}/s/ethernet_step(s, e)/step(s, e)/'
    reject P56 profile_admissible '/^pub fn profile_admissible(/,/^}/s/!= 65535/!= 65534/'
    reject P57 endpoint_reply '/^fn endpoint_reply(/,/^}/s/a.kind == 3/a.kind == 2/'
    reject P58 link_local '/^fn link_local(/,/^}/s/>= 2851995648/> 2851995648/'
)
negative_controls
