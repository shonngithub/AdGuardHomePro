#!/usr/bin/env bash
# Exercise the actual container's first-run install and authenticated control API.
set -euo pipefail

image="${1:?usage: test-docker-install.sh IMAGE}"
tmp="$(mktemp -d)"
name="agh-pro-install-$RANDOM-$$"
rule_pid=""

cleanup() {
    local status=$?
    if (( status != 0 )); then
        docker logs "$name" 2>&1 || true
    fi
    if [[ -n "$rule_pid" ]]; then kill "$rule_pid" 2>/dev/null || true; fi
    docker rm -f "$name" >/dev/null 2>&1 || true
    # The container may have created root-owned files in the temporary bind mounts.
    sudo rm -rf -- "$tmp"
}
trap cleanup EXIT

mkdir -p "$tmp/conf" "$tmp/work"
docker run -d --name "$name" \
    -p 127.0.0.1::3000/tcp -p 127.0.0.1::80/tcp \
    -v "$tmp/conf:/opt/adguardhome/conf" \
    -v "$tmp/work:/opt/adguardhome/work" \
    "$image"

install="http://$(docker port "$name" 3000/tcp)"
base="http://$(docker port "$name" 80/tcp)"

wait_http() {
    local url="$1"
    shift
    for _ in $(seq 1 90); do
        if curl --silent --show-error --fail --max-time 4 "$@" "$url" >/dev/null 2>&1; then
            return 0
        fi
        sleep 1
    done
    echo "Timed out waiting for $url" >&2
    return 1
}

echo "Installing from empty conf/work directories"
wait_http "$install/control/install/get_addresses"
curl --fail-with-body --silent --show-error --max-time 120 \
    -H 'Content-Type: application/json' \
    --data '{"web":{"ip":"0.0.0.0","port":80},"dns":{"ip":"0.0.0.0","port":53},"username":"ci-admin","password":"ci-only-password-123","language":"en"}' \
    "$install/control/install/configure"
docker exec "$name" test -s /opt/adguardhome/conf/AdGuardHome.yaml

login() {
    wait_http "$base/login.html"
    curl --fail-with-body --silent --show-error --max-time 15 \
        -c "$tmp/cookies" -H 'Content-Type: application/json' \
        --data '{"name":"ci-admin","password":"ci-only-password-123"}' \
        "$base/control/login"
}

get() {
    curl --fail-with-body --silent --show-error --max-time 15 \
        -b "$tmp/cookies" "$base/$1"
}

echo "Verifying installed dashboard and routing endpoints"
login
get control/status | jq -e 'type == "object" and .running == true'
get control/dns_routing | jq -e '.enabled == false and .default_policy == "legacy"'
curl --fail-with-body --silent --show-error --location --max-time 15 \
    -b "$tmp/cookies" "$base/" -o "$tmp/dashboard.html"
grep -qi '<html' "$tmp/dashboard.html"

# Save a harmless disabled routing configuration and verify it persists.
payload='{"enabled":false,"default_policy":"legacy","groups":{"ci":{"upstreams":["192.0.2.1"]}},"policies":{},"clients":{},"providers":{}}'
curl --fail-with-body --silent --show-error --max-time 15 \
    -b "$tmp/cookies" -H 'Content-Type: application/json' \
    --data "$payload" "$base/control/dns_routing_config" |
    jq -e '.enabled == false and .groups.ci.upstreams == ["192.0.2.1"]'
get control/dns_routing | jq -e '.groups.ci.upstreams == ["192.0.2.1"]'


# Serve a deterministic remote subscription from the Docker host bridge.
mkdir -p "$tmp/rules"
printf '+.example.com\n' > "$tmp/rules/domains.txt"
gateway="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.Gateway}}{{end}}' "$name")"
python3 -m http.server 18973 --bind "$gateway" --directory "$tmp/rules" > "$tmp/rules.log" 2>&1 &
rule_pid=$!
wait_http "http://$gateway:18973/domains.txt"
remote_payload="$(jq -n --arg url "http://$gateway:18973/domains.txt" --arg egress "http://$gateway:18973" '{enabled:true,default_policy:"legacy",groups:{ci:{upstreams:["192.0.2.1"]},domestic:{source:"inherit"},foreign:{source:"custom",proxy:$egress,upstreams:["https://dns.google/dns-query"],fallbacks:["https://cloudflare-dns.com/dns-query"]}},policies:{smart:["RULE-SET,test,foreign","MATCH,domestic"]},clients:{},providers:{test:{url:$url,format:"auto",behavior:"domain",update_interval_hours:24}}}')"
curl --fail-with-body --silent --show-error --max-time 60 \
    -b "$tmp/cookies" -H 'Content-Type: application/json' \
    --data "$remote_payload" "$base/control/dns_routing_config" | jq -e '.enabled == true'
get control/dns_routing_status | jq -e '.test.count == 1 and (.test.error | not)'
printf '<html>bad rule file</html>\n' > "$tmp/rules/domains.txt"
curl --fail-with-body --silent --show-error --max-time 60 \
    -b "$tmp/cookies" -X POST "$base/control/dns_routing_refresh" | jq -e '.test.count == 1 and (.test.error | length > 0)'
kill "$rule_pid"
wait "$rule_pid" || true
rule_pid=""

echo "Restarting and checking persistent installation"
docker restart "$name"
base="http://$(docker port "$name" 80/tcp)"
login
get control/status | jq -e '.running == true'
get control/dns_routing | jq -e '.enabled == true and .groups.ci.upstreams == ["192.0.2.1"] and .providers.test.format == "auto" and .groups.domestic.source == "inherit" and (.groups.foreign.proxy | startswith("http://")) and .groups.foreign.fallbacks == ["https://cloudflare-dns.com/dns-query"]'
get control/dns_routing_status | jq -e '.test.count == 1'
docker exec "$name" test -s /opt/adguardhome/conf/AdGuardHome.yaml

if [[ "${ROUTING_BROWSER_TEST:-0}" == 1 ]]; then
    node client_v2/tests/routing-browser.mjs "$base"
fi

# There must be no registration panic during installation or restart.
docker logs "$name" > "$tmp/container.log" 2>&1
if grep -Ei 'panic serving|conflicts with pattern|duplicated value' "$tmp/container.log"; then
    exit 1
fi
echo "Fresh Docker installation, login, routing save and restart passed."
