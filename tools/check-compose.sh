#!/usr/bin/env sh
# Checks the trust boundary and wiring of the four Compose forms as Compose
# resolves them (`docker compose config --format json`), against the example
# environment files: the exit and Switchyard services, capabilities, mounts,
# which service sees which secret, the settings each service passes on, and
# that the examples and the Compose files agree on what is a setting. It
# replaces the Compose-reading tests of the Python suite
# (tools/test_host_and_routing.py, test_gluetun.py, test_sidecar_tools.py,
# test_pia.py, test_nordvpn_applier.py, test_server_setting.py). Needs Docker
# Compose and jq, no daemon; starts no container, reads no secret and writes
# nothing in the checkout. With Go, it also builds molebridge and checks every
# Compose file `molebridge init` can write.
#   sh tools/check-compose.sh
set -eu
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
fail() { echo "FAIL $1" >&2; exit 1; }
pass() { echo "PASS $1"; }
command -v jq >/dev/null 2>&1 || { echo "SKIP check-compose: jq not found"; exit 0; }
docker compose version >/dev/null 2>&1 || { echo "SKIP check-compose: docker compose not found"; exit 0; }

# resolve <name> <compose file> <env file> [VAR=value ...]: Compose's resolved
# model in $work/<name>.json.
resolve() {
    name=$1; file=$2; envfile=$3; shift 3
    env "$@" docker compose --env-file "$envfile" -f "$file" config --format json > "$work/$name.json" ||
        fail "$file does not resolve with $envfile"
}
# ok <name> <description> <jq expression that is true>
ok() { jq -e "$3" "$work/$1.json" >/dev/null || fail "$1: $2"; }

# Expressions shared by the forms. $svc is a service object.
defs='
def bind($t): [.volumes[]? | select(.target == $t)] | first;
def targets: [.volumes[]?.target];
def sources: [.volumes[]? | (.source // "")];
def hardened: .cap_drop == ["ALL"] and (.security_opt == ["no-new-privileges:true"]) and .read_only == true;
def exitcaps: (.cap_add | sort) == ["DAC_OVERRIDE","NET_ADMIN","NET_RAW"];
def jsonlog: .logging.driver == "json-file" and (.logging.options | keys) == ["max-size"];
def noSecretMounts: [sources[] | select(test("secrets|tunnel"))] == [];
def stateOnly: (targets | sort) == ["/state/applier","/state/panel"];
def pids($n): .deploy.resources.limits.pids == $n;
def mine: .image | test("^ghcr.io/irashack/molebridge(-core)?:");
def coreImage: .image | startswith("ghcr.io/irashack/molebridge-core:");
def allLimited: [.services[] | select(mine) | .deploy.resources.limits.pids] | all(. != null);
'

# --- the native form --------------------------------------------------------
resolve native compose.yaml .env.example
ok native "services are exit and switchyard" '.services | keys == ["exit","switchyard"]'
ok native "no old service, volume or owner record remains" '
  (.volumes | keys) == ["netbird-data"] and
  ([.services[] | .volumes[]? | .target] | map(select(test("/run/molebridge|routing|wait-for|contract-rules"))) == [])'
ok native "both services run the one image, the exit builds it from a checkout" '
  .services.exit.image == .services.switchyard.image and
  (.services.exit.image | startswith("ghcr.io/irashack/molebridge:")) and
  .services.exit.build.dockerfile == "Dockerfile" and (.services.switchyard.build == null)'
ok native "roles by argument" '.services.exit.command == ["exit"] and .services.switchyard.command == ["panel"]'
ok native "the exit is hardened with exactly NET_ADMIN, NET_RAW and DAC_OVERRIDE" '
  '"$defs"' .services.exit | hardened and exitcaps and jsonlog'
ok native "tmpfs on /run and /var/log/netbird, nothing else writable but the volumes" '
  (.services.exit.tmpfs | map(split(":")[0]) | sort) == ["/run","/var/log/netbird"]'
ok native "the exit stops within the grace period, forwards, and fixes path MTU discovery" '
  .services.exit.stop_grace_period == "15s" and
  .services.exit.sysctls["net.ipv4.ip_forward"] == "1" and
  .services.exit.sysctls["net.ipv6.conf.all.forwarding"] == "1" and
  .services.exit.sysctls["net.ipv4.icmp_errors_use_inbound_ifaddr"] == "1" and
  .services.exit.sysctls["net.ipv6.conf.all.disable_ipv6"] == "0" and
  .services.exit.sysctls["net.ipv6.conf.default.disable_ipv6"] == "0"'
ok native "the exit publishes nothing and shares no namespace" '
  .services.exit.ports == null and .services.exit.network_mode == null and
  (.services.exit.networks | keys) == ["default"]'
ok native "the exit mounts the tunnel config and the PIA login read-only, panel state read-only, applier state writable" '
  '"$defs"' .services.exit |
  (bind("/config/wg_confs") | .read_only == true and (.source | endswith("/tunnel/wg_confs"))) and
  (bind("/run/secrets/pia") | .read_only == true and (.bind.create_host_path // false) == false and (.source | endswith("/secrets/pia"))) and
  (bind("/state/panel") | .read_only == true) and
  (bind("/state/applier") | .read_only != true) and
  (bind("/var/lib/netbird") | .type == "volume" and .source == "netbird-data") and
  (targets | length) == 5'
# Resolved output drops env files that are absent, so read the optional pair from the source.
grep -A1 -- '- path: ./secrets/netbird.env' compose.yaml | grep -q 'required: false' &&
    grep -A1 -- '- path: ./secrets/applier.env' compose.yaml | grep -q 'required: false' ||
    fail "compose.yaml: netbird.env and applier.env must be optional env files"
ok native "NetBird settings: required ones set, forbidden ones absent, interface names agree" '
  .services.exit.environment as $e |
  $e.NB_DISABLE_USERSPACE_ROUTING == "true" and $e.NB_DISABLE_DNS == "true" and
  $e.NB_INTERFACE_NAME == $e.OVERLAY_IF and
  $e.NB_EXTRA_IFACE_BLACKLIST == $e.EXIT_IF and
  $e.TUNNEL_BACKEND == "native" and $e.EXIT_KIND == "overlay" and
  ([$e | keys[] | select(test("^(NB_FORCE_USERSPACE|NB_USE_NETSTACK|NB_WG_KERNEL|NB_ENABLE_ROSENPASS|WT_|NB_CONFIG|NB_PROFILE|NB_FOREGROUND|NB_FWMARK|NB_SKIP_SOCKET|NB_USE_LEGACY|NB_DISABLE_CUSTOM)"))] == [])'
ok native "the exit passes every override the binary reads, with the binary's default" '
  .services.exit.environment as $e |
  $e.ROUTING_RECONCILE_INTERVAL == "30" and $e.GUARD_GRACE == "30" and $e.EXIT_TABLE == "51821" and
  $e.OVERLAY_IF == "wt0" and $e.GATUS_ENDPOINT == "molebridge" and $e.STATE_DIR == "/state" and
  $e.PIA_PORT_FORWARD == "off" and $e.PIA_PORT_FORWARD_TARGET == "" and $e.SERVER == "" and $e.EXIT_MTU == ""'
ok native "a healthcheck that asks the binary" '.services.exit.healthcheck.test == ["CMD","/usr/local/bin/molebridge","health"]'
ok native "the memory ceiling covers NordVPN's server list" '(.services.exit.deploy.resources.limits.memory | tonumber) >= 536870912'
ok native "Switchyard: no capabilities, a user, its own network, loopback port, its own mounts only" '
  '"$defs"' .services.switchyard |
  hardened and jsonlog and (has("cap_add") | not) and .user == "1000:1000" and
  (.networks | keys) == ["panel"] and .network_mode == null and
  .ports == [{"mode":"ingress","host_ip":"127.0.0.1","target":8080,"published":"8095","protocol":"tcp"}] and
  stateOnly and noSecretMounts and
  (bind("/state/panel") | .read_only != true) and (bind("/state/applier") | .read_only == true) and
  .healthcheck.test[0] == "CMD"'
ok native "SERVER goes only to the exit" '
  [.services | to_entries[] | select(.value.environment.SERVER != null) | .key] == ["exit"]'
ok native "Switchyard knows the provider, the root statement and the exits" '
  .services.switchyard.environment as $e |
  $e.PROVIDER == "mullvad" and $e.PANEL_ALLOW_ROOT == "" and $e.PANEL_EXITS == "" and $e.STATE_DIR == "/state"'
ok native "process limits: 512 for the exit, 128 for the panel" '
  '"$defs"' (.services.exit | pids(512)) and (.services.switchyard | pids(128)) and allLimited'
pass "native form: two services, hardened, secrets only where they belong"

# One file serves every provider.
for provider in mullvad pia nordvpn; do
    resolve "native-$provider" compose.yaml .env.example "PROVIDER=$provider" "EXIT_IF=$provider"
    ok "native-$provider" "PROVIDER=$provider reaches the exit and Switchyard" "
      .services.exit.environment.PROVIDER == \"$provider\" and .services.switchyard.environment.PROVIDER == \"$provider\" and
      .services.exit.environment.EXIT_IF == \"$provider\" and .services.exit.environment.NB_EXTRA_IFACE_BLACKLIST == \"$provider\""
done
resolve native-root compose.yaml .env.example PANEL_USER=0:0 PANEL_ALLOW_ROOT=1 PANEL_EXITS=a=mullvad,b=pia
ok native-root "PANEL_USER, PANEL_ALLOW_ROOT and PANEL_EXITS reach Switchyard" '
  .services.switchyard.user == "0:0" and .services.switchyard.environment.PANEL_ALLOW_ROOT == "1" and
  .services.switchyard.environment.PANEL_EXITS == "a=mullvad,b=pia"'
if env -u OVERLAY_CIDR docker compose --env-file /dev/null -f compose.yaml config --quiet >/dev/null 2>&1; then
    fail "compose.yaml resolved without OVERLAY_CIDR"
fi
pass "the provider, the root statement and the exits reach the right containers; OVERLAY_CIDR is required"

# --- the gluetun backend ----------------------------------------------------
resolve gluetun compose.gluetun.yaml .env.gluetun.example
ok gluetun "services are exit, gluetun and switchyard" '.services | keys == ["exit","gluetun","switchyard"]'
ok gluetun "gluetun is pinned by digest, has no published ports, and tells its preflight it is an overlay" '
  (.services.gluetun.image | test("^docker.io/qmcgaw/gluetun:v[0-9.]+@sha256:[0-9a-f]{64}$")) and
  .services.gluetun.ports == null and
  .services.gluetun.environment.MOLEBRIDGE_KIND == "overlay" and
  .services.gluetun.entrypoint == ["/bin/sh","/usr/local/bin/molebridge-gluetun-preflight","/gluetun-entrypoint"]'
ok gluetun "gluetun: kernelspace WireGuard, control server on loopback, server list in its own directory" '
  .services.gluetun.environment as $e |
  $e.VPN_TYPE == "wireguard" and $e.WIREGUARD_IMPLEMENTATION == "kernelspace" and
  $e.HTTP_CONTROL_SERVER_ADDRESS == "127.0.0.1:8000" and
  $e.WIREGUARD_PRIVATE_KEY_SECRETFILE == "/run/secrets/wireguard_private_key" and
  $e.STORAGE_FILEPATH == "/gluetun/servers/servers.json" and $e.VPN_INTERFACE == "wg0" and
  .services.gluetun.sysctls["net.ipv4.icmp_errors_use_inbound_ifaddr"] == "1"'
ok gluetun "gluetun mounts the preflight and its three files read-only, and Compose refuses to create them" '
  '"$defs"' .services.gluetun |
  (bind("/usr/local/bin/molebridge-gluetun-preflight") | .read_only == true and (.source | endswith("/routing/gluetun-preflight"))) and
  ([bind("/iptables/post-rules.txt"), bind("/gluetun/auth/config.toml"), bind("/run/secrets/wireguard_private_key")] |
     all(.read_only == true and ((.bind.create_host_path // false) == false))) and
  (bind("/gluetun/servers") | .type == "volume" and .source == "gluetun-servers")'
ok gluetun "the exit joins gluetun and is hardened with the same three capabilities" '
  '"$defs"' .services.exit |
  .network_mode == "service:gluetun" and hardened and exitcaps and jsonlog and .command == ["exit"] and
  .ports == null and .depends_on.gluetun.condition == "service_started" and .depends_on.gluetun.restart == true and
  (.tmpfs | map(split(":")[0]) | sort) == ["/run","/var/log/netbird"]'
ok gluetun "the exit sees the API key, never the role file or the provider key" '
  '"$defs"' .services.exit |
  (bind("/run/secrets/gluetun/api_key") | .read_only == true and (.bind.create_host_path // false) == false) and
  (bind("/gluetun-servers") | .read_only == true and .source == "gluetun-servers") and
  (bind("/state/panel") | .read_only == true) and (bind("/state/applier") | .read_only != true) and
  (bind("/var/lib/netbird") | .source == "netbird-data") and
  ([sources[] | select(test("auth.toml|wireguard_private_key|post-rules|tunnel"))] == [])'
ok gluetun "the exit is the gluetun kind of overlay exit, and its settings agree with gluetun and NetBird" '
  .services.exit.environment as $e | .services.gluetun.environment as $g |
  $e.TUNNEL_BACKEND == "gluetun" and $e.EXIT_KIND == "overlay" and
  ($e.PROVIDER | startswith("gluetun-")) and $e.PROVIDER == "gluetun-" + $g.VPN_SERVICE_PROVIDER and
  $e.GLUETUN_CONTROL_URL == "http://127.0.0.1:8000" and $e.GLUETUN_SERVERS_FILE == "/gluetun-servers/servers.json" and
  $e.GLUETUN_API_KEY_FILE == "/run/secrets/gluetun/api_key" and
  $e.NB_FWMARK_BASE == $e.CONTROL_MARK and $e.NB_EXTRA_IFACE_BLACKLIST == $e.EXIT_IF and $e.EXIT_IF == $g.VPN_INTERFACE and
  $e.NB_WIREGUARD_PORT == $g.FIREWALL_INPUT_PORTS and
  $e.FWMARK_GRACE == "30" and $e.GUARD_GRACE == "30" and $e.HOST_IF == "eth0" and $e.HOST_TABLE == "51822" and
  $e.NB_DISABLE_USERSPACE_ROUTING == "true" and
  ([$e | keys[] | select(test("^(NB_USE_LEGACY|NB_SKIP_SOCKET|NB_DISABLE_CUSTOM|NB_FORCE_USERSPACE)"))] == [])'
ok gluetun "SERVER goes only to the exit" '[.services | to_entries[] | select(.value.environment.SERVER != null) | .key] == ["exit"]'
ok gluetun "Switchyard is the same service as in compose.yaml, for this exit's provider, with no secrets" '
  '"$defs"' .services.switchyard |
  hardened and (has("cap_add") | not) and (.networks | keys) == ["panel"] and stateOnly and noSecretMounts and
  .environment.PROVIDER == "gluetun-nordvpn" and .command == ["panel"]'
ok gluetun "no old service remains" '.services | has("guard") or has("netbird") or has("applier") or has("control-panel") | not'
ok gluetun "volumes" '(.volumes | keys) == ["gluetun-data","gluetun-servers","netbird-data"]'
ok gluetun "gluetun gains no privileges through setuid binaries; its process count is its own" '
  .services.gluetun.security_opt == ["no-new-privileges:true"] and .services.gluetun.cap_add == ["NET_ADMIN"] and
  .services.gluetun.deploy.resources.limits.pids == null'
ok gluetun "process limits: 512 for the exit, 128 for the panel" '
  '"$defs"' (.services.exit | pids(512)) and (.services.switchyard | pids(128)) and allLimited'
pass "gluetun form: three containers, the exit sees the API key only"

# --- the sidecar ------------------------------------------------------------
resolve sidecar compose.sidecar.yaml .env.sidecar.example
ok sidecar "services are exit, example-app, gluetun and switchyard" '.services | keys == ["example-app","exit","gluetun","switchyard"]'
ok sidecar "gluetun is the overlay form's image, tells its preflight it is a sidecar, and has no post-rules" '
  .services.gluetun.image == '"$(jq -c .services.gluetun.image "$work/gluetun.json")"' and
  .services.gluetun.environment.MOLEBRIDGE_KIND == "sidecar" and
  .services.gluetun.entrypoint == '"$(jq -c .services.gluetun.entrypoint "$work/gluetun.json")"' and
  .services.gluetun.ports == null and
  ([.services | .. | strings | select(test("post-rules"))] | length) == 0 and
  (([.services.gluetun.volumes[] | select(.type == "bind")] | map(.target) | sort) ==
     ["/gluetun/auth/config.toml","/run/secrets/wireguard_private_key","/usr/local/bin/molebridge-gluetun-preflight"]) and
  .services.gluetun.environment.HTTP_CONTROL_SERVER_ADDRESS == "127.0.0.1:8000" and
  .services.gluetun.environment.WIREGUARD_IMPLEMENTATION == "kernelspace"'
ok sidecar "the exit is a sidecar: no NetBird, no contract, only the API key, hardened" '
  '"$defs"' .services.exit |
  .network_mode == "service:gluetun" and hardened and exitcaps and jsonlog and .command == ["exit"] and
  .environment.EXIT_KIND == "sidecar" and .environment.TUNNEL_BACKEND == "gluetun" and
  (.environment.PROVIDER | startswith("gluetun-")) and
  ([.environment | keys[] | select(test("^(NB_|OVERLAY|CONTROL_MARK|HOST_|EXIT_TABLE|FWMARK)"))] == []) and
  ([.volumes[] | select(.type == "bind") | .target] | sort) == ["/run/secrets/gluetun/api_key","/state/applier","/state/panel"] and
  (bind("/run/secrets/gluetun/api_key") | .read_only == true and (.bind.create_host_path // false) == false) and
  (.tmpfs | map(split(":")[0])) == ["/run"] and
  .labels["io.molebridge.sidecar-apps"] == "example-app"'
ok sidecar "the example application shares the namespace, pinned, in its profile" '
  .services["example-app"].network_mode == "service:gluetun" and
  (.services["example-app"].image | test("@sha256:[0-9a-f]{64}$")) and
  .services["example-app"].profiles == ["example"]'
ok sidecar "Switchyard: sidecar kind, no capabilities, no secrets, loopback port" '
  '"$defs"' .services.switchyard |
  hardened and (has("cap_add") | not) and stateOnly and noSecretMounts and
  .environment.EXIT_KIND == "sidecar" and .environment.PROVIDER == "gluetun-nordvpn" and
  .ports[0].host_ip == "127.0.0.1" and .ports[0].target == 8080 and (.networks | keys) == ["panel"]'
ok sidecar "the exit and Switchyard run molebridge-core, the image without NetBird; the exit builds its core target from a checkout" '
  '"$defs"' (.services.exit | coreImage) and .services.exit.image == .services.switchyard.image and
  .services.exit.build.target == "core"'
ok sidecar "SERVER goes only to the exit" '[.services | to_entries[] | select(.value.environment.SERVER != null) | .key] == ["exit"]'
ok sidecar "no NetBird volume and no old service" '(.volumes | keys) == ["gluetun-data","gluetun-servers"] and (.services | has("applier") or has("control-panel") | not)'
ok sidecar "gluetun gains no privileges through setuid binaries, as in the overlay form" '
  .services.gluetun.security_opt == ["no-new-privileges:true"] and .services.gluetun.cap_add == ["NET_ADMIN"]'
ok sidecar "process limits: 512 for the exit, 128 for the panel" '
  '"$defs"' (.services.exit | pids(512)) and (.services.switchyard | pids(128)) and allLimited'
ok sidecar "the example application is not restarted by the engine (a reboot would start it before the firewall)" '
  .services["example-app"].restart == "no"'
pass "sidecar form: the exit holds the API key only, gluetun has no post-rules"

# --- the native sidecar -----------------------------------------------------
# Every profile is on, so the example application and port-sync are resolved too.
resolve nsc compose.native-sidecar.yaml .env.native-sidecar.example COMPOSE_PROFILES=example,port-sync
ok nsc "services are exit, example-app, port-sync and switchyard" '.services | keys == ["example-app","exit","port-sync","switchyard"]'
ok nsc "the example application and port-sync run only in their profiles" '
  .services["example-app"].profiles == ["example"] and .services["port-sync"].profiles == ["port-sync"] and
  (.services.exit.profiles == null) and (.services.switchyard.profiles == null)'
ok nsc "the exit and port-sync run the one image, molebridge-core, and so does Switchyard, pinned by digest; the exit builds the core target from a checkout" '
  .services.exit.image == .services.switchyard.image and .services.exit.image == .services["port-sync"].image and
  (.services.exit.image | test("^ghcr.io/irashack/molebridge-core:v[0-9.]+(-rc[.][0-9]+)?@sha256:[0-9a-f]{64}$")) and
  .services.exit.build.dockerfile == "Dockerfile" and .services.exit.build.target == "core" and (.services.switchyard.build == null) and (.services["port-sync"].build == null)'
ok nsc "roles by argument" '
  .services.exit.command == ["exit"] and .services.switchyard.command == ["panel"] and .services["port-sync"].command == ["port-sync"]'
ok nsc "the exit owns the namespace: hardened with exactly NET_ADMIN, NET_RAW and DAC_OVERRIDE, publishing nothing" '
  '"$defs"' .services.exit |
  hardened and exitcaps and jsonlog and .network_mode == null and .ports == null and
  (.networks | keys) == ["default"] and
  .healthcheck.test == ["CMD","/usr/local/bin/molebridge","health"]'
ok nsc "the exit is the native sidecar kind, with no NetBird, no overlay and no forwarding target" '
  .services.exit.environment as $e |
  $e.EXIT_KIND == "sidecar" and $e.TUNNEL_BACKEND == "native" and
  ($e.PROVIDER | IN("mullvad","pia","nordvpn")) and $e.EXIT_IF == $e.PROVIDER and
  ([$e | keys[] | select(test("^(NB_|WT_|OVERLAY)|^PIA_PORT_FORWARD_TARGET$|^GLUETUN_|^SIDECAR_APPS$"))] == [])'
ok nsc "the exit passes every override the binary reads, with the binary's default" '
  .services.exit.environment as $e |
  $e.ROUTING_RECONCILE_INTERVAL == "30" and $e.GUARD_GRACE == "30" and $e.EXIT_TABLE == "51821" and
  $e.HOST_IF == "eth0" and $e.GATUS_ENDPOINT == "molebridge" and $e.GATUS_URL == "" and $e.STATE_DIR == "/state" and
  $e.PIA_PORT_FORWARD == "off" and $e.SERVER == "" and $e.SIDECAR_LAN_CIDRS == "198.51.100.0/24" and $e.SIDECAR_HOST_RESOLVERS == "" and $e.EXIT_MTU == ""'
ok nsc "the exit has tmpfs on /run only, no sysctls (it forwards nothing), and stops within the grace period" '
  (.services.exit.tmpfs | map(split(":")[0])) == ["/run"] and
  ((.services.exit.sysctls // {}) == {}) and .services.exit.stop_grace_period == "15s"'
ok nsc "the memory ceiling covers NordVPN's server list" '(.services.exit.deploy.resources.limits.memory | tonumber) >= 536870912'
ok nsc "the exit mounts the tunnel config and the PIA login read-only, panel state read-only, applier state writable, nothing else" '
  '"$defs"' .services.exit |
  (targets | sort) == ["/config/wg_confs","/run/secrets/pia","/state/applier","/state/panel"] and
  ([.volumes[] | .type] | all(. == "bind")) and
  (bind("/config/wg_confs") | .read_only == true and (.source | endswith("/tunnel/wg_confs"))) and
  (bind("/run/secrets/pia") | .read_only == true and (.bind.create_host_path // false) == false and (.source | endswith("/secrets/pia"))) and
  (bind("/state/panel") | .read_only == true and (.source | endswith("/state/panel"))) and
  (bind("/state/applier") | .read_only != true and (.source | endswith("/state/applier")))'
ok nsc "no NetBird volume and no named volume at all" '
  ((.volumes // {}) == {}) and ([.services[] | .volumes[]? | select(.type == "volume" or (.target | test("netbird")))] == [])'
# Resolved output drops an env file that is absent, so read the optional one from the source.
grep -A1 -- '- path: ./secrets/applier.env' compose.native-sidecar.yaml | grep -q 'required: false' ||
    fail "compose.native-sidecar.yaml: applier.env must be an optional env file"
! grep -q 'netbird.env' compose.native-sidecar.yaml || fail "compose.native-sidecar.yaml names netbird.env"
ok nsc "the applications share the exit's namespace, hardened, with no capabilities added" '
  '"$defs"' [.services["example-app"], .services["port-sync"] |
  .network_mode == "service:exit" and hardened and jsonlog and (has("cap_add") | not) and (has("sysctls") | not) and
  .ports == null and .depends_on.exit.restart == true] | length == 2 and all'
ok nsc "the example application is not restarted by the engine (a reboot would start it before the guards)" '
  .services["example-app"].restart == "no"'
ok nsc "the example application is pinned, only sleeps, mounts nothing and waits for a healthy exit" '
  .services["example-app"] as $a |
  ($a.image | test("^docker.io/library/busybox:[0-9.]+@sha256:[0-9a-f]{64}$")) and
  $a.command == ["sleep","2147483647"] and ($a.volumes == null) and ($a.environment == null) and
  $a.depends_on.exit.condition == "service_healthy"'
ok nsc "port-sync mounts the applier state and its secrets read-only, writes nothing, and sees no tunnel or PIA secret" '
  '"$defs"' .services["port-sync"] |
  (targets | sort) == ["/run/secrets/port-sync","/state/applier"] and
  ([.volumes[] | .type == "bind" and .read_only == true] | all) and
  (bind("/state/applier") | (.source | endswith("/state/applier"))) and
  (bind("/run/secrets/port-sync") | (.bind.create_host_path // false) == false and (.source | endswith("/secrets/port-sync"))) and
  ([sources[] | select(test("tunnel|secrets/pia|applier.env|state/panel|wg_confs"))] == []) and
  (.env_file == null) and .depends_on.exit.condition == "service_started" and
  .user == "1000:1000" and (.tmpfs == null)'
ok nsc "port-sync is configured for qBittorrent through the namespace's loopback, with its login in files" '
  .services["port-sync"].environment as $e |
  $e.STATE_DIR == "/state" and $e.PORT_SYNC_CLIENT == "qbittorrent" and $e.PORT_SYNC_URL == "http://127.0.0.1:8080" and
  $e.PORT_SYNC_USERNAME_FILE == "/run/secrets/port-sync/username" and
  $e.PORT_SYNC_PASSWORD_FILE == "/run/secrets/port-sync/password" and
  ([$e | keys[] | select(test("^(STATE_DIR|PORT_SYNC_[A-Z_]*)$") | not)] == [])'
ok nsc "Switchyard: sidecar kind, no capabilities, a user, its own network, loopback port, its own mounts, no secrets" '
  '"$defs"' .services.switchyard |
  hardened and jsonlog and (has("cap_add") | not) and .user == "1000:1000" and
  (.networks | keys) == ["panel"] and .network_mode == null and
  .ports == [{"mode":"ingress","host_ip":"127.0.0.1","target":8080,"published":"8095","protocol":"tcp"}] and
  stateOnly and noSecretMounts and (.env_file == null) and
  (bind("/state/panel") | .read_only != true) and (bind("/state/applier") | .read_only == true) and
  .environment.EXIT_KIND == "sidecar" and .environment.PROVIDER == "pia" and
  .environment.PANEL_ALLOW_ROOT == "" and .environment.PANEL_EXITS == "" and .environment.STATE_DIR == "/state" and
  .healthcheck.test[0] == "CMD"'
ok nsc "the tunnel, the PIA login and the exit's settings stay with the exit" '
  ([.services | to_entries[] | select(.key != "exit") | .value.volumes[]? | (.source // "") | select(test("tunnel|secrets/pia|wg_confs"))] == []) and
  ([.services | to_entries[] | select(.value.environment.SERVER != null or .value.environment.SIDECAR_LAN_CIDRS != null or .value.environment.SIDECAR_HOST_RESOLVERS != null or .value.environment.EXIT_IF != null) | .key] == ["exit"]) and
  ([.services | to_entries[] | select(.value.environment.PORT_SYNC_URL != null) | .key] == ["port-sync"])'
for provider in mullvad pia nordvpn; do
    resolve "nsc-$provider" compose.native-sidecar.yaml .env.native-sidecar.example "PROVIDER=$provider" "EXIT_IF=$provider"
    ok "nsc-$provider" "PROVIDER=$provider reaches the exit and Switchyard" "
      .services.exit.environment.PROVIDER == \"$provider\" and .services.switchyard.environment.PROVIDER == \"$provider\" and
      .services.exit.environment.EXIT_IF == \"$provider\" and .services.exit.environment.TUNNEL_BACKEND == \"native\""
done
resolve nsc-set compose.native-sidecar.yaml .env.native-sidecar.example COMPOSE_PROFILES=port-sync \
    PANEL_USER=0:0 PANEL_ALLOW_ROOT=1 PANEL_EXITS=a=pia/sidecar HOST_IF=ens3 EXIT_TABLE=51900 \
    SIDECAR_LAN_CIDRS=198.51.100.0/24,2001:db8::/32 SIDECAR_HOST_RESOLVERS=203.0.113.10 PIA_PORT_FORWARD=on PORT_SYNC_URL=http://127.0.0.1:8081
ok nsc-set "the settings reach the container that reads them" '
  .services.switchyard.user == "0:0" and .services.switchyard.environment.PANEL_ALLOW_ROOT == "1" and
  .services.switchyard.environment.PANEL_EXITS == "a=pia/sidecar" and .services["port-sync"].user == "0:0" and
  .services.exit.environment.HOST_IF == "ens3" and .services.exit.environment.EXIT_TABLE == "51900" and
  .services.exit.environment.SIDECAR_LAN_CIDRS == "198.51.100.0/24,2001:db8::/32" and
  .services.exit.environment.SIDECAR_HOST_RESOLVERS == "203.0.113.10" and
  .services.exit.environment.PIA_PORT_FORWARD == "on" and .services["port-sync"].environment.PORT_SYNC_URL == "http://127.0.0.1:8081" and
  (.services | keys) == ["exit","port-sync","switchyard"]'
ok nsc "process limits: 512 for the exit, 128 for port-sync and the panel" '
  '"$defs"' (.services.exit | pids(512)) and (.services["port-sync"] | pids(128)) and (.services.switchyard | pids(128)) and allLimited'
pass "native sidecar form: the exit holds the tunnel and the PIA login, the applications and port-sync hold nothing"

# --- the proxy overlay ------------------------------------------------------
# compose.proxy.yaml adds the proxy (experimental) to the NetBird exit or the
# native sidecar. It must leave every other service exactly as the form alone
# resolves it, and the proxy itself holds nothing but its own state and
# password: no capabilities, a read-only root, a non-root user, the exit's
# applier state read-only, in the exit's namespace, on molebridge-core.
core_image=$(jq -c .services.exit.image "$work/nsc.json")
for form in "native:compose.yaml:.env.example" "nsc:compose.native-sidecar.yaml:.env.native-sidecar.example"; do
    base=${form%%:*}; rest=${form#*:}; file=${rest%%:*}; envfile=${rest#*:}
    name="$base-proxy"
    profiles=
    [ "$base" = nsc ] && profiles=example,port-sync
    COMPOSE_PROFILES=$profiles docker compose --env-file "$envfile" -f "$file" -f compose.proxy.yaml config --format json > "$work/$name.json" ||
        fail "$file with compose.proxy.yaml does not resolve with $envfile"
    jq -e --slurpfile b "$work/$base.json" '
      ((.services | keys) == (($b[0].services | keys) + ["proxy"] | sort)) and
      ([.services | to_entries[] | select(.key != "proxy") | .value == $b[0].services[.key]] | all)' "$work/$name.json" >/dev/null ||
        fail "$name: compose.proxy.yaml changes a service of $file, or adds more than the proxy"
    ok "$name" "the proxy: molebridge-core, no capabilities, non-root, read-only, in the exit's namespace, its own state and password only" '
      '"$defs"' .services.exit as $exit | .services.proxy |
      hardened and jsonlog and (has("cap_add") | not) and .image == '"$core_image"' and coreImage and
      .command == ["proxy"] and .network_mode == "service:exit" and .ports == null and
      .user == "1000:1000" and (.env_file == null) and (has("sysctls") | not) and (.tmpfs == null) and (.privileged != true) and
      .depends_on.exit.condition == "service_healthy" and .depends_on.exit.restart == true and
      .healthcheck.test == ["CMD","/usr/local/bin/molebridge","health","--proxy"] and
      (targets | sort) == ["/run/secrets/proxy","/state/applier","/state/proxy"] and
      ([.volumes[] | .type] | all(. == "bind")) and
      (bind("/state/applier") | .read_only == true and (.source | endswith("/state/applier"))) and
      (bind("/state/proxy") | .read_only != true and (.bind.create_host_path // false) == false and (.source | endswith("/state/proxy"))) and
      (bind("/run/secrets/proxy") | .read_only == true and (.bind.create_host_path // false) == false and (.source | endswith("/secrets/proxy"))) and
      .environment.STATE_DIR == "/state" and
      .environment.PROVIDER == $exit.environment.PROVIDER and .environment.TUNNEL_INTERFACE == $exit.environment.EXIT_IF and
      .environment.PROXY_LISTEN == "127.0.0.1:1080" and .environment.PROXY_MAX_CONNS == "512" and
      .environment.PROXY_MAX_CONNS_PER_CLIENT == "" and .environment.PROXY_IDLE_TIMEOUT == "" and
      .environment.PROXY_PASSWORD_FILE == "/run/secrets/proxy/password" and .environment.PROXY_DNS == "" and .environment.PANEL_ALLOW_ROOT == "" and
      .environment.OVERLAY_IF == ($exit.environment.OVERLAY_IF // "wt0") and
      ([.environment | keys[] | select(test("^(STATE_DIR|PROVIDER|PANEL_ALLOW_ROOT|TUNNEL_INTERFACE|OVERLAY_IF|PROXY_(LISTEN|MAX_CONNS|MAX_CONNS_PER_CLIENT|IDLE_TIMEOUT|PASSWORD_FILE|DNS))$") | not)] == []) and
      pids(128) and .deploy.resources.limits.memory != null'
    ok "$name" "only the proxy mounts its state and password, and it sees no tunnel or provider secret" '
      '"$defs"' ([.services | to_entries[] | select(.key != "proxy") | .value.volumes[]? | (.source // "") | select(test("secrets/proxy|state/proxy"))] == []) and
      ([.services.proxy | sources[] | select(test("tunnel|wg_confs|secrets/pia|applier.env|netbird|state/panel"))] == [])'
done
env PROVIDER=pia EXIT_IF=pia0 OVERLAY_IF=mesh0 PROXY_LISTEN=192.0.2.10:1081 PROXY_MAX_CONNS=64 PROXY_MAX_CONNS_PER_CLIENT=8 PROXY_IDLE_TIMEOUT=600 PROXY_DNS=192.0.2.53 PANEL_USER=0:0 PANEL_ALLOW_ROOT=1 \
    docker compose --env-file .env.example -f compose.yaml -f compose.proxy.yaml config --format json > "$work/proxy-set.json" ||
    fail "compose.proxy.yaml does not resolve with its settings set"
ok proxy-set "the proxy's settings reach it, and the exit's interface names agree with it" '
  .services.proxy.environment as $p | .services.exit.environment as $e |
  $p.PROVIDER == "pia" and $p.TUNNEL_INTERFACE == "pia0" and $e.EXIT_IF == "pia0" and
  $p.OVERLAY_IF == "mesh0" and $e.OVERLAY_IF == "mesh0" and
  $p.PROXY_LISTEN == "192.0.2.10:1081" and $p.PROXY_MAX_CONNS == "64" and $p.PROXY_MAX_CONNS_PER_CLIENT == "8" and
  $p.PROXY_IDLE_TIMEOUT == "600" and $p.PROXY_DNS == "192.0.2.53" and
  $p.PANEL_ALLOW_ROOT == "1" and .services.proxy.user == "0:0"'
pass "proxy overlay: added to the NetBird exit and the native sidecar, hardened, holding only its own state and password"

# --- several exits in one project -------------------------------------------
# docs/examples/several-exits (docs/several-exits.md): one full native sidecar
# and one proxy-only exit, each extending the shipped service. Each exit must
# resolve as the shipped exit does except for its name, its settings' values,
# its own directory's mounts and its fixed address; the proxy as the shipped
# proxy except that it is bound to its own exit; and no mount may reach back
# into the Molebridge directory the services came from.
ex=docs/examples/several-exits
docker compose --env-file "$ex/.env.example" -f "$ex/compose.yaml" config --format json > "$work/several.json" ||
    fail "$ex/compose.yaml does not resolve with its .env.example"
exdir=$(CDPATH='' cd -- "$ex" && pwd)
ok several "services are app, exit-a, exit-b and proxy-b" '.services | keys == ["app","exit-a","exit-b","proxy-b"]'
for e in exit-a exit-b; do
    jq -e --arg e "$e" --arg dir "$exdir/$e/" --slurpfile s "$work/nsc.json" '
      def same: del(.container_name, .environment, .volumes, .networks, .build, .env_file);
      .services[$e] as $x | $s[0].services.exit as $shipped |
      ($x | same) == ($shipped | same) and
      ($x.build == null) and ($x.env_file == null) and
      ($x.container_name == "several-exits-" + $e) and
      ($x.environment | keys) == ($shipped.environment | keys) and
      $x.environment.EXIT_KIND == "sidecar" and $x.environment.TUNNEL_BACKEND == "native" and
      ([$x.volumes[].target] | sort) == ([$shipped.volumes[].target] | sort) and
      ([$x.volumes[].source | startswith($dir)] | all) and
      ($x.networks.default.ipv4_address | type) == "string"' "$work/several.json" >/dev/null ||
        fail "several: $e is not the shipped exit with only its name, settings, own mounts and address changed"
done
jq -e --arg dir "$exdir/exit-b/" --slurpfile s "$work/nsc-proxy.json" '
  def same: del(.container_name, .network_mode, .depends_on, .environment, .volumes);
  .services["proxy-b"] as $p | .services["exit-b"] as $b | $s[0].services.proxy as $shipped |
  ($p | same) == ($shipped | same) and
  $p.network_mode == "service:exit-b" and
  ($p.depends_on | keys) == ["exit-b"] and $p.depends_on["exit-b"].condition == "service_healthy" and $p.depends_on["exit-b"].restart == true and
  ($p.environment | keys) == ($shipped.environment | keys) and
  $p.environment.PROVIDER == $b.environment.PROVIDER and $p.environment.TUNNEL_INTERFACE == $b.environment.EXIT_IF and
  $p.environment.PROXY_LISTEN == ($b.networks.default.ipv4_address + ":1080") and $p.environment.OVERLAY_IF == "eth0" and
  $p.environment.PROXY_PASSWORD_FILE == "/run/secrets/proxy/password" and
  ([$p.volumes[].target] | sort) == ([$shipped.volumes[].target] | sort) and
  ([$p.volumes[].source | startswith($dir)] | all) and
  ([$p.volumes[] | select(.target == "/state/applier") | .read_only] == [true])' "$work/several.json" >/dev/null ||
    fail "several: proxy-b is not the shipped proxy bound to exit-b's namespace, tunnel, address and directory"
ok several "each exit's firewall lets through only the other exit's address; the application holds nothing" '
  '"$defs"' .services["exit-a"] as $a | .services["exit-b"] as $b |
  ($a.environment.SIDECAR_LAN_CIDRS | split(",") | first) == ($b.networks.default.ipv4_address + "/32") and
  $b.environment.SIDECAR_LAN_CIDRS == ($a.networks.default.ipv4_address + "/32") and
  $a.environment.EXIT_IF != "" and $b.environment.EXIT_IF != "" and
  (.services.app | hardened and (has("cap_add") | not) and .network_mode == "service:exit-a" and .volumes == null and
    .depends_on["exit-a"].condition == "service_healthy") and
  ([.services | to_entries[] | select(.key != "proxy-b") | .value.volumes[]? | (.source // "") | select(test("secrets/proxy|state/proxy"))] == [])'
pass "several exits: each exit and proxy is the shipped one with its own name, settings, directory and address"

# --- the settings -----------------------------------------------------------
# .env.example lists at most 20 settings, once each, and every one is read by
# the Compose file; every ${NAME} the Compose files use that has no default
# is a documented requirement.
count=$(grep -cE '^[A-Z][A-Z0-9_]*=' .env.example)
[ "$count" -le 20 ] || fail ".env.example has $count settings, more than 20"
dups=$(grep -E '^[A-Z][A-Z0-9_]*=' .env.example | cut -d= -f1 | sort | uniq -d)
[ -z "$dups" ] || fail ".env.example sets $dups twice"
for envfile in .env.example .env.gluetun.example .env.sidecar.example .env.native-sidecar.example; do
    # also: the file a form may extend.
    also=compose.yaml
    case $envfile in
        .env.example) file=compose.yaml ;;
        .env.gluetun.example) file=compose.gluetun.yaml ;;
        .env.native-sidecar.example) file=compose.native-sidecar.yaml; also=compose.native-sidecar.yaml ;;
        *) file=compose.sidecar.yaml ;;
    esac
    for name in $(grep -E '^[A-Z][A-Z0-9_]*=' "$envfile" | cut -d= -f1); do
        # Compose itself reads these.
        case $name in COMPOSE_FILE|COMPOSE_PROFILES|COMPOSE_PROJECT_NAME) continue ;; esac
        # Used by this file, or by compose.yaml when this file extends it.
        grep -Eq "[$][{]${name}[:}?-]" "$file" "$also" || fail "$envfile sets $name, which $file does not read"
    done
    if grep -qE '(SECRET|PASSWORD|TOKEN|PRIVATE_KEY|API_KEY)[A-Z_]*=.' "$envfile"; then
        fail "$envfile sets something that looks like a secret"
    fi
done
pass ".env.example has $count settings, each read by its Compose file, none secret"
grep -qx 'COMPOSE_FILE=compose.gluetun.yaml' .env.gluetun.example || fail ".env.gluetun.example must select compose.gluetun.yaml"
grep -qx 'COMPOSE_FILE=compose.sidecar.yaml' .env.sidecar.example &&
    grep -qx 'COMPOSE_PROFILES=example' .env.sidecar.example &&
    grep -qx 'SIDECAR_APPS=example-app' .env.sidecar.example || fail ".env.sidecar.example must select the sidecar file, the example profile and its application"
grep -qx 'COMPOSE_FILE=compose.native-sidecar.yaml' .env.native-sidecar.example &&
    grep -qx 'COMPOSE_PROFILES=example' .env.native-sidecar.example || fail ".env.native-sidecar.example must select the native sidecar file and the example profile"
# The other direction for the native sidecar: every ${NAME} its Compose file
# reads is set in the example or documented in its closing comment.
overrides=$(sed -n '/^# Overrides you may add/,$p' .env.native-sidecar.example)
[ -n "$overrides" ] || fail ".env.native-sidecar.example has no closing comment on overrides"
for name in $(grep -oE '[$][{][A-Z][A-Z0-9_]*' compose.native-sidecar.yaml | cut -c3- | sort -u); do
    grep -qE "^${name}=" .env.native-sidecar.example && continue
    printf '%s\n' "$overrides" | grep -Eq "(^|[^A-Za-z0-9_])${name}([^A-Za-z0-9_]|$)" ||
        fail "compose.native-sidecar.yaml reads $name, which .env.native-sidecar.example neither sets nor documents as an override"
done
! grep -q '^COMPOSE_FILE=' .env.example || fail ".env.example must not select a Compose file"

# The pinned tag is the same for both images in every Compose file, the
# NetBird forms name only molebridge and the sidecar forms only
# molebridge-core, and none still names a service from 0.7.
refs=$(grep -hoE 'ghcr\.io/irashack/molebridge(-core)?:[A-Za-z0-9._-]+' compose.yaml compose.gluetun.yaml compose.sidecar.yaml compose.native-sidecar.yaml compose.proxy.yaml | sed 's/.*://' | sort -u)
[ "$(echo "$refs" | wc -l | tr -d ' ')" = 1 ] || fail "the Compose files name different Molebridge image tags: $refs"
! grep -nE 'ghcr\.io/irashack/molebridge-core' compose.yaml compose.gluetun.yaml || fail "a NetBird form names molebridge-core"
! grep -nE 'ghcr\.io/irashack/molebridge[:@]' compose.sidecar.yaml compose.native-sidecar.yaml compose.proxy.yaml || fail "a sidecar form or the proxy names the image with NetBird"
if grep -nE 'exit-run|guard-run|wait-for-guards|contract-rules|routing/molebridge-exit|tools/molebridge\.py|applier/Dockerfile|routing/Dockerfile|python3? ' compose.yaml compose.gluetun.yaml compose.sidecar.yaml compose.native-sidecar.yaml; then
    fail "a Compose file still names a 0.7 service, script or helper"
fi
[ ! -e compose.pia.yaml ] && [ ! -e compose.nordvpn.yaml ] || fail "compose.pia.yaml or compose.nordvpn.yaml is back"
pass "one image tag, no 0.7 leftovers"

# --- molebridge init --------------------------------------------------------
# Every combination `molebridge init` accepts, written with --answers into a
# directory of its own. Each output resolves with its own .env, and each of
# its services resolves exactly as the same service of the shipped form it
# comes from (resolved with init's .env, mount paths taken relative to each
# file's directory, `build:` and profiles set aside): so every check above
# holds for init's services too. Combinations init refuses must say why and
# write nothing. Needs Go to build the binary. A multi-provider exit
# (several providers: PROVIDERS) is compose.yaml's exit but for PROVIDERS and
# one tunnel-config mount per provider in place of the tunnel/wg_confs
# directory, which get a check of their own.
if ! command -v go >/dev/null 2>&1; then
    echo "SKIP init: go not found"
    echo "all Compose checks passed"
    exit 0
fi
go build -o "$work/molebridge" ./cmd/molebridge || fail "molebridge does not build"
core_image=$(jq -c .services.exit.image "$work/nsc.json")
# check_init <n> <shipped file> <expected services>: init's output in $work/init-<n>.
check_init() {
    n=$1; src=$2; want=$3; dir="$work/init-$n"
    multi=$(sed -n 's/^PROVIDERS=//p' "$dir/.env")
    # A headless PIA or NordVPN exit requires SERVER: it must not resolve
    # without one, and is checked with a placeholder.
    server=
    if grep -q 'SERVER:?' "$dir/compose.yaml"; then
        docker compose --project-directory "$dir" -f "$dir/compose.yaml" --env-file "$dir/.env" config --format json >/dev/null 2>&1 &&
            fail "init-$n: its compose.yaml resolves without the SERVER its headless exit needs"
        server=example-server
    fi
    env ${server:+SERVER=$server} docker compose --project-directory "$dir" -f "$dir/compose.yaml" --env-file "$dir/.env" config --format json > "$work/init-$n.json" ||
        fail "init-$n: its compose.yaml does not resolve with its .env ($(cat "$work/answers-$n.json"))"
    profiles=$(sed -n 's/^COMPOSE_PROFILES=//p' "$dir/.env")
    case " $want " in *" port-sync "*) profiles="$profiles,port-sync" ;; esac
    env COMPOSE_PROFILES="$profiles" ${server:+SERVER=$server} docker compose --project-directory "$root" -f "$src" --env-file "$dir/.env" config --format json > "$work/init-$n-shipped.json" ||
        fail "init-$n: $src does not resolve with init's .env"
    jq -e --slurpfile s "$work/init-$n-shipped.json" --arg di "$dir" --arg dr "$root" --arg want "$want" --arg multi "$multi" '
      def strip($d): walk(if type == "string" and startswith($d + "/") then .[($d | length):] else . end);
      def unmulti: if $multi == "" then . else
        # A multi-provider exit refuses failover and the network exchange,
        # so init leaves out the settings the single-provider exit passes.
        .exit |= (del(.environment.PROVIDERS, .environment.MULLVAD_PORT, .environment.FAILOVER, .environment.FAILOVER_SERVERS,
          .environment.FAILOVER_AFTER, .environment.FAILOVER_RETURN, .environment.EXCHANGE_URL,
          .environment.EXCHANGE_EXIT_ID) | .volumes |= map(select(.target | startswith("/config/wg_confs") | not))) |
        if has("switchyard") then .switchyard |= del(.environment.PROVIDERS) else . end end;
      # With the proxy beside Switchyard, init turns on the proxy view: its
      # setting and read-only mount are checked below, not in the shipped file.
      def unview: if (($want | split(" ")) | index("proxy")) and has("switchyard") then
        .switchyard |= (del(.environment.PANEL_PROXY_STATUS) | .volumes |= map(select(.target != "/state/proxy"))) else . end;
      def norm($d): .services | map_values(del(.build, .profiles)) | strip($d) | unmulti;
      (norm($di) | unview) as $i | ($s[0] | norm($dr)) as $sh |
      (($i | keys) == ($want | split(" ") | sort)) and
      ([$i | to_entries[] | select(.key != "proxy") | .value == $sh[.key]] | all)' "$work/init-$n.json" >/dev/null ||
        fail "init-$n: its services are not $want as $src resolves them ($(cat "$work/answers-$n.json"))"
    if [ -n "$multi" ]; then
        [ "$src" = compose.yaml ] || fail "init-$n: a multi-provider exit from $src"
        jq -e --arg p "$multi" '
          ($p | split(",")) as $names | .services.exit as $e |
          ($names | length) >= 2 and ($names | length) <= 3 and
          $e.environment.PROVIDERS == $p and $e.environment.PROVIDER == $names[0] and
          $e.environment.EXIT_IF == "vpn" and $e.environment.NB_EXTRA_IFACE_BLACKLIST == "vpn" and
          $e.environment.EXIT_KIND == "overlay" and $e.environment.TUNNEL_BACKEND == "native" and
          (.services.switchyard == null or .services.switchyard.environment.PROVIDERS == $p) and
          ([$e.volumes[]? | select(.target | startswith("/config/wg_confs"))] as $v |
            ($v | map(.target)) == ($names | map("/config/wg_confs/" + . + ".conf")) and
            ($v | map(.source | sub("^.*/tunnel/wg_confs/"; ""))) == ($names | map(. + ".conf")) and
            ($v | all(.type == "bind" and .read_only == true and (.bind.create_host_path // false) == false)))' \
            "$work/init-$n.json" >/dev/null ||
            fail "init-$n: the multi-provider exit is not PROVIDERS=$multi, PROVIDER its first, EXIT_IF=vpn and one read-only tunnel-config mount per provider, with the panel given the same PROVIDERS"
    fi
    ok "init-$n" "every Molebridge service has a process limit" "$defs allLimited"
    case " $want " in *" proxy "*)
        ok "init-$n" "the proxy: molebridge-core, no capabilities, non-root, in the exit's namespace, its own state and password only" '
          '"$defs"' .services.exit as $exit | .services.proxy |
          hardened and jsonlog and (has("cap_add") | not) and .image == '"$core_image"' and
          .command == ["proxy"] and .network_mode == "service:exit" and .ports == null and
          .user == "1000:1000" and (.env_file == null) and (has("sysctls") | not) and
          .depends_on.exit.condition == "service_healthy" and .depends_on.exit.restart == true and
          (targets | sort) == ["/run/secrets/proxy","/state/applier","/state/proxy"] and
          (bind("/state/applier") | .read_only == true and (.source | endswith("/state/applier"))) and
          (bind("/state/proxy") | .read_only != true and (.bind.create_host_path // false) == false and (.source | endswith("/state/proxy"))) and
          (bind("/run/secrets/proxy") | .read_only == true and (.bind.create_host_path // false) == false and (.source | endswith("/secrets/proxy"))) and
          .environment.PROXY_PASSWORD_FILE == "/run/secrets/proxy/password" and
          .environment.PROXY_LISTEN == "127.0.0.1:1080" and .environment.PROXY_MAX_CONNS == "512" and
          .environment.STATE_DIR == "/state" and .environment.PANEL_ALLOW_ROOT == "" and
          .environment.TUNNEL_INTERFACE == $exit.environment.EXIT_IF and .environment.PROVIDER == $exit.environment.PROVIDER and
          pids(128)'
        ok "init-$n" "only the proxy mounts its state and password, but for Switchyard's read-only view of proxy.json" '
          [.services | to_entries[] | select(.key != "proxy") | .key as $k | .value.volumes[]? |
            select((.source // "") | test("secrets/proxy|state/proxy")) |
            select(($k == "switchyard" and .target == "/state/proxy" and .read_only == true and (.source | endswith("/state/proxy"))) | not)] == []'
        case " $want " in *" switchyard "*)
            ok "init-$n" "Switchyard shows the proxy: PANEL_PROXY_STATUS and proxy.json's directory read-only" '
              .services.switchyard.environment.PANEL_PROXY_STATUS == "/state/proxy/proxy.json" and
              ([.services.switchyard.volumes[] | select(.target == "/state/proxy")] | length == 1 and .[0].read_only == true)'
            ;;
        esac
        ;;
    esac
    for name in $(grep -E '^[A-Z][A-Z0-9_]*=' "$dir/.env" | cut -d= -f1); do
        case $name in COMPOSE_PROFILES) continue ;; esac
        grep -Eq "[$][{]${name}[:}?-]" "$dir/compose.yaml" || fail "init-$n: .env sets $name, which its compose.yaml does not read"
    done
    if grep -qE '(SECRET|PASSWORD|TOKEN|PRIVATE_KEY|API_KEY)[A-Z_]*=.' "$dir/.env"; then
        fail "init-$n: .env sets something that looks like a secret"
    fi
    case $src in compose.gluetun.yaml|compose.sidecar.yaml)
        cmp -s "$dir/routing/gluetun-preflight" routing/gluetun-preflight || fail "init-$n: routing/gluetun-preflight is not the shipped one" ;;
    *)
        [ ! -e "$dir/routing" ] || fail "init-$n: a native form has routing/" ;;
    esac
}
n=0
# init_all <binary> <combinations it must accept>: every set of answers.
init_all() {
    bin=$1; expect=$2; accepted=0
    for provider in mullvad pia nordvpn gluetun-fastestvpn gluetun-ivpn gluetun-mullvad gluetun-nordvpn \
            gluetun-surfshark gluetun-windscribe gluetun-airvpn gluetun-protonvpn wireguard \
            mullvad,pia mullvad,nordvpn pia,mullvad pia,nordvpn nordvpn,mullvad nordvpn,pia \
            mullvad,pia,nordvpn mullvad,nordvpn,pia pia,mullvad,nordvpn pia,nordvpn,mullvad \
            nordvpn,mullvad,pia nordvpn,pia,mullvad \
            mullvad,mullvad mullvad,gluetun-nordvpn mullvad,pia,nordvpn,gluetun-ivpn; do
        for ways in '"netbird-exit"' '"sidecar"' '"proxy"' '"netbird-exit","sidecar"' '"netbird-exit","proxy"' \
                '"sidecar","proxy"' '"netbird-exit","sidecar","proxy"'; do
            for extras in '' '"switchyard"' '"port-sync"' '"switchyard","port-sync"'; do
                n=$((n + 1))
                printf '{"schema":1,"provider":"%s","ways_in":[%s],"extras":[%s]}\n' "$provider" "$ways" "$extras" > "$work/answers-$n.json"
                if ! "$bin" init --out "$work/init-$n" --answers "$work/answers-$n.json" > "$work/init-$n.log" 2>&1; then
                    grep -q '^molebridge init: ' "$work/init-$n.log" || fail "init-$n: failed without saying why"
                    [ ! -e "$work/init-$n/compose.yaml" ] && [ ! -e "$work/init-$n/.env" ] || fail "init-$n: a refused combination wrote files"
                    continue
                fi
                accepted=$((accepted + 1))
                src=$(sed -n 's/.*: the services of \(compose[a-z.-]*\) with .*/\1/p' "$work/init-$n.log")
                want=$(sed -n 's/.*: the services of compose[a-z.-]* with \(.*\)[.]$/\1/p' "$work/init-$n.log" | sed 's/, / /g')
                [ -n "$src" ] && [ -n "$want" ] || fail "init-$n: init did not say what it wrote"
                check_init "$n" "$src" "$want"
            done
        done
    done
    # TestEveryCombination (internal/tools/initmenu) counts the same.
    [ "$accepted" = "$expect" ] || fail "$bin accepted $accepted combinations, want $expect"
}
init_all "$work/molebridge" 76
"$work/molebridge" init --out "$work/init-1" --answers "$work/answers-1.json" >/dev/null 2>&1 &&
    fail "init overwrote an earlier output without --force"
# --image and --core-image (issue 130). Given the shipped files' own pins,
# init writes what it writes without them but for two header lines. Given
# another release's images, every Molebridge image it writes is one of them,
# and the result still resolves.
shipped_image=$(jq -r .services.exit.image "$work/native.json")
shipped_core=$(jq -r .services.exit.image "$work/nsc.json")
zero=sha256:0000000000000000000000000000000000000000000000000000000000000000
other_image=ghcr.io/irashack/molebridge:v99.0.0@$zero
other_core=ghcr.io/irashack/molebridge-core:v99.0.0@$zero
for answers in '{"schema":1,"provider":"pia","ways_in":["netbird-exit","proxy"],"extras":["switchyard"]}' \
        '{"schema":1,"provider":"pia","ways_in":["sidecar","proxy"],"extras":["switchyard","port-sync"]}' \
        '{"schema":1,"provider":"gluetun-ivpn","ways_in":["netbird-exit"],"extras":["switchyard"]}' \
        '{"schema":1,"provider":"gluetun-ivpn","ways_in":["sidecar"],"extras":["switchyard"]}'; do
    n=$((n + 1))
    printf '%s\n' "$answers" > "$work/answers-$n.json"
    for out in plain pinned other; do
        case $out in
            plain) set -- ;;
            pinned) set -- --image "$shipped_image" --core-image "$shipped_core" ;;
            other) set -- --image "$other_image" --core-image "$other_core" ;;
        esac
        "$work/molebridge" init --out "$work/init-$n-$out" --answers "$work/answers-$n.json" "$@" > "$work/init-$n-$out.log" 2>&1 ||
            fail "init-$n: init failed with ${*:-no images} ($answers): $(cat "$work/init-$n-$out.log")"
    done
    grep -v -e '^# The Molebridge images are not that file' -e '^# images init was given' "$work/init-$n-pinned/compose.yaml" |
        cmp -s - "$work/init-$n-plain/compose.yaml" ||
        fail "init-$n: --image and --core-image with the shipped pins changed more than the header ($answers)"
    dir="$work/init-$n-other"
    docker compose --project-directory "$dir" -f "$dir/compose.yaml" --env-file "$dir/.env" config --format json > "$work/init-$n-other.json" ||
        fail "init-$n: with --image and --core-image its compose.yaml does not resolve ($answers)"
    jq -e --arg i "$other_image" --arg c "$other_core" '
      [.services[] | .image | select(test("^ghcr.io/irashack/"))] as $m |
      ($m | length) > 0 and ($m | all(. == $i or . == $c))' "$work/init-$n-other.json" >/dev/null ||
        fail "init-$n: with --image and --core-image a Molebridge image is not one of them ($answers)"
    # Swapped back, the two outputs are the same: each pin became the image
    # of its own repository.
    sed -e "s#$other_image#$shipped_image#g" -e "s#$other_core#$shipped_core#g" -e '/^# The Molebridge images are not that file/d' \
        -e '/^# images init was given/d' "$dir/compose.yaml" | cmp -s - "$work/init-$n-plain/compose.yaml" ||
        fail "init-$n: --image and --core-image changed more than the Molebridge pins and the header ($answers)"
done
pass "init: --image and --core-image replace every Molebridge pin and nothing else"
pass "init: 76 combinations written, each resolving as the shipped forms' services, the proxy hardened, the 24 multi-provider exits with PROVIDERS and one tunnel-config mount per provider"
echo "all Compose checks passed"
