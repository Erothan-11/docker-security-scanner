#!/usr/bin/env bash
# Copyright (c) 2025-2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later

set -euo pipefail

# ── Colors & labels ──────────────────────────────────────────────────────────
RED='\033[0;31m'
YEL='\033[0;33m'
GRN='\033[0;32m'
CYN='\033[0;36m'
BLD='\033[1m'
RST='\033[0m'

OK="${GRN}[OK]${RST}"
WARN="${YEL}[WARN]${RST}"
CRIT="${RED}[CRIT]${RST}"

# ── Counters ─────────────────────────────────────────────────────────────────
COUNT_OK=0
COUNT_WARN=0
COUNT_CRIT=0

# ── Output handling ──────────────────────────────────────────────────────────
OUTPUT_FILE=""
TEE_CMD="cat"

log() {
    local msg="$1"
    if [[ -n "$OUTPUT_FILE" ]]; then
        echo -e "$msg" | tee -a "$OUTPUT_FILE"
    else
        echo -e "$msg"
    fi
}

ok()   { ((COUNT_OK++));   log "  $OK   $1"; }
warn() { ((COUNT_WARN++)); log "  $WARN $1"; }
crit() { ((COUNT_CRIT++)); log "  $CRIT $1"; }

header() {
    log ""
    log "${BLD}${CYN}═══ $1 ═══${RST}"
    log ""
}

# ── Usage ────────────────────────────────────────────────────────────────────
usage() {
    cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Docker container and image security scanner.

Options:
  --containers   Scan running containers only
  --images       Scan images only
  --all          Scan containers, images, and daemon (default)
  --output FILE  Write output to FILE (in addition to stdout)
  -h, --help     Show this help message

Examples:
  $(basename "$0") --all
  $(basename "$0") --containers --output report.txt
  $(basename "$0") --images
EOF
    exit 0
}

# ── Argument parsing ─────────────────────────────────────────────────────────
SCAN_CONTAINERS=false
SCAN_IMAGES=false
SCAN_DAEMON=false

while [[ $# -gt 0 ]]; do
    case "$1" in
        --containers) SCAN_CONTAINERS=true; shift ;;
        --images)     SCAN_IMAGES=true;     shift ;;
        --all)
            SCAN_CONTAINERS=true
            SCAN_IMAGES=true
            SCAN_DAEMON=true
            shift
            ;;
        --output)
            if [[ -z "${2:-}" ]]; then
                echo "Error: --output requires a file argument" >&2
                exit 1
            fi
            OUTPUT_FILE="$2"
            : > "$OUTPUT_FILE"   # truncate / create
            shift 2
            ;;
        -h|--help) usage ;;
        *)
            echo "Unknown option: $1" >&2
            usage
            ;;
    esac
done

# Default to --all when nothing is specified
if ! $SCAN_CONTAINERS && ! $SCAN_IMAGES && ! $SCAN_DAEMON; then
    SCAN_CONTAINERS=true
    SCAN_IMAGES=true
    SCAN_DAEMON=true
fi

# ── Pre-flight ───────────────────────────────────────────────────────────────
if ! command -v docker &>/dev/null; then
    echo "Error: docker CLI not found in PATH" >&2
    exit 1
fi

if ! docker info &>/dev/null; then
    echo "Error: cannot connect to Docker daemon (is it running?)" >&2
    exit 1
fi

log "${BLD}Docker Security Scanner${RST}"
log "Date: $(date '+%Y-%m-%d %H:%M:%S')"
log "Host: $(hostname)"

# ══════════════════════════════════════════════════════════════════════════════
#  CONTAINER CHECKS
# ══════════════════════════════════════════════════════════════════════════════
scan_containers() {
    header "CONTAINER SECURITY CHECKS"

    local ids
    ids=$(docker ps -q 2>/dev/null)
    if [[ -z "$ids" ]]; then
        log "  No running containers found."
        return
    fi

    for cid in $ids; do
        local name
        name=$(docker inspect --format '{{.Name}}' "$cid" | sed 's|^/||')
        local image
        image=$(docker inspect --format '{{.Config.Image}}' "$cid")

        log "  ${BLD}Container: ${name}${RST}  (${image})"

        # ── Privileged ───────────────────────────────────────────────────
        local priv
        priv=$(docker inspect --format '{{.HostConfig.Privileged}}' "$cid")
        if [[ "$priv" == "true" ]]; then
            crit "Running in PRIVILEGED mode"
        else
            ok   "Not privileged"
        fi

        # ── Running as root ──────────────────────────────────────────────
        local user
        user=$(docker inspect --format '{{.Config.User}}' "$cid")
        if [[ -z "$user" || "$user" == "root" || "$user" == "0" ]]; then
            warn "Running as root (User='${user:-<unset>}')"
        else
            ok   "Running as non-root user ($user)"
        fi

        # ── Exposed / published ports ────────────────────────────────────
        local ports
        ports=$(docker inspect --format '{{json .NetworkSettings.Ports}}' "$cid")
        if [[ "$ports" != "{}" && "$ports" != "null" ]]; then
            # extract host-bound ports
            local bound
            bound=$(docker inspect --format \
                '{{range $p, $conf := .NetworkSettings.Ports}}{{if $conf}}{{$p}} -> {{(index $conf 0).HostIp}}:{{(index $conf 0).HostPort}}  {{end}}{{end}}' \
                "$cid")
            if [[ -n "$bound" ]]; then
                warn "Published ports: ${bound}"
            else
                ok   "Ports defined but not published to host"
            fi
        else
            ok   "No exposed ports"
        fi

        # ── Sensitive volume mounts ──────────────────────────────────────
        local mounts
        mounts=$(docker inspect --format '{{range .Mounts}}{{.Source}} {{end}}' "$cid")
        local sensitive_found=false
        for path in /etc /var/run/docker.sock /root; do
            for m in $mounts; do
                if [[ "$m" == "$path" || "$m" == "$path/"* ]]; then
                    crit "Sensitive mount: $m"
                    sensitive_found=true
                fi
            done
        done
        if ! $sensitive_found; then
            ok   "No sensitive volume mounts"
        fi

        # ── Resource limits (memory & CPU) ───────────────────────────────
        local mem_limit
        mem_limit=$(docker inspect --format '{{.HostConfig.Memory}}' "$cid")
        local cpu_limit
        cpu_limit=$(docker inspect --format '{{.HostConfig.NanoCpus}}' "$cid")
        local cpu_shares
        cpu_shares=$(docker inspect --format '{{.HostConfig.CpuShares}}' "$cid")
        local cpu_quota
        cpu_quota=$(docker inspect --format '{{.HostConfig.CpuQuota}}' "$cid")

        local no_mem=false no_cpu=false
        if [[ "$mem_limit" == "0" || -z "$mem_limit" ]]; then
            no_mem=true
        fi
        # NanoCpus=0, CpuShares=0 (or 1024 default), CpuQuota=0 means no CPU cap
        if [[ "$cpu_limit" == "0" || -z "$cpu_limit" ]]; then
            if [[ "$cpu_quota" == "0" || -z "$cpu_quota" ]]; then
                no_cpu=true
            fi
        fi

        if $no_mem && $no_cpu; then
            warn "No memory or CPU limits set"
        elif $no_mem; then
            warn "No memory limit set"
        elif $no_cpu; then
            warn "No CPU limit set"
        else
            ok   "Resource limits configured"
        fi

        # ── Health check ─────────────────────────────────────────────────
        local hc
        hc=$(docker inspect --format '{{if .Config.Healthcheck}}yes{{else}}no{{end}}' "$cid" 2>/dev/null || echo "no")
        # docker inspect may return an empty Healthcheck with Test:["NONE"]
        local hc_test
        hc_test=$(docker inspect --format '{{if .Config.Healthcheck}}{{index .Config.Healthcheck.Test 0}}{{end}}' "$cid" 2>/dev/null || true)
        if [[ "$hc" == "no" || "$hc_test" == "NONE" ]]; then
            warn "No health check defined"
        else
            ok   "Health check configured"
        fi

        # ── Host network / PID mode ──────────────────────────────────────
        local net_mode
        net_mode=$(docker inspect --format '{{.HostConfig.NetworkMode}}' "$cid")
        if [[ "$net_mode" == "host" ]]; then
            crit "Using host network mode"
        else
            ok   "Network mode: $net_mode"
        fi

        local pid_mode
        pid_mode=$(docker inspect --format '{{.HostConfig.PidMode}}' "$cid")
        if [[ "$pid_mode" == "host" ]]; then
            crit "Using host PID mode"
        else
            ok   "PID mode: ${pid_mode:-default}"
        fi

        # ── Restart policy ───────────────────────────────────────────────
        local restart
        restart=$(docker inspect --format '{{.HostConfig.RestartPolicy.Name}}' "$cid")
        case "$restart" in
            "no"|"")   warn "Restart policy: none" ;;
            "always")  warn "Restart policy: always (consider unless-stopped)" ;;
            *)         ok   "Restart policy: $restart" ;;
        esac

        log ""
    done
}

# ══════════════════════════════════════════════════════════════════════════════
#  IMAGE CHECKS
# ══════════════════════════════════════════════════════════════════════════════
scan_images() {
    header "IMAGE SECURITY CHECKS"

    local images
    images=$(docker images --format '{{.ID}}' 2>/dev/null)
    if [[ -z "$images" ]]; then
        log "  No images found."
        return
    fi

    for iid in $images; do
        local repo_tag
        repo_tag=$(docker inspect --format '{{index .RepoTags 0}}' "$iid" 2>/dev/null || echo "<none>:<none>")
        log "  ${BLD}Image: ${repo_tag}${RST}  (${iid:0:12})"

        # ── Running as root ──────────────────────────────────────────────
        local user
        user=$(docker inspect --format '{{.Config.User}}' "$iid" 2>/dev/null || true)
        if [[ -z "$user" || "$user" == "root" || "$user" == "0" ]]; then
            warn "Default user is root (User='${user:-<unset>}')"
        else
            ok   "Default user: $user"
        fi

        # ── Tag check (no tag / latest) ──────────────────────────────────
        if [[ "$repo_tag" == *":latest" || "$repo_tag" == "<none>:<none>" ]]; then
            warn "Image uses 'latest' or has no tag ($repo_tag)"
        else
            ok   "Image has a specific tag"
        fi

        # ── Image size ───────────────────────────────────────────────────
        local size_bytes
        size_bytes=$(docker inspect --format '{{.Size}}' "$iid" 2>/dev/null || echo 0)
        local size_mb=$(( size_bytes / 1024 / 1024 ))
        local one_gb=1024
        if (( size_mb > one_gb )); then
            warn "Image size: ${size_mb} MB (> 1 GB)"
        else
            ok   "Image size: ${size_mb} MB"
        fi

        # ── Number of layers ─────────────────────────────────────────────
        local layers
        layers=$(docker inspect --format '{{len .RootFS.Layers}}' "$iid" 2>/dev/null || echo 0)
        if (( layers > 30 )); then
            warn "High layer count: $layers layers"
        else
            ok   "Layer count: $layers"
        fi

        # ── Exposed ports in image ───────────────────────────────────────
        local exposed
        exposed=$(docker inspect --format '{{json .Config.ExposedPorts}}' "$iid" 2>/dev/null || echo "{}")
        if [[ "$exposed" != "{}" && "$exposed" != "null" && -n "$exposed" ]]; then
            warn "Exposed ports in image config: $exposed"
        else
            ok   "No exposed ports in image config"
        fi

        # ── Env vars with potential secrets ──────────────────────────────
        local env_vars
        env_vars=$(docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$iid" 2>/dev/null || true)
        local secret_found=false
        while IFS= read -r line; do
            [[ -z "$line" ]] && continue
            local var_name="${line%%=*}"
            var_name_upper="${var_name^^}"
            if [[ "$var_name_upper" == *PASSWORD* || \
                  "$var_name_upper" == *SECRET*   || \
                  "$var_name_upper" == *KEY*      || \
                  "$var_name_upper" == *TOKEN*    ]]; then
                crit "Potential secret in env: ${var_name}=***"
                secret_found=true
            fi
        done <<< "$env_vars"
        if ! $secret_found; then
            ok   "No obvious secret env vars detected"
        fi

        log ""
    done
}

# ══════════════════════════════════════════════════════════════════════════════
#  DOCKER DAEMON CHECKS
# ══════════════════════════════════════════════════════════════════════════════
scan_daemon() {
    header "DOCKER DAEMON CHECKS"

    # ── Docker socket permissions ────────────────────────────────────────
    local sock="/var/run/docker.sock"
    if [[ -e "$sock" ]]; then
        local perms
        perms=$(stat -c '%a' "$sock" 2>/dev/null || stat -f '%Lp' "$sock" 2>/dev/null || echo "unknown")
        if [[ "$perms" == "660" || "$perms" == "600" ]]; then
            ok   "Docker socket permissions: $perms"
        elif [[ "$perms" == "unknown" ]]; then
            warn "Could not determine socket permissions"
        else
            crit "Docker socket permissions too open: $perms (expected 660 or 600)"
        fi
    else
        warn "Docker socket not found at $sock (may be running rootless or remote)"
    fi

    # ── Docker group members ─────────────────────────────────────────────
    if command -v getent &>/dev/null; then
        local members
        members=$(getent group docker 2>/dev/null | cut -d: -f4 || true)
        if [[ -n "$members" ]]; then
            warn "Users in docker group: $members"
        else
            ok   "No additional users in docker group"
        fi
    elif [[ -f /etc/group ]]; then
        local members
        members=$(grep '^docker:' /etc/group 2>/dev/null | cut -d: -f4 || true)
        if [[ -n "$members" ]]; then
            warn "Users in docker group: $members"
        else
            ok   "No additional users in docker group"
        fi
    else
        warn "Cannot determine docker group membership"
    fi

    # ── Docker version ───────────────────────────────────────────────────
    local version
    version=$(docker version --format '{{.Server.Version}}' 2>/dev/null || echo "unknown")
    if [[ "$version" == "unknown" ]]; then
        warn "Could not determine Docker version"
    else
        ok   "Docker version: $version"
    fi

    # ── Storage driver ───────────────────────────────────────────────────
    local driver
    driver=$(docker info --format '{{.Driver}}' 2>/dev/null || echo "unknown")
    case "$driver" in
        overlay2)
            ok   "Storage driver: $driver (recommended)"
            ;;
        unknown)
            warn "Could not determine storage driver"
            ;;
        *)
            warn "Storage driver: $driver (overlay2 is recommended)"
            ;;
    esac

    # ── Live restore ─────────────────────────────────────────────────────
    local live_restore
    live_restore=$(docker info --format '{{.LiveRestoreEnabled}}' 2>/dev/null || echo "unknown")
    if [[ "$live_restore" == "true" ]]; then
        ok   "Live restore is enabled"
    elif [[ "$live_restore" == "false" ]]; then
        warn "Live restore is disabled (containers stop when daemon restarts)"
    else
        warn "Could not determine live restore status"
    fi

    log ""
}

# ══════════════════════════════════════════════════════════════════════════════
#  MAIN
# ══════════════════════════════════════════════════════════════════════════════
$SCAN_CONTAINERS && scan_containers
$SCAN_IMAGES     && scan_images
$SCAN_DAEMON     && scan_daemon

# ── Summary ──────────────────────────────────────────────────────────────────
header "SCAN SUMMARY"
log "  ${GRN}OK  :${RST} $COUNT_OK"
log "  ${YEL}WARN:${RST} $COUNT_WARN"
log "  ${RED}CRIT:${RST} $COUNT_CRIT"
log ""

TOTAL=$((COUNT_OK + COUNT_WARN + COUNT_CRIT))
if (( COUNT_CRIT > 0 )); then
    log "  ${RED}${BLD}Result: $COUNT_CRIT critical issue(s) found out of $TOTAL checks.${RST}"
elif (( COUNT_WARN > 0 )); then
    log "  ${YEL}${BLD}Result: $COUNT_WARN warning(s) found out of $TOTAL checks. No critical issues.${RST}"
else
    log "  ${GRN}${BLD}Result: All $TOTAL checks passed.${RST}"
fi
log ""

if [[ -n "$OUTPUT_FILE" ]]; then
    log "Report saved to: $OUTPUT_FILE"
fi

# Exit code reflects severity
if (( COUNT_CRIT > 0 )); then
    exit 2
elif (( COUNT_WARN > 0 )); then
    exit 1
else
    exit 0
fi
