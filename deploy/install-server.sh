#!/usr/bin/env bash
# ==============================================================================
# AetherDesk 信令 (aether-signal) + 中继 (aether-relay / eBPF-XDP) 一键部署脚本
# 兼容系统: Debian / Ubuntu / CentOS / RHEL / Rocky / AlmaLinux / Fedora / Anolis
# 核心特性:
#   1. 自动拉取 GitHub 最新 Release 静态 musl 二进制（无需服务器编译）
#   2. 自动优化 Linux 内核网络参数（BBR + FQ + 32MiB Socket 缓冲 + NAPI + FD 上限）
#   3. 自动检测内核/BTF/网卡是否支持 eBPF/XDP，不支持或运行时挂载失败自动降级普通 Relay
#   4. 强制提示输入必填的 AETHER_RELAY_CONTROL_TOKEN（支持自定义或输入 auto 自动生成）
#   5. 清晰提示并可选自动放行所需防火墙端口（TCP 8440 / TCP+UDP 3340 / UDP 3478）
#   6. 优先使用 Docker / Podman（零镜像仓库依赖 FROM scratch），无容器引擎自动注册 systemd 服务
# ==============================================================================
set -euo pipefail

GITHUB_REPO="yijinglab/AetherDesk"
INSTALL_DIR="${AETHER_INSTALL_DIR:-/opt/aetherdesk}"
SIGNAL_PORT="${AETHER_SIGNAL_PORT:-8440}"
RELAY_PORT="${AETHER_RELAY_PORT:-3340}"
RELAY_UDP_PORT="${AETHER_RELAY_UDP_PORT:-3478}"
RELAY_UDP_WORKERS="${AETHER_RELAY_UDP_WORKERS:-0}"
RELAY_UDP_SOCK_BUF_MB="${AETHER_RELAY_UDP_SOCK_BUF_MB:-16}"
RELAY_UDP_SESSION_MBPS="${AETHER_RELAY_UDP_SESSION_MBPS:-120}"
CONTROL_TOKEN="${AETHER_RELAY_CONTROL_TOKEN:-}"
TARGET_VERSION="${AETHER_VERSION:-}"
GH_PROXY="${GITHUB_PROXY:-}"

FORCE_RUNTIME="auto" # auto | docker | podman | systemd
FORCE_NO_XDP=0
FIREWALL_MODE="ask" # ask | open | skip
ACTION="install"    # install | status | uninstall

OS_ID="unknown"
OS_PRETTY="Linux"
PKG_MGR=""
DEFAULT_IFACE=""
PUBLIC_IP=""
USE_XDP=0
XDP_REASON=""
XDP_RUNTIME_MODE="off"
HAS_CAP_BPF=0
DEPLOY_MODE=""
DOCKER_COMPOSE_CMD=""
RELEASE_TAG=""
RELEASE_API_JSON=""
OFFICIAL_SHA256SUMS=""
GH_PREFIX=""

# ----------------------------- 终端颜色与日志 ----------------------------------
if [ -t 1 ]; then
    C_RESET='\033[0m'
    C_BOLD='\033[1m'
    C_RED='\033[0;31m'
    C_GREEN='\033[0;32m'
    C_YELLOW='\033[1;33m'
    C_BLUE='\033[0;34m'
    C_CYAN='\033[0;36m'
else
    C_RESET=''
    C_BOLD=''
    C_RED=''
    C_GREEN=''
    C_YELLOW=''
    C_BLUE=''
    C_CYAN=''
fi

log_info()  { printf "%b[信息]%b %s\n" "${C_CYAN}" "${C_RESET}" "$*"; }
log_ok()    { printf "%b[成功]%b %s\n" "${C_GREEN}" "${C_RESET}" "$*"; }
log_warn()  { printf "%b[提示]%b %s\n" "${C_YELLOW}" "${C_RESET}" "$*"; }
log_err()   { printf "%b[错误]%b %s\n" "${C_RED}" "${C_RESET}" "$*" >&2; }
log_step()  { printf "\n%b==> %s%b\n" "${C_BOLD}${C_BLUE}" "$*" "${C_RESET}"; }

die() {
    log_err "$*"
    exit 1
}

has_tty() {
    ( : </dev/tty ) 2>/dev/null
}

usage() {
    cat <<'EOF'
AetherDesk 信令 + 中继服务一键部署脚本

用法:
  sudo bash install-server.sh [选项]

常用选项:
  --token <TOKEN>          指定必填的 AETHER_RELAY_CONTROL_TOKEN（未提供则交互式输入）
  --signal-port <PORT>     信令服务 TCP 端口（默认: 8440）
  --relay-port <PORT>      中继控制面 TCP/UDP(QAD) 端口（默认: 3340）
  --relay-udp-port <PORT>  中继高速 UDP / XDP 转发端口（默认: 3478）
  --session-mbps <MBPS>    单会话 UDP 带宽上限 Mbps（默认: 120）
  --version <TAG>          指定部署版本 Tag（例如 v0.2.110，默认自动拉取最新正式版）
  --gh-proxy <URL>         GitHub 下载加速前缀（例如 https://ghfast.top）
  --install-dir <DIR>      安装目录（默认: /opt/aetherdesk）
  --docker                 强制使用 Docker 部署
  --podman                 强制使用 Podman 部署（自动配置开机自启与 SELinux/XDP 权限）
  --systemd                强制注册为 Linux systemd 服务（忽略已安装的 Docker / Podman）
  --no-xdp                 禁用 eBPF/XDP，直接部署普通高性能中继
  --open-firewall          自动放行本机 ufw / firewalld 防火墙端口（不再交互询问）
  --skip-firewall          跳过本机防火墙自动放行
  --status                 查看已部署服务状态与实时 /healthz 健康检查
  --uninstall              卸载 AetherDesk 信令与中继服务（保留/提示数据目录）
  -h, --help               显示本帮助信息

环境变量等价支持:
  AETHER_RELAY_CONTROL_TOKEN / AETHER_SIGNAL_PORT / AETHER_RELAY_PORT
  AETHER_RELAY_UDP_PORT / AETHER_VERSION / GITHUB_PROXY

示例:
  curl -fsSL https://raw.githubusercontent.com/yijinglab/AetherDesk/main/deploy/install-server.sh -o install-server.sh
  sudo bash install-server.sh
EOF
}

parse_args() {
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --token)
                [ "$#" -ge 2 ] || die "--token 缺少参数值"
                CONTROL_TOKEN="$2"
                shift 2
                ;;
            --signal-port)
                [ "$#" -ge 2 ] || die "--signal-port 缺少参数值"
                SIGNAL_PORT="$2"
                shift 2
                ;;
            --relay-port)
                [ "$#" -ge 2 ] || die "--relay-port 缺少参数值"
                RELAY_PORT="$2"
                shift 2
                ;;
            --relay-udp-port)
                [ "$#" -ge 2 ] || die "--relay-udp-port 缺少参数值"
                RELAY_UDP_PORT="$2"
                shift 2
                ;;
            --session-mbps)
                [ "$#" -ge 2 ] || die "--session-mbps 缺少参数值"
                RELAY_UDP_SESSION_MBPS="$2"
                shift 2
                ;;
            --version)
                [ "$#" -ge 2 ] || die "--version 缺少参数值"
                TARGET_VERSION="$2"
                shift 2
                ;;
            --gh-proxy)
                [ "$#" -ge 2 ] || die "--gh-proxy 缺少参数值"
                GH_PROXY="$2"
                shift 2
                ;;
            --install-dir)
                [ "$#" -ge 2 ] || die "--install-dir 缺少参数值"
                INSTALL_DIR="$2"
                shift 2
                ;;
            --docker)
                FORCE_RUNTIME="docker"
                shift
                ;;
            --podman)
                FORCE_RUNTIME="podman"
                shift
                ;;
            --systemd)
                FORCE_RUNTIME="systemd"
                shift
                ;;
            --no-xdp)
                FORCE_NO_XDP=1
                shift
                ;;
            --open-firewall)
                FIREWALL_MODE="open"
                shift
                ;;
            --skip-firewall)
                FIREWALL_MODE="skip"
                shift
                ;;
            --status)
                ACTION="status"
                shift
                ;;
            --uninstall)
                ACTION="uninstall"
                shift
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            *)
                die "未知参数: $1（使用 --help 查看用法）"
                ;;
        esac
    done
}

validate_port() {
    local name="$1"
    local val="$2"
    if ! [[ "$val" =~ ^[0-9]+$ ]] || [ "$val" -lt 1 ] || [ "$val" -gt 65535 ]; then
        die "${name} 端口无效: '${val}'（有效范围 1-65535）"
    fi
}

validate_ports() {
    validate_port "AETHER_SIGNAL_PORT" "${SIGNAL_PORT}"
    validate_port "AETHER_RELAY_PORT" "${RELAY_PORT}"
    validate_port "AETHER_RELAY_UDP_PORT" "${RELAY_UDP_PORT}"
    if [ "${SIGNAL_PORT}" = "${RELAY_PORT}" ] || [ "${SIGNAL_PORT}" = "${RELAY_UDP_PORT}" ] || [ "${RELAY_PORT}" = "${RELAY_UDP_PORT}" ]; then
        die "端口配置冲突: SIGNAL(${SIGNAL_PORT}), RELAY(${RELAY_PORT}), RELAY_UDP(${RELAY_UDP_PORT}) 不能相同"
    fi
}

ensure_root() {
    if [ "$(id -u)" -ne 0 ]; then
        if command -v sudo >/dev/null 2>&1 && [ -f "$0" ]; then
            log_warn "当前非 root 用户，正在自动通过 sudo 提权执行..."
            exec sudo -E bash "$0" "$@"
        fi
        die "请使用 root 权限运行本脚本（例如: sudo bash install-server.sh）"
    fi
}

# ----------------------------- 系统与依赖检测 ----------------------------------
detect_os_and_arch() {
    log_step "1/7 检测操作系统与硬件架构"
    local arch
    arch="$(uname -m)"
    if [ "${arch}" != "x86_64" ] && [ "${arch}" != "amd64" ]; then
        die "当前架构为 ${arch}，预编译静态二进制仅支持 x86_64 (amd64) Linux 服务器"
    fi

    if [ -r /proc/cpuinfo ] && ! grep -q -m1 'sse4_2' /proc/cpuinfo 2>/dev/null; then
        log_warn "CPU 未检测到 SSE4.2 (x86-64-v2) 指令集，预编译二进制可能无法运行于极旧虚拟化 CPU"
    fi

    if [ -r /etc/os-release ]; then
        # shellcheck disable=SC1091
        . /etc/os-release
        OS_ID="${ID:-unknown}"
        OS_PRETTY="${PRETTY_NAME:-${OS_ID}}"
    fi

    if command -v apt-get >/dev/null 2>&1; then
        PKG_MGR="apt"
    elif command -v dnf >/dev/null 2>&1; then
        PKG_MGR="dnf"
    elif command -v yum >/dev/null 2>&1; then
        PKG_MGR="yum"
    else
        PKG_MGR=""
    fi

    log_info "操作系统: ${OS_PRETTY} (${OS_ID}) | 内核: $(uname -r) | 架构: ${arch}"

    # 安装最少必要基础工具（curl / ca-certificates / iproute2）
    local need_pkgs=()
    command -v curl >/dev/null 2>&1 || need_pkgs+=("curl")
    if ! command -v ip >/dev/null 2>&1 || ! command -v tc >/dev/null 2>&1; then
        if [ "${PKG_MGR}" = "apt" ]; then
            need_pkgs+=("iproute2")
        else
            need_pkgs+=("iproute")
        fi
    fi

    if [ "${#need_pkgs[@]}" -gt 0 ]; then
        log_info "安装缺失的基础工具: ${need_pkgs[*]}"
        case "${PKG_MGR}" in
            apt)
                export DEBIAN_FRONTEND=noninteractive
                apt-get update -qq || true
                apt-get install -y -qq ca-certificates "${need_pkgs[@]}" || true
                ;;
            dnf)
                dnf install -y -q ca-certificates "${need_pkgs[@]}" || true
                ;;
            yum)
                yum install -y -q ca-certificates "${need_pkgs[@]}" || true
                ;;
            *)
                log_warn "未识别包管理器，请手动确保已安装 curl 与 iproute2"
                ;;
        esac
    fi

    command -v curl >/dev/null 2>&1 || die "缺少 curl 工具且自动安装失败，请先手动安装 curl"
}

detect_network_info() {
    # 默认出网网卡
    if command -v ip >/dev/null 2>&1; then
        DEFAULT_IFACE="$(ip -4 route show default 2>/dev/null | awk '/default/ {for(i=1;i<=NF;i++) if($i=="dev") {print $(i+1); exit}}' || true)"
    fi
    if [ -z "${DEFAULT_IFACE}" ] && [ -r /proc/net/route ]; then
        DEFAULT_IFACE="$(awk '$2 == "00000000" {print $1; exit}' /proc/net/route 2>/dev/null || true)"
    fi
    if [ -z "${DEFAULT_IFACE}" ]; then
        DEFAULT_IFACE="eth0"
    fi

    # 探测公网 IPv4（仅用于最终展示客户端填入地址）
    local url ip_cand
    for url in "https://api.ipify.org" "https://ipv4.icanhazip.com" "https://ifconfig.me/ip"; do
        ip_cand="$(curl -4 -fsSL --connect-timeout 3 --max-time 5 "${url}" 2>/dev/null | tr -d ' \r\n' || true)"
        if [[ "${ip_cand}" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
            PUBLIC_IP="${ip_cand}"
            break
        fi
    done
    if [ -z "${PUBLIC_IP}" ] && command -v ip >/dev/null 2>&1; then
        PUBLIC_IP="$(ip -4 addr show dev "${DEFAULT_IFACE}" 2>/dev/null | awk '/inet / {sub(/\/.*/, "", $2); print $2; exit}' || true)"
    fi
    if [ -z "${PUBLIC_IP}" ]; then
        PUBLIC_IP="<你的服务器公网IP>"
    fi

    log_info "默认出口网卡: ${DEFAULT_IFACE} | 探测公网 IP: ${PUBLIC_IP}"
}

# --------------------------- 端口提示与必填 Token ------------------------------
print_required_ports_table() {
    printf "\n%b=====================================================================%b\n" "${C_YELLOW}" "${C_RESET}"
    printf "%b  [重要] 请确保在【云服务器安全组】与【本机防火墙】放行以下全部端口:%b\n" "${C_BOLD}${C_YELLOW}" "${C_RESET}"
    printf "%b---------------------------------------------------------------------%b\n" "${C_YELLOW}" "${C_RESET}"
    printf "  %-12s %-10s %s\n" "协议" "端口" "用途说明"
    printf "  %-12s %-10s %s\n" "TCP" "${SIGNAL_PORT}" "aether-signal 9 位短码信令注册与寻址 API"
    printf "  %-12s %-10s %s\n" "TCP" "${RELAY_PORT}" "aether-relay HTTP/WebSocket 控制面与回退中继"
    printf "  %-12s %-10s %s\n" "UDP" "${RELAY_PORT}" "aether-relay QUIC 地址发现 (QAD NAT 端口探测)"
    printf "  %-12s %-10s %s\n" "UDP" "${RELAY_UDP_PORT}" "aether-relay 超低延迟加密 UDP / eBPF-XDP 快车道"
    printf "%b=====================================================================%b\n\n" "${C_YELLOW}" "${C_RESET}"
}

generate_random_token() {
    if command -v openssl >/dev/null 2>&1; then
        openssl rand -hex 16
    elif [ -r /dev/urandom ]; then
        od -An -N16 -tx1 /dev/urandom | tr -d ' \n\r'
    else
        date +%s%N | sha256sum | cut -c1-32
    fi
}

validate_token_format() {
    local tok="$1"
    if [ -z "${tok}" ]; then
        return 1
    fi
    if [ "${#tok}" -lt 8 ]; then
        log_err "Token 长度不能少于 8 位（建议 16-32 位随机字母数字）"
        return 1
    fi
    case "${tok}" in
        *[[:space:]]*|*\"*|*\'*|*\$*|*\\*)
            log_err "Token 不能包含空格、引号、\$ 或反斜杠，请使用字母、数字、-、_ 等安全字符"
            return 1
            ;;
    esac
    if [ "${#tok}" -lt 16 ]; then
        log_warn "当前 Token 长度少于 16 位，生产环境建议使用 16-32 位高强度密钥"
    fi
    return 0
}

read_existing_token() {
    local f line val
    for f in "${INSTALL_DIR}/.env" "${INSTALL_DIR}/aetherdesk.env"; do
        if [ -r "${f}" ]; then
            line="$(grep -E '^AETHER_RELAY_CONTROL_TOKEN=' "${f}" 2>/dev/null | tail -n1 || true)"
            val="${line#AETHER_RELAY_CONTROL_TOKEN=}"
            val="$(printf '%s' "${val}" | tr -d '\r' | sed 's/^["'\'']//; s/["'\'']$//')"
            if [ -n "${val}" ]; then
                printf '%s' "${val}"
                return 0
            fi
        fi
    done
    return 1
}

prompt_required_control_token() {
    log_step "2/7 配置防火墙端口说明与必填 AETHER_RELAY_CONTROL_TOKEN"
    print_required_ports_table

    if [ -n "${CONTROL_TOKEN}" ]; then
        validate_token_format "${CONTROL_TOKEN}" || die "传入的 AETHER_RELAY_CONTROL_TOKEN 格式不合法"
        log_ok "已通过参数/环境变量接收 AETHER_RELAY_CONTROL_TOKEN（长度 ${#CONTROL_TOKEN}）"
        return 0
    fi

    local existing_tok=""
    existing_tok="$(read_existing_token || true)"

    if ! has_tty; then
        if [ -n "${existing_tok}" ]; then
            CONTROL_TOKEN="${existing_tok}"
            log_info "非交互模式：沿用现有配置中的 AETHER_RELAY_CONTROL_TOKEN"
            return 0
        fi
        die "AETHER_RELAY_CONTROL_TOKEN 为必填项！非交互模式下请通过 --token <密钥> 或环境变量 AETHER_RELAY_CONTROL_TOKEN=<密钥> 传入"
    fi

    printf "%b说明：%bAETHER_RELAY_CONTROL_TOKEN 用于保护中继控制面，防止公网未授权蹭流量。\n" "${C_BOLD}" "${C_RESET}" >/dev/tty
    printf "      部署完成后，请将该 Token 填入客户端「网络节点 -> Relay Control Token」。\n\n" >/dev/tty

    local input_tok=""
    while true; do
        if [ -n "${existing_tok}" ]; then
            local masked="${existing_tok:0:4}****${existing_tok: -4}"
            printf "%b[必填]%b 请输入 AETHER_RELAY_CONTROL_TOKEN（直接回车沿用现有 %s，或输入 auto 重新随机生成）: " "${C_YELLOW}" "${C_RESET}" "${masked}" >/dev/tty
            IFS= read -r input_tok </dev/tty || true
            input_tok="$(printf '%s' "${input_tok}" | tr -d '\r')"
            if [ -z "${input_tok}" ]; then
                CONTROL_TOKEN="${existing_tok}"
                log_ok "已沿用现有 AETHER_RELAY_CONTROL_TOKEN"
                break
            fi
        else
            printf "%b[必填]%b 请输入 AETHER_RELAY_CONTROL_TOKEN（不能为空；输入 auto 可自动生成 32 位安全随机密钥）: " "${C_YELLOW}" "${C_RESET}" >/dev/tty
            IFS= read -r input_tok </dev/tty || true
            input_tok="$(printf '%s' "${input_tok}" | tr -d '\r')"
            if [ -z "${input_tok}" ]; then
                log_err "AETHER_RELAY_CONTROL_TOKEN 为必填项，不能为空！"
                continue
            fi
        fi

        if [ "${input_tok}" = "auto" ] || [ "${input_tok}" = "gen" ]; then
            CONTROL_TOKEN="$(generate_random_token)"
            log_ok "已自动生成 32 位安全密钥: ${CONTROL_TOKEN}"
            break
        fi

        if validate_token_format "${input_tok}"; then
            CONTROL_TOKEN="${input_tok}"
            log_ok "AETHER_RELAY_CONTROL_TOKEN 配置完成（长度 ${#CONTROL_TOKEN}）"
            break
        fi
    done
}

# ----------------------------- 服务器自动调优 ----------------------------------
optimize_server() {
    log_step "3/7 自动优化服务器内核网络与并发参数"

    # 尝试加载 TCP BBR 模块
    if command -v modprobe >/dev/null 2>&1; then
        modprobe tcp_bbr 2>/dev/null || true
    fi

    local has_bbr=0
    if [ -r /proc/sys/net/ipv4/tcp_available_congestion_control ] && \
       grep -qw 'bbr' /proc/sys/net/ipv4/tcp_available_congestion_control 2>/dev/null; then
        has_bbr=1
    fi

    mkdir -p /etc/sysctl.d /etc/security/limits.d
    cat > /etc/sysctl.d/99-aether-desk.conf <<EOF
# AetherDesk 信令 + 超低延迟 UDP/XDP 中继内核网络调优
fs.file-max = 1048576

# 扩大内核 Socket 读写缓冲上限至 32 MiB，吸收 4K60 IDR 突发流量避免丢包
net.core.rmem_max = 33554432
net.core.wmem_max = 33554432
net.core.rmem_default = 4194304
net.core.wmem_default = 4194304
net.core.optmem_max = 65536

# 提高网卡收包与连接队列上限
net.core.netdev_max_backlog = 16384
net.core.somaxconn = 4096

# 启用 50us NAPI 轮询，显著降低云主机 virtio_net 软中断抖动
net.core.busy_poll = 50
net.core.busy_read = 50

# UDP 最小缓冲与临时端口范围
net.ipv4.udp_rmem_min = 16384
net.ipv4.udp_wmem_min = 16384
net.ipv4.ip_local_port_range = 10240 65535

# FQ 队列调度降低排队抖动
net.core.default_qdisc = fq
EOF

    if [ "${has_bbr}" -eq 1 ]; then
        printf "net.ipv4.tcp_congestion_control = bbr\n" >> /etc/sysctl.d/99-aether-desk.conf
        log_ok "检测到内核支持 TCP BBR，已启用 fq + bbr 拥塞控制"
    else
        log_warn "当前内核未内置 tcp_bbr 模块，已启用 fq 与 32MiB Socket 缓冲优化"
    fi

    # 逐项生效，防止个别受限容器/定制内核因单个只读参数中断全部调优
    local line key val applied=0
    while IFS= read -r line; do
        [[ -z "${line}" || "${line}" =~ ^[[:space:]]*# ]] && continue
        key="$(printf '%s' "${line}" | cut -d= -f1 | tr -d '[:space:]')"
        val="$(printf '%s' "${line}" | cut -d= -f2- | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
        if sysctl -w "${key}=${val}" >/dev/null 2>&1; then
            applied=$((applied + 1))
        fi
    done < /etc/sysctl.d/99-aether-desk.conf
    log_ok "已写入 /etc/sysctl.d/99-aether-desk.conf 并即时生效 ${applied} 项内核参数"

    # 优化出口网卡 qdisc 与发送队列长度
    if [ -n "${DEFAULT_IFACE}" ] && [ -d "/sys/class/net/${DEFAULT_IFACE}" ]; then
        if command -v tc >/dev/null 2>&1; then
            tc qdisc replace dev "${DEFAULT_IFACE}" root fq 2>/dev/null && \
                log_ok "已为网卡 ${DEFAULT_IFACE} 启用 FQ 发包队列" || true
        fi
        if command -v ip >/dev/null 2>&1; then
            ip link set dev "${DEFAULT_IFACE}" txqueuelen 1000 2>/dev/null || true
        fi
    fi

    # 放宽文件描述符与 memlock 限制（供大并发与 eBPF Map 使用）
    cat > /etc/security/limits.d/99-aether-desk.conf <<'EOF'
* soft nofile 1048576
* hard nofile 1048576
* soft memlock unlimited
* hard memlock unlimited
root soft nofile 1048576
root hard nofile 1048576
root soft memlock unlimited
root hard memlock unlimited
EOF
    log_ok "已配置系统并发文件句柄上限 (1048576) 与 memlock=unlimited"

    configure_local_firewall
}

configure_local_firewall() {
    local fw_type=""
    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"; then
        fw_type="ufw"
    elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
        fw_type="firewalld"
    fi

    if [ -z "${fw_type}" ]; then
        log_info "未检测到开启状态的本机 ufw / firewalld（仍请务必检查云服务器控制台安全组！）"
        return 0
    fi

    local do_open=0
    case "${FIREWALL_MODE}" in
        open)
            do_open=1
            ;;
        skip)
            do_open=0
            ;;
        ask)
            if has_tty; then
                local ans=""
                printf "%b[防火墙]%b 检测到本机 %s 正在运行，是否自动放行 %s/tcp, %s/tcp, %s/udp, %s/udp？[Y/n]: " \
                    "${C_YELLOW}" "${C_RESET}" "${fw_type}" "${SIGNAL_PORT}" "${RELAY_PORT}" "${RELAY_PORT}" "${RELAY_UDP_PORT}" >/dev/tty
                IFS= read -r ans </dev/tty || true
                ans="$(printf '%s' "${ans}" | tr -d ' \r\n')"
                if [ -z "${ans}" ] || [[ "${ans}" =~ ^[Yy]$ ]]; then
                    do_open=1
                fi
            else
                do_open=1
            fi
            ;;
    esac

    if [ "${do_open}" -eq 1 ]; then
        if [ "${fw_type}" = "ufw" ]; then
            ufw allow "${SIGNAL_PORT}/tcp" comment "AetherDesk Signal" >/dev/null 2>&1 || true
            ufw allow "${RELAY_PORT}/tcp" comment "AetherDesk Relay HTTP/WS" >/dev/null 2>&1 || true
            ufw allow "${RELAY_PORT}/udp" comment "AetherDesk Relay QAD" >/dev/null 2>&1 || true
            ufw allow "${RELAY_UDP_PORT}/udp" comment "AetherDesk Relay UDP/XDP" >/dev/null 2>&1 || true
            log_ok "已自动通过 ufw 放行 ${SIGNAL_PORT}/tcp, ${RELAY_PORT}/tcp+udp, ${RELAY_UDP_PORT}/udp"
        elif [ "${fw_type}" = "firewalld" ]; then
            firewall-cmd --permanent --add-port="${SIGNAL_PORT}/tcp" >/dev/null 2>&1 || true
            firewall-cmd --permanent --add-port="${RELAY_PORT}/tcp" >/dev/null 2>&1 || true
            firewall-cmd --permanent --add-port="${RELAY_PORT}/udp" >/dev/null 2>&1 || true
            firewall-cmd --permanent --add-port="${RELAY_UDP_PORT}/udp" >/dev/null 2>&1 || true
            firewall-cmd --reload >/dev/null 2>&1 || true
            log_ok "已自动通过 firewalld 永久放行 ${SIGNAL_PORT}/tcp, ${RELAY_PORT}/tcp+udp, ${RELAY_UDP_PORT}/udp"
        fi
    else
        log_warn "已跳过本机 ${fw_type} 自动配置，请手动放行端口 ${SIGNAL_PORT}/tcp, ${RELAY_PORT}/tcp+udp, ${RELAY_UDP_PORT}/udp"
    fi
}

# --------------------------- eBPF / XDP 自动检测 -------------------------------
kernel_version_ge() {
    local req_maj="$1"
    local req_min="$2"
    local kver kmaj krest kmin
    kver="$(uname -r)"
    kmaj="${kver%%.*}"
    krest="${kver#*.}"
    kmin="${krest%%[^0-9]*}"
    if ! [[ "${kmaj}" =~ ^[0-9]+$ && "${kmin}" =~ ^[0-9]+$ ]]; then
        return 1
    fi
    if [ "${kmaj}" -gt "${req_maj}" ]; then
        return 0
    fi
    if [ "${kmaj}" -eq "${req_maj}" ] && [ "${kmin}" -ge "${req_min}" ]; then
        return 0
    fi
    return 1
}

detect_ebpf_xdp() {
    log_step "4/7 自动检测服务器 eBPF / XDP 硬件加速支持"
    USE_XDP=0
    XDP_REASON=""
    HAS_CAP_BPF=0

    if kernel_version_ge 5 8; then
        HAS_CAP_BPF=1
    fi

    if [ "${FORCE_NO_XDP}" -eq 1 ]; then
        XDP_REASON="用户通过 --no-xdp 指定禁用 XDP"
        log_warn "跳过 eBPF/XDP（${XDP_REASON}），将部署标准高性能中继 aether-relay"
        return 0
    fi

    # 1. 受限容器虚拟化检查 (OpenVZ / LXC)
    local virt=""
    if [ -d /proc/vz ] && [ ! -d /proc/bc ]; then
        virt="openvz"
    elif command -v systemd-detect-virt >/dev/null 2>&1; then
        virt="$(systemd-detect-virt --container 2>/dev/null || true)"
    fi
    if [ -n "${virt}" ] && [ "${virt}" != "none" ]; then
        XDP_REASON="当前运行于受限容器环境 (${virt})，通常无法挂载网卡 XDP"
        log_warn "eBPF/XDP 不可用: ${XDP_REASON} -> 自动切换普通 Relay"
        return 0
    fi

    # 2. Linux 内核版本 >= 5.4
    if ! kernel_version_ge 5 4; then
        XDP_REASON="内核版本 $(uname -r) 低于 5.4（CentOS 7 3.10 等旧内核不支持现代 Aya XDP）"
        log_warn "eBPF/XDP 不可用: ${XDP_REASON} -> 自动切换普通 Relay"
        return 0
    fi

    # 3. 检查内核 BTF 信息 (/sys/kernel/btf/vmlinux)
    if [ ! -r /sys/kernel/btf/vmlinux ]; then
        XDP_REASON="缺少 /sys/kernel/btf/vmlinux（内核未开启 CONFIG_DEBUG_INFO_BTF）"
        log_warn "eBPF/XDP 不可用: ${XDP_REASON} -> 自动切换普通 Relay"
        return 0
    fi

    # 4. 检查默认网卡是否为二层以太网设备 (ARPHRD_ETHER == 1)
    if [ -z "${DEFAULT_IFACE}" ] || [ ! -r "/sys/class/net/${DEFAULT_IFACE}/type" ]; then
        XDP_REASON="未找到有效的默认出口网卡 (${DEFAULT_IFACE})"
        log_warn "eBPF/XDP 不可用: ${XDP_REASON} -> 自动切换普通 Relay"
        return 0
    fi
    local iface_type
    iface_type="$(cat "/sys/class/net/${DEFAULT_IFACE}/type" 2>/dev/null || echo 0)"
    if [ "${iface_type}" != "1" ]; then
        XDP_REASON="默认网卡 ${DEFAULT_IFACE} 类型为 ${iface_type}（非标准以太网二层设备，如 tun/venet）"
        log_warn "eBPF/XDP 不可用: ${XDP_REASON} -> 自动切换普通 Relay"
        return 0
    fi

    # 5. 确保 bpffs 挂载就绪
    if [ -d /sys/fs/bpf ] && command -v mountpoint >/dev/null 2>&1; then
        if ! mountpoint -q /sys/fs/bpf 2>/dev/null; then
            mount -t bpf bpf /sys/fs/bpf 2>/dev/null || true
        fi
    fi

    USE_XDP=1
    XDP_REASON="内核 $(uname -r) + BTF 就绪 + 以太网卡 ${DEFAULT_IFACE}"
    log_ok "检测通过！支持 eBPF/XDP 内核零拷贝加速（${XDP_REASON}）"
}

# ------------------------ 拉取 GitHub 最新版二进制 -----------------------------
prepare_gh_prefix() {
    if [ -n "${GH_PROXY}" ]; then
        GH_PREFIX="${GH_PROXY%/}/"
    else
        GH_PREFIX=""
    fi
}

resolve_latest_release_tag() {
    if [ -n "${TARGET_VERSION}" ]; then
        RELEASE_TAG="${TARGET_VERSION}"
        log_info "使用指定版本 Tag: ${RELEASE_TAG}"
        RELEASE_API_JSON="$(curl -fsSL --connect-timeout 10 --max-time 20 \
            -H "User-Agent: AetherDesk-Deploy" \
            "https://api.github.com/repos/${GITHUB_REPO}/releases/tags/${RELEASE_TAG}" 2>/dev/null || true)"
    else
        log_info "正在查询 GitHub 最新正式版 Release (${GITHUB_REPO})..."
        local tag=""
        RELEASE_API_JSON="$(curl -fsSL --connect-timeout 10 --max-time 20 \
            -H "User-Agent: AetherDesk-Deploy" \
            "https://api.github.com/repos/${GITHUB_REPO}/releases/latest" 2>/dev/null || true)"
        if [ -n "${RELEASE_API_JSON}" ]; then
            tag="$(printf '%s\n' "${RELEASE_API_JSON}" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n1 || true)"
        fi

        # 若 GitHub API 触发匿名限流 (403)，回退至官方 github.com /releases/latest 302 跳转解析真实 Tag
        if [ -z "${tag}" ]; then
            local eff_url=""
            eff_url="$(curl -fsSLI --connect-timeout 10 --max-time 20 -o /dev/null -w '%{url_effective}' \
                "https://github.com/${GITHUB_REPO}/releases/latest" 2>/dev/null || true)"
            if [[ "${eff_url}" == *"/releases/tag/"* ]]; then
                tag="${eff_url##*/releases/tag/}"
                tag="${tag%%[?#]*}"
            fi
        fi

        if [ -z "${tag}" ]; then
            tag="m1-latest"
            log_warn "未能查询到正式版本 Tag，回退至滚动构建通道: ${tag}"
        else
            log_ok "获取到最新版本: ${tag}"
        fi
        RELEASE_TAG="${tag}"
    fi

    # 从官方 GitHub 通道拉取 SHA256SUMS.txt（不经由第三方镜像），用于校验下载文件防劫持
    OFFICIAL_SHA256SUMS="$(curl -fsSL --connect-timeout 10 --max-time 20 \
        -H "User-Agent: AetherDesk-Deploy" \
        "https://github.com/${GITHUB_REPO}/releases/download/${RELEASE_TAG}/SHA256SUMS.txt" 2>/dev/null || true)"
}

lookup_official_sha256() {
    local asset_name="$1"
    local expected=""

    if [ -n "${RELEASE_API_JSON}" ]; then
        expected="$(printf '%s\n' "${RELEASE_API_JSON}" | awk -v target="\"${asset_name}\"" '
            $0 ~ "\"name\"[[:space:]]*:[[:space:]]*" target { in_asset=1; next }
            in_asset && /"digest"[[:space:]]*:[[:space:]]*"sha256:/ {
                sub(/.*"sha256:/, "", $0)
                sub(/".*/, "", $0)
                print tolower($0)
                exit
            }
            in_asset && /"browser_download_url"/ { in_asset=0 }
        ' || true)"
    fi

    if [ -z "${expected}" ] && [ -n "${OFFICIAL_SHA256SUMS}" ]; then
        expected="$(printf '%s\n' "${OFFICIAL_SHA256SUMS}" | awk -v target="${asset_name}" '
            $2 == target || $2 == ("*" target) { print tolower($1); exit }
        ' || true)"
    fi

    if [[ "${expected}" =~ ^[0-9a-f]{64}$ ]]; then
        printf '%s' "${expected}"
    fi
}

download_elf_binary() {
    local asset_name="$1"
    local dest_path="$2"
    local url="${GH_PREFIX}https://github.com/${GITHUB_REPO}/releases/download/${RELEASE_TAG}/${asset_name}"
    local tmp_path="${dest_path}.tmp.$$"

    log_info "正在下载 ${asset_name} (${RELEASE_TAG})..."
    if ! curl -fL --retry 4 --retry-delay 2 --connect-timeout 15 --max-time 300 \
        -H "User-Agent: AetherDesk-Deploy" \
        -o "${tmp_path}" "${url}"; then
        rm -f "${tmp_path}"
        die "下载 ${asset_name} 失败！URL: ${url}（若国内网络访问 GitHub 受限，请加 --gh-proxy https://ghfast.top 重试）"
    fi

    if [ ! -s "${tmp_path}" ]; then
        rm -f "${tmp_path}"
        die "下载的 ${asset_name} 文件为空"
    fi

    local magic
    magic="$(od -An -N4 -tx1 "${tmp_path}" 2>/dev/null | tr -d ' \n\r' || true)"
    if [ "${magic}" != "7f454c46" ]; then
        rm -f "${tmp_path}"
        die "校验失败: ${asset_name} 不是合法的 Linux ELF 可执行文件（magic=${magic}），可能下载被代理拦截"
    fi

    local expected_sha="" actual_sha=""
    expected_sha="$(lookup_official_sha256 "${asset_name}" || true)"
    if [ -n "${expected_sha}" ] && command -v sha256sum >/dev/null 2>&1; then
        actual_sha="$(sha256sum "${tmp_path}" | awk '{print tolower($1)}')"
        if [ "${actual_sha}" != "${expected_sha}" ]; then
            rm -f "${tmp_path}"
            die "安全校验拦截: ${asset_name} SHA-256 不匹配（实际 ${actual_sha}，官方 ${expected_sha}），疑似下载源被劫持！"
        fi
        log_ok "SHA-256 官方指纹校验通过 (${asset_name}: ${actual_sha:0:16}..)"
    elif [ -n "${GH_PREFIX}" ]; then
        log_warn "未能从 GitHub 官方通道获取到 ${asset_name} 的 SHA-256 指纹，请确认加速代理 ${GH_PROXY} 可信"
    fi

    chmod 0755 "${tmp_path}"
    mv -f "${tmp_path}" "${dest_path}"
    local sz_kb
    sz_kb="$(du -k "${dest_path}" | awk '{print $1}')"
    log_ok "已就绪: ${dest_path} (${sz_kb} KiB)"
}

download_release_binaries() {
    log_step "5/7 拉取最新版预编译静态二进制 (${GITHUB_REPO})"
    prepare_gh_prefix
    resolve_latest_release_tag

    mkdir -p "${INSTALL_DIR}/bin" "${INSTALL_DIR}/data"
    download_elf_binary "aether-signal-linux-x64" "${INSTALL_DIR}/bin/aether-signal"
    if [ "${USE_XDP}" -eq 1 ]; then
        download_elf_binary "aether-relay-xdp-linux-x64" "${INSTALL_DIR}/bin/aether-relay"
    else
        download_elf_binary "aether-relay-linux-x64" "${INSTALL_DIR}/bin/aether-relay"
    fi
}

# -------------------- Docker / Podman / Systemd 三模式部署 ---------------------
is_real_docker() {
    command -v docker >/dev/null 2>&1 || return 1
    if docker --version 2>/dev/null | grep -qi 'podman'; then
        return 1
    fi
    if docker info 2>/dev/null | grep -qi 'podman'; then
        return 1
    fi
    return 0
}

try_start_docker_daemon() {
    if ! docker info >/dev/null 2>&1; then
        log_warn "检测到已安装 Docker 但服务未启动，正在尝试启动 dockerd..."
        if command -v systemctl >/dev/null 2>&1; then
            systemctl enable --now docker >/dev/null 2>&1 || true
        elif command -v service >/dev/null 2>&1; then
            service docker start >/dev/null 2>&1 || true
        fi
        sleep 2
    fi
    docker info >/dev/null 2>&1
}

detect_deploy_mode() {
    case "${FORCE_RUNTIME}" in
        systemd)
            command -v systemctl >/dev/null 2>&1 || die "已指定 --systemd，但未检测到 systemctl"
            DEPLOY_MODE="systemd"
            log_info "已按 --systemd 参数选择: Linux systemd 原生服务部署"
            return 0
            ;;
        podman)
            command -v podman >/dev/null 2>&1 || die "已指定 --podman，但未检测到 podman 命令"
            podman info >/dev/null 2>&1 || die "podman 运行环境异常（请检查 rootful podman 配置）"
            DEPLOY_MODE="podman"
            log_ok "已按 --podman 参数选择: Podman 容器部署（零镜像仓库拉取）"
            return 0
            ;;
        docker)
            command -v docker >/dev/null 2>&1 || die "已指定 --docker，但未检测到 docker 命令"
            if is_real_docker; then
                try_start_docker_daemon || die "Docker 守护进程启动失败"
                DEPLOY_MODE="docker"
                if docker compose version >/dev/null 2>&1; then
                    DOCKER_COMPOSE_CMD="docker compose"
                elif command -v docker-compose >/dev/null 2>&1; then
                    DOCKER_COMPOSE_CMD="docker-compose"
                else
                    DOCKER_COMPOSE_CMD=""
                fi
                log_ok "已按 --docker 参数选择: Docker 容器部署（零 Docker Hub 拉取）"
                return 0
            elif command -v podman >/dev/null 2>&1 && podman info >/dev/null 2>&1; then
                DEPLOY_MODE="podman"
                log_warn "检测到当前 docker 命令实际为 podman-docker 兼容层，自动使用原生 Podman 模式部署"
                return 0
            fi
            die "未检测到可用的 Docker 引擎"
            ;;
    esac

    # auto 模式优先级: Docker -> Podman -> Linux systemd 服务
    if is_real_docker && try_start_docker_daemon; then
        DEPLOY_MODE="docker"
        if docker compose version >/dev/null 2>&1; then
            DOCKER_COMPOSE_CMD="docker compose"
        elif command -v docker-compose >/dev/null 2>&1; then
            DOCKER_COMPOSE_CMD="docker-compose"
        else
            DOCKER_COMPOSE_CMD=""
        fi
        log_ok "检测到可用 Docker 引擎，将使用 Docker 容器方式部署（零 Docker Hub 拉取）"
        return 0
    fi

    if command -v podman >/dev/null 2>&1 && podman info >/dev/null 2>&1; then
        DEPLOY_MODE="podman"
        log_ok "检测到可用 Podman 引擎，将使用 Podman 容器方式部署（零镜像仓库拉取 + 开机自启）"
        return 0
    fi

    if command -v docker >/dev/null 2>&1; then
        log_warn "Docker 守护进程不可用，自动切换为 Linux systemd 服务部署"
    else
        log_info "未检测到 Docker 或 Podman，将自动注册为 Linux systemd 系统服务"
    fi

    command -v systemctl >/dev/null 2>&1 || die "既无可用 Docker/Podman，也未检测到 systemctl，无法注册后台服务"
    DEPLOY_MODE="systemd"
}

write_env_file() {
    local env_path="$1"
    umask 077
    cat > "${env_path}" <<EOF
RUST_LOG=info
AETHER_VERSION=${RELEASE_TAG}
AETHER_SIGNAL_PORT=${SIGNAL_PORT}
AETHER_SIGNAL_BIND=0.0.0.0:${SIGNAL_PORT}
AETHER_SIGNAL_DB_PATH=${INSTALL_DIR}/data/leases.redb
AETHER_RELAY_PORT=${RELAY_PORT}
AETHER_RELAY_UDP_PORT=${RELAY_UDP_PORT}
AETHER_RELAY_HTTP_BIND=0.0.0.0:${RELAY_PORT}
AETHER_RELAY_UDP_BIND=0.0.0.0:${RELAY_UDP_PORT}
AETHER_RELAY_UDP_WORKERS=${RELAY_UDP_WORKERS}
AETHER_RELAY_UDP_SOCK_BUF_MB=${RELAY_UDP_SOCK_BUF_MB}
AETHER_RELAY_UDP_SESSION_MBPS=${RELAY_UDP_SESSION_MBPS}
AETHER_RELAY_CONTROL_TOKEN=${CONTROL_TOKEN}
EOF
    if [ "${USE_XDP}" -eq 1 ]; then
        printf "AETHER_RELAY_XDP_IFACE=%s\n" "${DEFAULT_IFACE}" >> "${env_path}"
    fi
    chmod 600 "${env_path}"
}

write_deploy_meta() {
    cat > "${INSTALL_DIR}/deploy.meta" <<EOF
DEPLOY_MODE=${DEPLOY_MODE}
DOCKER_COMPOSE_CMD=${DOCKER_COMPOSE_CMD}
RELEASE_TAG=${RELEASE_TAG}
USE_XDP=${USE_XDP}
SIGNAL_PORT=${SIGNAL_PORT}
RELAY_PORT=${RELAY_PORT}
RELAY_UDP_PORT=${RELAY_UDP_PORT}
INSTALL_DIR=${INSTALL_DIR}
EOF
    chmod 600 "${INSTALL_DIR}/deploy.meta"
}

stop_conflicting_systemd_units() {
    if command -v systemctl >/dev/null 2>&1; then
        for svc in aether-signal aether-relay; do
            if systemctl is-active --quiet "${svc}.service" 2>/dev/null || \
               systemctl is-enabled --quiet "${svc}.service" 2>/dev/null; then
                log_info "停止并禁用冲突的宿主机服务 ${svc}.service..."
                systemctl stop "${svc}.service" 2>/dev/null || true
                systemctl disable "${svc}.service" 2>/dev/null || true
            fi
        done
    fi
}

stop_conflicting_containers() {
    local skip_engine="${1:-none}"
    if [ "${skip_engine}" != "docker" ] && is_real_docker && docker info >/dev/null 2>&1; then
        docker rm -f aether-signal aether-relay >/dev/null 2>&1 || true
    fi
    if [ "${skip_engine}" != "podman" ] && command -v podman >/dev/null 2>&1; then
        podman rm -f aether-signal aether-relay >/dev/null 2>&1 || true
        if command -v systemctl >/dev/null 2>&1; then
            systemctl stop aether-podman-containers.service 2>/dev/null || true
            systemctl disable aether-podman-containers.service 2>/dev/null || true
        fi
    fi
}

build_local_scratch_docker_images() {
    local build_ctx="${INSTALL_DIR}/.docker-build"
    rm -rf "${build_ctx}"
    mkdir -p "${build_ctx}"
    cp -f "${INSTALL_DIR}/bin/aether-signal" "${build_ctx}/aether-signal"
    cp -f "${INSTALL_DIR}/bin/aether-relay" "${build_ctx}/aether-relay"

    cat > "${build_ctx}/Dockerfile.signal" <<'EOF'
FROM scratch
COPY aether-signal /aether-signal
VOLUME ["/data"]
ENTRYPOINT ["/aether-signal"]
EOF

    cat > "${build_ctx}/Dockerfile.relay" <<'EOF'
FROM scratch
COPY aether-relay /aether-relay
ENTRYPOINT ["/aether-relay"]
EOF

    log_info "构建零依赖本地镜像 aether-signal:${RELEASE_TAG} (FROM scratch)..."
    docker build -q -f "${build_ctx}/Dockerfile.signal" \
        -t "aether-signal:${RELEASE_TAG}" \
        -t "aether-signal:latest" \
        "${build_ctx}" >/dev/null

    local relay_tag_suffix="std"
    [ "${USE_XDP}" -eq 1 ] && relay_tag_suffix="xdp"
    log_info "构建零依赖本地镜像 aether-relay:${RELEASE_TAG}-${relay_tag_suffix} (FROM scratch)..."
    docker build -q -f "${build_ctx}/Dockerfile.relay" \
        -t "aether-relay:${RELEASE_TAG}-${relay_tag_suffix}" \
        -t "aether-relay:latest" \
        "${build_ctx}" >/dev/null

    rm -rf "${build_ctx}"
}

write_docker_compose_file() {
    local compose_path="${INSTALL_DIR}/docker-compose.yml"
    cat > "${compose_path}" <<EOF
services:
  aether-signal:
    image: aether-signal:latest
    container_name: aether-signal
    network_mode: host
    restart: unless-stopped
    environment:
      RUST_LOG: "\${RUST_LOG:-info}"
      AETHER_SIGNAL_BIND: "0.0.0.0:\${AETHER_SIGNAL_PORT:-8440}"
      AETHER_SIGNAL_DB_PATH: "/data/leases.redb"
    volumes:
      - ./data:/data
    ulimits:
      nofile:
        soft: 65536
        hard: 65536

  aether-relay:
    image: aether-relay:latest
    container_name: aether-relay
    network_mode: host
    restart: unless-stopped
EOF

    if [ "${USE_XDP}" -eq 1 ]; then
        cat >> "${compose_path}" <<EOF
    cap_add:
      - NET_ADMIN
      - SYS_ADMIN
      - SYS_RESOURCE
      - SYS_NICE
EOF
        if [ "${HAS_CAP_BPF}" -eq 1 ]; then
            cat >> "${compose_path}" <<EOF
      - BPF
      - PERFMON
EOF
        fi
        cat >> "${compose_path}" <<EOF
    volumes:
      - /sys/kernel/btf/vmlinux:/sys/kernel/btf/vmlinux:ro
EOF
    fi

    cat >> "${compose_path}" <<EOF
    environment:
      RUST_LOG: "\${RUST_LOG:-info}"
      AETHER_RELAY_HTTP_BIND: "0.0.0.0:\${AETHER_RELAY_PORT:-3340}"
      AETHER_RELAY_UDP_BIND: "0.0.0.0:\${AETHER_RELAY_UDP_PORT:-3478}"
      AETHER_RELAY_UDP_WORKERS: "\${AETHER_RELAY_UDP_WORKERS:-0}"
      AETHER_RELAY_UDP_SOCK_BUF_MB: "\${AETHER_RELAY_UDP_SOCK_BUF_MB:-16}"
      AETHER_RELAY_UDP_SESSION_MBPS: "\${AETHER_RELAY_UDP_SESSION_MBPS:-120}"
      AETHER_RELAY_CONTROL_TOKEN: "\${AETHER_RELAY_CONTROL_TOKEN}"
EOF
    if [ "${USE_XDP}" -eq 1 ]; then
        cat >> "${compose_path}" <<EOF
      AETHER_RELAY_XDP_IFACE: "\${AETHER_RELAY_XDP_IFACE:-auto}"
EOF
    fi

    cat >> "${compose_path}" <<EOF
    ulimits:
      nofile:
        soft: 65536
        hard: 65536
EOF
    if [ "${USE_XDP}" -eq 1 ]; then
        cat >> "${compose_path}" <<EOF
      memlock:
        soft: -1
        hard: -1
EOF
    fi
}

start_docker_stack() {
    # 处理 CentOS / RHEL SELinux 宿主机挂载目录标签
    if command -v chcon >/dev/null 2>&1; then
        chcon -Rt svirt_sandbox_file_t "${INSTALL_DIR}/data" 2>/dev/null || true
    fi

    if [ -n "${DOCKER_COMPOSE_CMD}" ]; then
        docker rm -f aether-signal aether-relay >/dev/null 2>&1 || true
        if (cd "${INSTALL_DIR}" && ${DOCKER_COMPOSE_CMD} up -d --force-recreate --remove-orphans); then
            return 0
        fi
        log_warn "${DOCKER_COMPOSE_CMD} 启动返回异常，尝试直接使用 docker run 启动..."
    fi

    docker rm -f aether-signal aether-relay >/dev/null 2>&1 || true
    docker run -d \
        --name aether-signal \
        --restart unless-stopped \
        --network host \
        --ulimit nofile=65536:65536 \
        -v "${INSTALL_DIR}/data:/data" \
        -e "RUST_LOG=info" \
        -e "AETHER_SIGNAL_BIND=0.0.0.0:${SIGNAL_PORT}" \
        -e "AETHER_SIGNAL_DB_PATH=/data/leases.redb" \
        aether-signal:latest >/dev/null

    local relay_args=(
        -d
        --name aether-relay
        --restart unless-stopped
        --network host
        --ulimit nofile=65536:65536
        -e "RUST_LOG=info"
        -e "AETHER_RELAY_HTTP_BIND=0.0.0.0:${RELAY_PORT}"
        -e "AETHER_RELAY_UDP_BIND=0.0.0.0:${RELAY_UDP_PORT}"
        -e "AETHER_RELAY_UDP_WORKERS=${RELAY_UDP_WORKERS}"
        -e "AETHER_RELAY_UDP_SOCK_BUF_MB=${RELAY_UDP_SOCK_BUF_MB}"
        -e "AETHER_RELAY_UDP_SESSION_MBPS=${RELAY_UDP_SESSION_MBPS}"
        -e "AETHER_RELAY_CONTROL_TOKEN=${CONTROL_TOKEN}"
    )
    if [ "${USE_XDP}" -eq 1 ]; then
        relay_args+=(
            --cap-add=NET_ADMIN
            --cap-add=SYS_ADMIN
            --cap-add=SYS_RESOURCE
            --cap-add=SYS_NICE
            --ulimit memlock=-1:-1
            -v /sys/kernel/btf/vmlinux:/sys/kernel/btf/vmlinux:ro
            -e "AETHER_RELAY_XDP_IFACE=${DEFAULT_IFACE}"
        )
        if [ "${HAS_CAP_BPF}" -eq 1 ]; then
            relay_args+=(--cap-add=BPF --cap-add=PERFMON)
        fi
    fi

    docker run "${relay_args[@]}" aether-relay:latest >/dev/null
}

deploy_via_docker() {
    stop_conflicting_systemd_units
    stop_conflicting_containers "docker"
    write_env_file "${INSTALL_DIR}/.env"
    build_local_scratch_docker_images
    write_docker_compose_file
    start_docker_stack
    write_deploy_meta
    log_ok "Docker 容器 aether-signal 与 aether-relay 已启动"
}

build_local_scratch_podman_images() {
    local build_ctx="${INSTALL_DIR}/.podman-build"
    rm -rf "${build_ctx}"
    mkdir -p "${build_ctx}"
    cp -f "${INSTALL_DIR}/bin/aether-signal" "${build_ctx}/aether-signal"
    cp -f "${INSTALL_DIR}/bin/aether-relay" "${build_ctx}/aether-relay"

    cat > "${build_ctx}/Dockerfile.signal" <<'EOF'
FROM scratch
COPY aether-signal /aether-signal
VOLUME ["/data"]
ENTRYPOINT ["/aether-signal"]
EOF

    cat > "${build_ctx}/Dockerfile.relay" <<'EOF'
FROM scratch
COPY aether-relay /aether-relay
ENTRYPOINT ["/aether-relay"]
EOF

    log_info "使用 Podman 构建零依赖本地镜像 localhost/aether-signal:${RELEASE_TAG} (FROM scratch)..."
    podman build -q -f "${build_ctx}/Dockerfile.signal" \
        -t "localhost/aether-signal:${RELEASE_TAG}" \
        -t "localhost/aether-signal:latest" \
        "${build_ctx}" >/dev/null

    local relay_tag_suffix="std"
    [ "${USE_XDP}" -eq 1 ] && relay_tag_suffix="xdp"
    log_info "使用 Podman 构建零依赖本地镜像 localhost/aether-relay:${RELEASE_TAG}-${relay_tag_suffix} (FROM scratch)..."
    podman build -q -f "${build_ctx}/Dockerfile.relay" \
        -t "localhost/aether-relay:${RELEASE_TAG}-${relay_tag_suffix}" \
        -t "localhost/aether-relay:latest" \
        "${build_ctx}" >/dev/null

    rm -rf "${build_ctx}"
}

enable_podman_reboot_autostart() {
    if ! command -v systemctl >/dev/null 2>&1; then
        return 0
    fi
    if systemctl list-unit-files podman-restart.service 2>/dev/null | grep -q 'podman-restart.service'; then
        systemctl enable --now podman-restart.service >/dev/null 2>&1 || true
        log_ok "已启用 podman-restart.service（服务器重启后自动拉起容器）"
    else
        cat > /etc/systemd/system/aether-podman-containers.service <<'EOF'
[Unit]
Description=AetherDesk Podman Signal & Relay Containers
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/env podman start aether-signal aether-relay
ExecStop=/usr/bin/env podman stop -t 5 aether-signal aether-relay

[Install]
WantedBy=multi-user.target
EOF
        systemctl daemon-reload
        systemctl enable aether-podman-containers.service >/dev/null 2>&1 || true
        log_ok "已注册 aether-podman-containers.service 实现 Podman 开机自动启动"
    fi
}

start_podman_stack() {
    if command -v chcon >/dev/null 2>&1; then
        chcon -Rt svirt_sandbox_file_t "${INSTALL_DIR}/data" 2>/dev/null || true
    fi

    podman rm -f aether-signal aether-relay >/dev/null 2>&1 || true
    podman run -d \
        --name aether-signal \
        --restart=always \
        --network host \
        --ulimit nofile=65536:65536 \
        -v "${INSTALL_DIR}/data:/data" \
        -e "RUST_LOG=info" \
        -e "AETHER_SIGNAL_BIND=0.0.0.0:${SIGNAL_PORT}" \
        -e "AETHER_SIGNAL_DB_PATH=/data/leases.redb" \
        localhost/aether-signal:latest >/dev/null

    local relay_args=(
        -d
        --name aether-relay
        --restart=always
        --network host
        --ulimit nofile=65536:65536
        -e "RUST_LOG=info"
        -e "AETHER_RELAY_HTTP_BIND=0.0.0.0:${RELAY_PORT}"
        -e "AETHER_RELAY_UDP_BIND=0.0.0.0:${RELAY_UDP_PORT}"
        -e "AETHER_RELAY_UDP_WORKERS=${RELAY_UDP_WORKERS}"
        -e "AETHER_RELAY_UDP_SOCK_BUF_MB=${RELAY_UDP_SOCK_BUF_MB}"
        -e "AETHER_RELAY_UDP_SESSION_MBPS=${RELAY_UDP_SESSION_MBPS}"
        -e "AETHER_RELAY_CONTROL_TOKEN=${CONTROL_TOKEN}"
    )
    if [ "${USE_XDP}" -eq 1 ]; then
        # CentOS/RHEL/Rocky SELinux Enforcing 下必须关闭容器标签限制，否则 container_t 会阻断 bpf() 与 BTF 读取
        relay_args+=(
            --security-opt label=disable
            --cap-add=NET_ADMIN
            --cap-add=SYS_ADMIN
            --cap-add=SYS_RESOURCE
            --cap-add=SYS_NICE
            --ulimit memlock=-1:-1
            -v /sys/kernel/btf/vmlinux:/sys/kernel/btf/vmlinux:ro
            -e "AETHER_RELAY_XDP_IFACE=${DEFAULT_IFACE}"
        )
        if [ "${HAS_CAP_BPF}" -eq 1 ]; then
            relay_args+=(--cap-add=BPF --cap-add=PERFMON)
        fi
    fi

    podman run "${relay_args[@]}" localhost/aether-relay:latest >/dev/null
}

deploy_via_podman() {
    stop_conflicting_systemd_units
    stop_conflicting_containers "podman"
    write_env_file "${INSTALL_DIR}/.env"
    build_local_scratch_podman_images
    write_docker_compose_file
    start_podman_stack
    enable_podman_reboot_autostart
    write_deploy_meta
    log_ok "Podman 容器 aether-signal 与 aether-relay 已启动"
}

deploy_via_systemd() {
    stop_conflicting_containers "none"
    write_env_file "${INSTALL_DIR}/aetherdesk.env"

    cat > /etc/systemd/system/aether-signal.service <<EOF
[Unit]
Description=AetherDesk Short-Code Signal Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=${INSTALL_DIR}/data
EnvironmentFile=${INSTALL_DIR}/aetherdesk.env
ExecStart=${INSTALL_DIR}/bin/aether-signal
Restart=always
RestartSec=2
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF

    cat > /etc/systemd/system/aether-relay.service <<EOF
[Unit]
Description=AetherDesk Zero-Copy Encrypted Relay Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=${INSTALL_DIR}
EnvironmentFile=${INSTALL_DIR}/aetherdesk.env
ExecStart=${INSTALL_DIR}/bin/aether-relay
Restart=always
RestartSec=2
LimitNOFILE=1048576
LimitMEMLOCK=infinity

[Install]
WantedBy=multi-user.target
EOF

    systemctl daemon-reload
    systemctl enable aether-signal.service aether-relay.service >/dev/null 2>&1 || true
    systemctl restart aether-signal.service aether-relay.service
    write_deploy_meta
    log_ok "Linux systemd 服务 aether-signal.service 与 aether-relay.service 已注册并启动"
}

deploy_services() {
    log_step "6/7 部署信令与中继服务"
    detect_deploy_mode
    if [ "${DEPLOY_MODE}" = "docker" ]; then
        if ! deploy_via_docker; then
            if [ "${USE_XDP}" -eq 1 ]; then
                log_warn "Docker XDP 模式启动受限（可能宿主机 Docker 版本不支持 BPF 权限），将自动回退为普通 Relay..."
                fallback_to_standard_relay
            else
                die "Docker 容器部署失败，请执行 docker logs aether-relay 排查原因"
            fi
        fi
    elif [ "${DEPLOY_MODE}" = "podman" ]; then
        if ! deploy_via_podman; then
            if [ "${USE_XDP}" -eq 1 ]; then
                log_warn "Podman XDP 模式启动受限（可能宿主机策略/版本不支持 BPF 权限），将自动回退为普通 Relay..."
                fallback_to_standard_relay
            else
                die "Podman 容器部署失败，请执行 podman logs aether-relay 排查原因"
            fi
        fi
    else
        deploy_via_systemd
    fi
}

fallback_to_standard_relay() {
    USE_XDP=0
    XDP_REASON="运行时 XDP 挂载未激活，已自动降级为标准高性能 UDP 中继"
    download_elf_binary "aether-relay-linux-x64" "${INSTALL_DIR}/bin/aether-relay"
    if [ "${DEPLOY_MODE}" = "docker" ]; then
        deploy_via_docker
    elif [ "${DEPLOY_MODE}" = "podman" ]; then
        deploy_via_podman
    else
        deploy_via_systemd
    fi
}

# ----------------------- 健康检查与运行时 XDP 兜底 -----------------------------
poll_healthz() {
    local url="$1"
    local i resp=""
    for i in 1 2 3 4 5 6 7 8 9 10 11 12; do
        resp="$(curl -fsSL --connect-timeout 2 --max-time 3 "${url}" 2>/dev/null || true)"
        if printf '%s' "${resp}" | grep -q '"status":"ok"'; then
            printf '%s' "${resp}"
            return 0
        fi
        sleep 1
    done
    return 1
}

verify_deployment_health() {
    log_step "7/7 服务健康检查与管理命令安装"

    local sig_health="" rel_health=""
    if sig_health="$(poll_healthz "http://127.0.0.1:${SIGNAL_PORT}/healthz")"; then
        log_ok "信令服务健康检查通过 (127.0.0.1:${SIGNAL_PORT}/healthz)"
    else
        log_err "信令服务未能在 12 秒内响应健康检查，请查看日志排查！"
    fi

    rel_health="$(poll_healthz "http://127.0.0.1:${RELAY_PORT}/healthz" || true)"

    if [ "${USE_XDP}" -eq 1 ]; then
        local mode_val=""
        if [ -n "${rel_health}" ]; then
            mode_val="$(printf '%s' "${rel_health}" | sed -n 's/.*"xdp_mode":"\([^"]*\)".*/\1/p' || true)"
        fi
        if [ "${mode_val}" = "drv" ] || [ "${mode_val}" = "skb" ]; then
            XDP_RUNTIME_MODE="${mode_val}"
            log_ok "中继服务健康检查通过！eBPF/XDP 内核转发已激活（模式: ${XDP_RUNTIME_MODE}，网卡: ${DEFAULT_IFACE}）"
        else
            log_warn "运行时检测到内核/网卡未能成功挂载 XDP（xdp_mode=${mode_val:-unreachable}），正在自动切换部署普通 Relay (aether-relay-linux-x64)..."
            fallback_to_standard_relay
            rel_health="$(poll_healthz "http://127.0.0.1:${RELAY_PORT}/healthz" || true)"
            XDP_RUNTIME_MODE="off"
            if [ -n "${rel_health}" ]; then
                log_ok "已自动降级为标准高性能中继 (SO_REUSEPORT UDP)，健康检查通过！"
            else
                log_err "降级后中继服务仍未响应健康检查，请查看日志排查！"
            fi
        fi
    else
        XDP_RUNTIME_MODE="off"
        if [ -n "${rel_health}" ]; then
            log_ok "标准中继服务健康检查通过 (127.0.0.1:${RELAY_PORT}/healthz)"
        else
            log_err "中继服务未能在 12 秒内响应健康检查，请查看日志排查！"
        fi
    fi

    install_management_cli
}

install_management_cli() {
    cat > /usr/local/bin/aetherdesk-server <<EOF
#!/usr/bin/env bash
set -euo pipefail

META_FILE="${INSTALL_DIR}/deploy.meta"
EOF
    cat >> /usr/local/bin/aetherdesk-server <<'EOF'
if [ ! -r "${META_FILE}" ]; then
    echo "[错误] 未找到 ${META_FILE}，请先运行 install-server.sh 完成部署。" >&2
    exit 1
fi
# shellcheck disable=SC1090
. "${META_FILE}"

cmd="${1:-status}"
target="${2:-all}"

case "${cmd}" in
    status)
        echo "=== AetherDesk 部署信息 ==="
        echo "版本: ${RELEASE_TAG} | 模式: ${DEPLOY_MODE} | XDP: ${USE_XDP} | 安装目录: ${INSTALL_DIR}"
        echo ""
        if [ "${DEPLOY_MODE}" = "docker" ]; then
            docker ps -a --filter "name=^aether-(signal|relay)$" --format "table {{.Names}}\t{{.Image}}\t{{.Status}}"
        elif [ "${DEPLOY_MODE}" = "podman" ]; then
            podman ps -a --filter "name=^aether-(signal|relay)$" --format "table {{.Names}}\t{{.Image}}\t{{.Status}}"
        else
            systemctl --no-pager -l status aether-signal.service aether-relay.service || true
        fi
        echo ""
        echo "=== 实时健康检查 ==="
        printf "Signal (:%s/healthz): " "${SIGNAL_PORT}"
        curl -fsSL --max-time 3 "http://127.0.0.1:${SIGNAL_PORT}/healthz" 2>/dev/null || echo "UNREACHABLE"
        echo ""
        printf "Relay  (:%s/healthz): " "${RELAY_PORT}"
        curl -fsSL --max-time 3 "http://127.0.0.1:${RELAY_PORT}/healthz" 2>/dev/null || echo "UNREACHABLE"
        echo ""
        ;;
    logs)
        if [ "${DEPLOY_MODE}" = "docker" ]; then
            case "${target}" in
                signal) docker logs -f --tail 100 aether-signal ;;
                relay)  docker logs -f --tail 100 aether-relay ;;
                *)
                    if [ -n "${DOCKER_COMPOSE_CMD:-}" ]; then
                        (cd "${INSTALL_DIR}" && ${DOCKER_COMPOSE_CMD} logs -f --tail 80)
                    else
                        docker logs -f --tail 100 aether-relay
                    fi
                    ;;
            esac
        elif [ "${DEPLOY_MODE}" = "podman" ]; then
            case "${target}" in
                signal) podman logs -f --tail 100 aether-signal ;;
                *)      podman logs -f --tail 100 aether-relay ;;
            esac
        else
            case "${target}" in
                signal) journalctl -u aether-signal.service -f -n 100 ;;
                relay)  journalctl -u aether-relay.service -f -n 100 ;;
                *)      journalctl -u aether-signal.service -u aether-relay.service -f -n 100 ;;
            esac
        fi
        ;;
    restart)
        if [ "${DEPLOY_MODE}" = "docker" ]; then
            docker restart aether-signal aether-relay
        elif [ "${DEPLOY_MODE}" = "podman" ]; then
            podman restart aether-signal aether-relay
        else
            systemctl restart aether-signal.service aether-relay.service
        fi
        echo "已重启 AetherDesk 信令与中继服务。"
        ;;
    stop)
        if [ "${DEPLOY_MODE}" = "docker" ]; then
            docker stop aether-signal aether-relay || true
        elif [ "${DEPLOY_MODE}" = "podman" ]; then
            podman stop aether-signal aether-relay || true
        else
            systemctl stop aether-signal.service aether-relay.service || true
        fi
        echo "已停止 AetherDesk 信令与中继服务。"
        ;;
    start)
        if [ "${DEPLOY_MODE}" = "docker" ]; then
            docker start aether-signal aether-relay
        elif [ "${DEPLOY_MODE}" = "podman" ]; then
            podman start aether-signal aether-relay
        else
            systemctl start aether-signal.service aether-relay.service
        fi
        echo "已启动 AetherDesk 信令与中继服务。"
        ;;
    *)
        echo "用法: aetherdesk-server {status|logs [signal|relay]|start|stop|restart}"
        exit 1
        ;;
esac
EOF
    chmod 0755 /usr/local/bin/aetherdesk-server
    log_ok "已安装快捷管理命令: /usr/local/bin/aetherdesk-server"
}

run_status_action() {
    if [ -x /usr/local/bin/aetherdesk-server ]; then
        exec /usr/local/bin/aetherdesk-server status
    else
        die "尚未安装 AetherDesk 服务（未找到 /usr/local/bin/aetherdesk-server）"
    fi
}

run_uninstall_action() {
    log_step "卸载 AetherDesk 信令与中继服务"
    stop_conflicting_containers "none"
    stop_conflicting_systemd_units
    rm -f /etc/systemd/system/aether-signal.service /etc/systemd/system/aether-relay.service /etc/systemd/system/aether-podman-containers.service
    if command -v systemctl >/dev/null 2>&1; then
        systemctl daemon-reload 2>/dev/null || true
    fi
    rm -f /usr/local/bin/aetherdesk-server
    rm -f /etc/sysctl.d/99-aether-desk.conf /etc/security/limits.d/99-aether-desk.conf
    log_ok "服务、容器与系统调优配置已清理完成。"
    log_info "数据与配置目录 ${INSTALL_DIR} 已保留；如需彻底删除请手动执行: rm -rf ${INSTALL_DIR}"
}

print_final_summary() {
    local relay_mode_desc
    if [ "${XDP_RUNTIME_MODE}" = "drv" ]; then
        relay_mode_desc="eBPF/XDP 网卡驱动原生零拷贝 (DRV_MODE · ${DEFAULT_IFACE})"
    elif [ "${XDP_RUNTIME_MODE}" = "skb" ]; then
        relay_mode_desc="eBPF/XDP 内核通用加速 (SKB_MODE · ${DEFAULT_IFACE})"
    else
        relay_mode_desc="标准高性能用户态中继 (SO_REUSEPORT UDP · ${XDP_REASON})"
    fi

    local deploy_desc
    if [ "${DEPLOY_MODE}" = "docker" ]; then
        deploy_desc="Docker 容器 (${INSTALL_DIR}/docker-compose.yml)"
    elif [ "${DEPLOY_MODE}" = "podman" ]; then
        deploy_desc="Podman 容器 (rootful · 已配置重启自启)"
    else
        deploy_desc="Linux systemd 系统服务 (aether-signal.service + aether-relay.service)"
    fi

    printf "\n%b=====================================================================%b\n" "${C_GREEN}" "${C_RESET}"
    printf "%b  AetherDesk 信令 + 中继服务部署完成！%b\n" "${C_BOLD}${C_GREEN}" "${C_RESET}"
    printf "%b=====================================================================%b\n" "${C_GREEN}" "${C_RESET}"
    printf "  部署版本:   %s\n" "${RELEASE_TAG}"
    printf "  运行方式:   %s\n" "${deploy_desc}"
    printf "  中继引擎:   %s\n" "${relay_mode_desc}"
    printf "  安装目录:   %s\n" "${INSTALL_DIR}"
    printf "\n%b  [1] 请务必在云服务器安全组（入方向）放行以下端口：%b\n" "${C_BOLD}${C_YELLOW}" "${C_RESET}"
    printf "      - TCP  %-6s  (信令服务 aether-signal)\n" "${SIGNAL_PORT}"
    printf "      - TCP  %-6s  (中继控制面 HTTP/WebSocket)\n" "${RELAY_PORT}"
    printf "      - UDP  %-6s  (QUIC 地址发现 QAD)\n" "${RELAY_PORT}"
    printf "      - UDP  %-6s  (加密 UDP / eBPF-XDP 媒体快车道)\n" "${RELAY_UDP_PORT}"
    printf "\n%b  [2] AetherDesk 客户端填写配置（网络节点与画质偏好）：%b\n" "${C_BOLD}${C_CYAN}" "${C_RESET}"
    printf "      - Signal URL:          http://%s:%s\n" "${PUBLIC_IP}" "${SIGNAL_PORT}"
    printf "      - Relay URL:           http://%s:%s\n" "${PUBLIC_IP}" "${RELAY_PORT}"
    printf "      - Relay Control Token: %s\n" "${CONTROL_TOKEN}"
    printf "\n%b  [3] 常用运维管理命令：%b\n" "${C_BOLD}" "${C_RESET}"
    printf "      - 查看状态与健康检查:  aetherdesk-server status\n"
    printf "      - 查看实时运行日志:    aetherdesk-server logs [signal|relay]\n"
    printf "      - 重启 / 停止服务:     aetherdesk-server restart | stop\n"
    printf "      - 后续一键升级最新版:  重新运行本脚本即可无缝保留 Token 升级\n"
    printf "%b=====================================================================%b\n\n" "${C_GREEN}" "${C_RESET}"
}

main() {
    parse_args "$@"
    ensure_root "$@"

    case "${ACTION}" in
        status)
            run_status_action
            exit 0
            ;;
        uninstall)
            run_uninstall_action
            exit 0
            ;;
    esac

    validate_ports
    detect_os_and_arch
    detect_network_info
    prompt_required_control_token
    optimize_server
    detect_ebpf_xdp
    download_release_binaries
    deploy_services
    verify_deployment_health
    print_final_summary
}

main "$@"
