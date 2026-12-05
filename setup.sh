#!/bin/bash
# setup.sh — eBPF Container Guard environment initialization (idempotent)
#
# Usage:
#   ./setup.sh          Install dependencies + initialize configuration
#   ./setup.sh --check  Check environment only, without installing
#   ./setup.sh --help   Show help

set -e
cd "$(dirname "$0")"

PROJECT_ROOT="$(pwd)"
CHECK_ONLY=false

# Colors
GREEN='\033[92m'; YELLOW='\033[93m'; RED='\033[91m'; CYAN='\033[96m'; RESET='\033[0m'

echo -e "${CYAN}========================================${RESET}"
echo -e "${CYAN}  eBPF Container Guard — Environment Setup${RESET}"
echo -e "${CYAN}========================================${RESET}"

case "${1:-}" in
    --check|check)
        CHECK_ONLY=true
        echo -e "${YELLOW}Check mode: checking only, no installation${RESET}"
        ;;
    --help|help|-h)
        sed -n '2,8p' "$0"
        exit 0
        ;;
esac

# ================================================================
# Helper functions
# ================================================================
check_cmd() {
    command -v "$1" >/dev/null 2>&1
}

install_if_missing() {
    local pkg="$1"
    local apt_pkg="$2"
    if check_cmd "$pkg"; then
        echo -e "  ${GREEN}✅ $pkg is installed${RESET}"
        return 0
    fi
    if [ "$CHECK_ONLY" = true ]; then
        echo -e "  ${RED}❌ $pkg not installed (requires: apt install $apt_pkg)${RESET}"
        return 1
    fi
    echo -e "  ${YELLOW}⬇️  Installing $apt_pkg ...${RESET}"
    sudo apt install -y "$apt_pkg" >/dev/null 2>&1
    if check_cmd "$pkg"; then
        echo -e "  ${GREEN}✅ $pkg installed${RESET}"
    else
        echo -e "  ${RED}❌ Failed to install $pkg, please install manually${RESET}"
        return 1
    fi
}

# ================================================================
# Step 1: System dependencies
# ================================================================
echo ""
echo -e "${CYAN}[1/4] System dependency check${RESET}"
install_if_missing "python3" "python3" || true
install_if_missing "clang" "clang" || true
install_if_missing "bpftool" "linux-tools-generic" || true

# libbpf 1.x + kernel BTF (required for CO-RE; BCC no longer needed after v0.4.1 migration)
if [ -f /sys/kernel/btf/vmlinux ]; then
    echo -e "  ${GREEN}✅ Kernel BTF ready (/sys/kernel/btf/vmlinux)${RESET}"
else
    echo -e "  ${RED}❌ Kernel BTF missing — requires a kernel with CONFIG_DEBUG_INFO_BTF=y${RESET}"
fi
if [ -f /usr/lib64/libbpf.so.1 ]; then
    echo -e "  ${GREEN}✅ libbpf 1.x ready (/usr/lib64/libbpf.so.1)${RESET}"
else
    echo -e "  ${YELLOW}⚠️  /usr/lib64/libbpf.so.1 not found — build and install libbpf 1.x from source${RESET}"
fi

# Docker
if check_cmd "docker" && docker info >/dev/null 2>&1; then
    echo -e "  ${GREEN}✅ Docker is running${RESET}"
else
    if [ "$CHECK_ONLY" = true ]; then
        echo -e "  ${RED}❌ Docker unavailable (install and start docker)${RESET}"
    else
        echo -e "  ${YELLOW}⬇️  Installing Docker ...${RESET}"
        sudo apt install -y docker.io >/dev/null 2>&1 || true
        sudo systemctl enable docker >/dev/null 2>&1 || true
        sudo systemctl start docker >/dev/null 2>&1 || true
        if docker info >/dev/null 2>&1; then
            echo -e "  ${GREEN}✅ Docker started${RESET}"
        else
            echo -e "  ${RED}❌ Failed to start Docker, please check manually${RESET}"
        fi
    fi
fi

# ================================================================
# Step 2: Python dependencies
# ================================================================
echo ""
echo -e "${CYAN}[2/4] Python dependencies${RESET}"
if [ "$CHECK_ONLY" = true ]; then
    echo -e "  ${YELLOW}Checking requirements.txt dependencies...${RESET}"
    # Check with pip show (package name may differ from import name, e.g., pyyaml -> yaml)
    MISSING=""
    while read -r line; do
        line=$(echo "$line" | xargs)
        [ -z "$line" ] && continue
        case "$line" in \#*) continue;; esac
        pkg=$(echo "$line" | sed 's/[<>=!~].*//')
        pip3 show "$pkg" >/dev/null 2>&1 || MISSING="$MISSING $pkg"
    done < requirements.txt
    if [ -n "$MISSING" ]; then
        echo -e "  ${RED}❌ Missing:${MISSING}${RESET}"
        echo -e "  ${YELLOW}Please run ./setup.sh to install${RESET}"
    else
        echo -e "  ${GREEN}✅ All dependencies installed${RESET}"
    fi
else
    echo -e "  ${YELLOW}⬇️  Installing pip dependencies...${RESET}"
    pip3 install -r requirements.txt >/dev/null 2>&1 || pip3 install --user -r requirements.txt >/dev/null 2>&1
    echo -e "  ${GREEN}✅ Python dependencies installed${RESET}"
fi

# ================================================================
# Step 3: Configuration initialization (does not overwrite existing files)
# ================================================================
echo ""
echo -e "${CYAN}[3/4] Configuration file check${RESET}"

if [ ! -f "config/ai_config.yaml" ]; then
    cp config/ai_config.yaml.example config/ai_config.yaml
    echo -e "  ${YELLOW}⬇️  Generated config/ai_config.yaml (please fill in your API Key manually)${RESET}"
else
    echo -e "  ${GREEN}✅ config/ai_config.yaml already exists${RESET}"
fi

# ================================================================
# Step 4: Environment summary
# ================================================================
echo ""
echo -e "${CYAN}[4/4] Environment check summary${RESET}"

# Kernel version
KERNEL=$(uname -r)
KERNEL_MAJOR=$(echo "$KERNEL" | cut -d. -f1)
KERNEL_MINOR=$(echo "$KERNEL" | cut -d. -f2)
if [ "$KERNEL_MAJOR" -gt 5 ] || { [ "$KERNEL_MAJOR" -eq 5 ] && [ "$KERNEL_MINOR" -ge 15 ]; }; then
    echo -e "  ${GREEN}✅ Kernel version: $KERNEL (≥5.15)${RESET}"
else
    echo -e "  ${YELLOW}⚠️  Kernel version: $KERNEL (≥5.15 recommended)${RESET}"
fi

# Privilege check
if [ "$(id -u)" = "0" ]; then
    echo -e "  ${GREEN}✅ Current user: root${RESET}"
elif sudo -n true 2>/dev/null; then
    echo -e "  ${GREEN}✅ Current user: sudo available${RESET}"
else
    echo -e "  ${YELLOW}⚠️  Current user does not have passwordless sudo (password required when running guard)${RESET}"
fi

# Docker group check
if groups | grep -q docker; then
    echo -e "  ${GREEN}✅ docker group membership${RESET}"
else
    echo -e "  ${YELLOW}⚠️  Not in docker group (docker commands may require sudo)${RESET}"
fi

echo ""
echo -e "${CYAN}========================================${RESET}"
if [ "$CHECK_ONLY" = true ]; then
    echo -e "${CYAN}  Check complete${RESET}"
else
    echo -e "${CYAN}  Setup complete — now run:${RESET}"
    echo -e "${CYAN}  ./run.sh${RESET}"
fi
echo -e "${CYAN}========================================${RESET}"
