#!/usr/bin/env bash
# PerpAlpha — Azure for Students (Japan East / Tokyo) Ubuntu 24.04 一键初始化脚本
# 用法（在刚建好的 Azure VM 里执行）：
#   chmod +x deploy/azure/setup_ubuntu_vps.sh && ./deploy/azure/setup_ubuntu_vps.sh

set -euo pipefail

echo "=== [1/5] 配置 2GB Swap（防止 Azure B1s / B2ats_v2 1GB 内存构建时 OOM）==="
if ! swapon --show | grep -q "/swapfile"; then
  sudo fallocate -l 2G /swapfile
  sudo chmod 600 /swapfile
  sudo mkswap /swapfile
  sudo swapon /swapfile
  if ! grep -q "/swapfile" /etc/fstab; then
    echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab >/dev/null
  fi
  echo "  -> 2GB swap enabled."
else
  echo "  -> swap already active."
fi

echo "=== [2/5] 安装 Docker, Docker Compose v2 & 基础工具 ==="
sudo apt-get update -y
sudo apt-get install -y ca-certificates curl git ufw docker.io docker-compose-v2 python3-venv
sudo systemctl enable --now docker
sudo usermod -aG docker "$USER" || true

echo "=== [3/5] 收紧防火墙（仅放行 SSH 22；PerpAlpha 全程无公网 Web 端口）==="
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow 22/tcp
sudo ufw --force enable

echo "=== [4/5] 核查出口静态 IP（请复制到 Binance / Bybit / OKX API 白名单）==="
PUB_IP="$(curl -fsS --max-time 6 https://api.ipify.org || echo 'UNKNOWN')"
echo "  -> Azure Tokyo Public IPv4: ${PUB_IP}"

echo "=== [5/5] 实测三大交易所连通性与延迟（确认无 451 / 403 地区封锁）==="
for pair in \
  "Binance_FAPI|https://fapi.binance.com/fapi/v1/time" \
  "Bybit_V5|https://api.bybit.com/v5/market/time" \
  "OKX_V5|https://www.okx.com/api/v5/public/time"
do
  NAME="${pair%%|*}"
  URL="${pair#*|}"
  RES="$(curl -sS -o /dev/null -w "HTTP %{http_code} | %{time_total}s" --max-time 6 "$URL" || echo "FAILED")"
  printf "  %-14s -> %s\n" "$NAME" "$RES"
done

echo ""
echo "✅ Azure Japan East 初始化完成！"
echo "下一步："
echo "  1) 重新登录 SSH 使 docker 用户组生效（或执行: newgrp docker）"
echo "  2) 在 Binance / Bybit / OKX 后台把白名单 IP 设为: ${PUB_IP}（严禁勾选提币/划转权限！）"
echo "  3) 运行三所真实数据回测: python3 scripts/download_real_data.py --days 365 --venues binance,bybit,okx"
echo "  4) 启动默认 PAPER 24x7 守护容器: docker compose up -d --build"
