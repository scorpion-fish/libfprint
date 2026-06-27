#!/bin/bash
#
# fix-fingerprint-x200.sh — ThinkPad X200 (AES2810) 指纹修复脚本
#
# 适用场景:
#   ThinkPad X200 (7454G3C) + Ubuntu 24.04 + AuthenTec AES2810 (08ff:2810)
#   症状: fprintd-enroll 断言失败/卡死，GNOME 指纹面板无响应
#
# 修复内容:
#   1. fpi-image-device.c: 容错处理 aes2550 驱动竞争条件
#      — 竞争条件: capture_sm_complete 重启 finger detection 时，
#        核心可能尚未切换到 CAPTURE 状态，导致 image_captured 断言失败
#      — 修复: 状态不匹配时静默丢弃过期图像，不再触发断言
#
#   2. aes2550.c: 修复 deactivate 永不完成的问题
#      — 问题: 最后一次 enroll 完成后，无 pending SSM/transfer 调用
#        complete_deactivation，导致设备卡在 "claimed"，指纹数据无法保存
#      — 修复: dev_deactivate 中用 g_idle_add 调度延迟回调，
#        配合 g_object_ref 防止设备对象提前释放
#
# 用法:
#   bash scripts/fix-fingerprint-x200.sh
#
# 构建:
#   meson setup builddir --prefix=/usr \
#     -Ddrivers=aes2550 -Dintrospection=false \
#     -Ddoc=false -Dudev_rules=disabled
#   ninja -C builddir
#
# 安装:
#   脚本自动备份原始 .so 并替换，重启 fprintd
#   回滚: sudo cp libfprint-2.so.2.0.0.bak libfprint-2.so.2.0.0 && sudo ldconfig
#

set -e

WORK_DIR="$(cd "$(dirname "$0")/.." && pwd)"
SYS_LIB="/usr/lib/x86_64-linux-gnu"

echo "============================================"
echo "  ThinkPad X200 AES2810 指纹修复"
echo "  基于 libfprint v1.94.7"
echo "============================================"

# 检查设备
if ! lsusb 2>/dev/null | grep -q "08ff:2810"; then
    echo "警告: 未检测到 AES2810 设备 (08ff:2810)"
    echo "继续请按 Enter，取消请 Ctrl+C"
    read
fi

# 安装依赖
echo ""
echo "[1/4] 安装构建依赖..."
sudo apt-get update -qq
sudo apt-get install -y -qq \
    git meson ninja-build \
    libglib2.0-dev libusb-1.0-0-dev \
    libpixman-1-dev pkg-config gcc

# 清理旧状态
echo ""
echo "[2/4] 清理旧数据..."
sudo systemctl stop fprintd 2>/dev/null || true
sleep 1
sudo killall -9 fprintd 2>/dev/null || true
sleep 1
sudo rm -rf /var/lib/fprint/* 2>/dev/null || true
echo "  已清理指纹存储"

# 编译
echo ""
echo "[3/4] 编译..."
cd "$WORK_DIR"
rm -rf builddir
meson setup builddir --prefix=/usr \
    -Ddrivers=aes2550 \
    -Dintrospection=false \
    -Ddoc=false \
    -Dudev_rules=disabled
ninja -C builddir

# 安装
echo ""
echo "[4/4] 安装..."
if [ ! -f "$SYS_LIB/libfprint-2.so.2.0.0.bak" ]; then
    sudo cp "$SYS_LIB/libfprint-2.so.2.0.0" "$SYS_LIB/libfprint-2.so.2.0.0.bak"
    echo "  已备份原始库 → libfprint-2.so.2.0.0.bak"
fi
sudo cp builddir/libfprint/libfprint-2.so.2.0.0 "$SYS_LIB/libfprint-2.so.2.0.0"
sudo chmod 644 "$SYS_LIB/libfprint-2.so.2.0.0"
sudo ldconfig 2>/dev/null || true
sudo systemctl start fprintd
sleep 2

echo ""
echo "============================================"
echo "完成! fprintd: $(systemctl is-active fprintd)"
echo ""
echo "测试:"
echo "  fprintd-enroll -f right-index-finger"
echo "  fprintd-list \$USER"
echo "  fprintd-verify"
echo ""
echo "回滚:"
echo "  sudo cp $SYS_LIB/libfprint-2.so.2.0.0.bak $SYS_LIB/libfprint-2.so.2.0.0"
echo "  sudo ldconfig && sudo systemctl restart fprintd"
echo "============================================"
