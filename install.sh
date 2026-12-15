#!/bin/bash
# =====================================================
#  CryptonCamExp - Kali Linux Otomatik Kurulum
#  Kullanim:  sudo bash install.sh
# =====================================================

BOLD='\033[1;32m'
NC='\033[0m'

echo -e "${BOLD}"
cat << 'EOF'
  ____ ____ ____ ____ ____ ____
 ||C |||R |||Y |||P |||T |||O |||N ||
 ||__|||__|||__|||__|||__|||__|||__||
 |/__\|/__\|/__\|/__\|/__\|/__\|/__\|
     Cam Exploit Tool - Installer
EOF
echo -e "${NC}"

if [ "$(id -u)" -ne 0 ]; then
    echo "[!] Bu betik root yetkisi ister: sudo bash install.sh"
    exit 1
fi

echo "[*] Paket listesi guncelleniyor..."
apt-get update -qq

echo "[*] Gerekli paketler kuruluyor: vlc, ffmpeg ..."
apt-get install -y vlc ffmpeg

# Root olarak VLC calisirken GUI uyarisini kapatan ayar
mkdir -p /root/.config/vlc
grep -q "qt-become-root" /root/.config/vlc/vlcrc 2>/dev/null || \
    echo "qt-become-root=0" >> /root/.config/vlc/vlcrc

echo
echo -e "${BOLD}[âœ“] Kurulum tamamlandi!${NC}"
echo "    VLC     : $(command -v vlc || echo 'bulunamadi')"
echo "    ffmpeg  : $(command -v ffmpeg || echo 'bulunamadi')"
echo
echo "[*] CryptonCamExp baslatiliyor..."
python3 "$(dirname "$0")/crypton_cam_exp.py"
