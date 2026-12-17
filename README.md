# CryptonCamExp 📷

**IP kamera / DVR / NVR güvenlik değerlendirme aracı** — Crypton ailesinden.

Ağını tara, cihaz markasını tahmin et, bilinen CVE’leri ve varsayılan şifreleri dene, RTSP erişimini doğrula. Başarılı erişimde snapshot al, canlı akışı VLC’de aç, bulguları kaydet.

![CryptonCamExp](assets/readme-banner.svg)

<p align="left">
  <img alt="platform" src="https://img.shields.io/badge/platform-Windows%20%7C%20Kali-0EA5E9?style=flat-square&labelColor=0B1520" />
  <img alt="focus" src="https://img.shields.io/badge/focus-IP%20kamera%20%2F%20NVR-38BDF8?style=flat-square&labelColor=0B1520" />
  <img alt="deps" src="https://img.shields.io/badge/deps-stdlib%20%2B%20ffmpeg%2FVLC-94A3B8?style=flat-square&labelColor=0B1520" />
</p>

## Ne işe yarar?

Yetkili ortamlarda güvenlik kameralarının yüzeyini hızlı görmek için: açık RTSP, varsayılan hesap, bilinen Hikvision / Dahua zafiyetleri, kanıt için snapshot.

CRYPTON Cam Exp tarama + test + raporlamayı tek koyu arayüzde toplar; Kali’de `install.sh` ile VLC / ffmpeg de kurulur.

## Nasıl çalışır?

```
Hedef subnet / IP
        │
        ▼
  ┌──────────────────┐
  │  Port tarama     │  80 · 8080 · 81 · 443 · RTSP 554
  │  Marka tahmini   │
  └────────┬─────────┘
           │
           ▼
  ┌──────────────────┐
  │  CVE / şifre     │  Hikvision · Dahua · kaba kuvvet
  │  RTSP doğrulama  │
  └────────┬─────────┘
           │
           ▼
  ┌──────────────────┐
  │  Snapshot · VLC  │  crypton_snaps/ · sonuç dosyası
  └──────────────────┘
```

## Özellikler

- **Ağ taraması** — subnet veya tek IP; paralel iş; HTTP port listesi ayarlanabilir
- **Marka tespiti** — Hikvision / Dahua ve benzeri imzalar
- **Exploit testleri** — CVE-2017-7921, CVE-2021-36260, Dahua/Amcrest arka kapı (CVE-2021-33044)
- **Kaba kuvvet** — yaygın varsayılan kullanıcı/şifre denemeleri
- **RTSP kontrolü** — anonim veya bulunan hesapla akış URL’si
- **Gerçek erişim** — başarılı CVE’de kullanıcı/şifre çekme, config yedek (`crypton_backup/`), snapshot (`crypton_snaps/`)
- **Canlı izle** — seçili kamerayı VLC’de aç (gerekirse Kali’de kurulum önerir)
- **Rapor** — arayüz + `crypton_cam_results.txt`

## Kurulum

```bash
# Kali (önerilen)
git clone https://github.com/outysles/CryptonCamExp.git
cd CryptonCamExp
sudo bash install.sh
```

Elle:

```bash
# Windows
python crypton_cam_exp.py

# Linux
python3 crypton_cam_exp.py
```

Harici Python paketi gerekmez (stdlib). Snapshot / canlı akış için `ffmpeg` ve VLC faydalıdır.

## Kullanım

**Tarama & Sızma** sekmesi:

| Alan / kontrol | Açıklama |
|---|---|
| Hedef ağ / IP | `192.168.1.0/24` veya `192.168.1.15` |
| HTTP portları | varsayılan `80,8080,81,443` |
| Paralel iş | aynı anda kaç IP |
| 🔍 Cihazları Tara | tabloya ekler |
| 🎯 Tam Test + Görüntü Çal | seçili cihazda exploit / şifre / RTSP / snapshot |
| Çift tık | o cihaza özel tam test |
| ▶ Canlı İzle (VLC) | bulunan RTSP URL ile aç |

## Sonuçların anlamı

| Bulgu | Anlam |
|---|---|
| RTSP anonim erişim açık | akış şifresiz izlenebilir |
| CVE-2017-7921 | Hikvision yetkisiz bilgi sızması |
| CVE-2021-36260 | Hikvision RCE yüzeyi |
| CVE-2021-33044 | Dahua arka kapı |
| Geçerli bulundu → user/pass | hesapla erişim sağlandı |

## Dosyalar

| Dosya | Amaç |
|---|---|
| `crypton_cam_exp.py` | Ana arayüz + tarama motoru |
| `install.sh` | Kali kurulum (VLC / ffmpeg dahil) |
| `cli_test.py` / `verify_test.py` | yardımcı testler |

## Not

Yalnızca kendi ağındaki veya izin verilen cihazlarda kullan. Başkalarının kameralarına izinsiz erişim yasal sorun doğurur.
