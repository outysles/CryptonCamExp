=====================================================
  CRYPTON CAM EXP - KULLANIM KILAVUZU
  Güvenlik Kamerası Sızma Testi Aracı
=====================================================

1) GENEL BILGI
---------------
CryptonCamExp, cevrenizdeki guvenlik kameralarini (IP kamera,
DVR, NVR) bulup siza test eden bir aractir.

Yaptigi isler:
  - Verilen agdaki (subnet) cihazlari tarar (port 80, 8080, 81, 443)
  - Buldugu cihazin markasini tespit etmeye calisir
  - Hikvision / Dahua bilinen aciklarini (exploit) test eder
  - Yaygin varsayilan kullanici adi/sifreleri kaba kuvvet ile dener
  - RTSP (port 554) kimlik dogrulamasiz erisim var mi kontrol eder
  - Bulgularini raporlar (arayuz + crypton_cam_results.txt)

GERCEK ERISIM (v2 - yeni):
  - CVE-2017-7921 calisirsa kameradan kullanici adlari ve SIFRELER
    (base64 cozulmus) cekilir, tum konfigurasyon yedegi indirilir
    (crypton_backup/ klasorune kaydedilir)
  - Bulunan sifre ile RTSP canli akis URL'si otomatik test edilir:
    rtsp://kullanici:sifre@IP:554/...  (VLC'de acip izleyebilirsiniz)
  - Kameradan SNAPSHOT (tek kare foto) cekilir:
      * Once HTTP snapshot endpoint'leri denenir
        (Hikvision: /ISAPI/Streaming/channels/101/picture,
         Dahua: /cgi-bin/snapshot.cgi, ...)
      * Olmazsa RTSP'den ffmpeg ile kare yakalanir (Kali'de ffmpeg var)
      * Gorusler crypton_snaps/ klasorune JPEG olarak kaydedilir ve
        otomatik olarak gorsel goruntuleyicide acilir

GERCEK ISTISMAR (v3 - yeni):
  - CVE-2021-36260 artik GERCEK RCE: komut calistirilir, cikti
    webroot'a yazilir ve HTTP'den okunarak kanitlanir
    ("id" ciktisi logda ve sonuclarda gorunur)
  - CVE-2017-7921'de "Backdoor kullanici olustur" secenegi aciksa
    kameraya admin seviyesinde KALICI hesap eklenir:
      kullanici: crypton   sifre: Cr0ptonExp!
    Bu hesap dogrulanir ve RTSP canli akis + snapshot icin
    otomatik kullanilir. Kamera artik kalici olarak erisilebilir.
  - Exploit'ten cekilen kullanici/sifre ile de RTSP ve snapshot
    denenir (varsayilan sifrelerden bagimsiz)

⚠ UYARI: YALNIZCA KENDI aginizdaki veya izin verilen cihazlarda
  kullanin. Baskalarina ait kameralara izinsiz erisim yasal
  sorunlara yol acabilir.


2) CALISTIRMA
--------------
Eksiksiz bir Python 3 kurulumu yeterlidir (harici kutuphane
gerektirmez - sadece standart kutuphaneler kullanilir).

  Kali Linux (onerilen - VLC + ffmpeg'i de kurar):
      sudo bash install.sh

  Elle calistirma:
  Windows :  python crypton_cam_exp.py
  Linux   :  python3 crypton_cam_exp.py

Program acildiginda YESIL "CRYPTON" yazisi ASCII olarak,
yazi makinesi efektiyle harf harf cikar ve ardindan yesil
tonlar arasinda yanip soner.


3) KULLANIM (ADIM ADIM)
------------------------
TARAMA & SIZMA sekmesi:

  a) Hedef Ag / IP     -> Ornek: 192.168.1.0/24
                          Tek cihaz: 192.168.1.15
  b) HTTP Portlari     -> Tarancak web portlari (varsayilan:
                          80,8080,81,443)
  c) Zaman Asimi       -> Her baglanti denemesinin suresi (sn)
  d) Paralel Is        -> Ayni anda kac IP test edilsin

  Secenekler:
  - Exploit testleri   : Hikvision CVE-2017-7921 (yetkisiz erisim),
                         Hikvision CVE-2021-36260 (RCE),
                         Dahua/Amcrest arkakapi (CVE-2021-33044)
  - Kaba kuvvet        : 50+ yaygin varsayilan sifre dener
                         (admin/admin, admin/123456, root/root...)
  - RTSP kontrolu      : Port 554'te sifresiz kamera akisi var mi

  🔍 "Cihazlari Tara" -> Tum agi tarar, kameralari tabloya ekler
  ⏹ "Durdur"          -> Taramayi durdurur
  🎯 "Tam Test + Görüntü Çal" -> Seçili cihaza exploit/sifre testi
                          yapar, basariliysa RTSP akis + snapshot alir
  Tabloda CIFT TIK    -> O cihaza ozel tam test (exploit + sifre +
                          erisim + goruntu)


4) SONUCLARIN ANLAMI
---------------------
  "⚠ RTSP ANONIM ERISIM ACIK"  -> Kamera akisi sifresiz izlenebilir
                                  (VLC ile: rtsp://IP:554/...)
  "💥 CVE-2017-7921"           -> Hikvision yetkisiz bilgi sizmasi
  "💥 CVE-2021-36260"          -> Hikvision uzaktan komut calistirma
  "💥 CVE-2021-33044"          -> Dahua arkakapi ile giris
  "GEÇERLI BULUNDU → admin/admin" -> Girilen sifre ile erisim saglandi

Tum bulgular "Sonuclar" sekmesinde listelenir ve otomatik olarak
crypton_cam_results.txt dosyasina yazilir.


5) SIPERFIYAT IPUCULARI
------------------------
- ▶ "Canlı İzle (VLC)" butonu: Seçili kamerayı doğrudan VLC'de açar.
  VLC kurulu değilse otomatik olarak apt ile kurar (Kali/Debian).
  Akış URL'si yoksa önce tam test çalıştırıp erişimi kendisi sağlar.
- Buldugunuz kameralarin web arayuzune tarayicidan girebilirsiniz:
  http://IP:PORT
- RTSP akisini VLC ile acmak icin:
  rtsp://IP:554/  (Hikvision: .../Streaming/Channels/101)
- CVE-2021-36260 bulunduysa komut calistirma (RCE) mumkundur;
  bu test sadece tespit icin güvenli bir komut kullanir.


6) SIK SORULAR
---------------
S: Tarama hicbir sey bulmadi?
C: Kameranizin IP araligini dogru girdiginizden emin olun
   (Windows: ipconfig, Linux: ip a ile aginizi ogrenin).
   Kameralar farkli portta olabilir; port listesine ekleyin.

S: Kamera bulundu ama sifre tutmadi?
C: Markaya ozel sifreler eklenebilir; DEFAULT_CREDS listesini
   kod icinde genisletebilirsiniz.

S: Antivirüs uyarı verdi mi?
C: Kaba kuvvet taramasi bazi antivirus/firewall yazilimlarinda
   "port scan" olarak algilanabilir; kendi aginizda sorun degildir.


7) KLASOR ICERIGI
------------------
  crypton_cam_exp.py       : Ana program (Tkinter GUI)
  README.txt               : Bu kilavuz
  crypton_cam_results.txt  : Bulgular (taramadan sonra olusur)
=====================================================
