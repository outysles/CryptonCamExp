# -*- coding: utf-8 -*-
import sys
sys.stdout.reconfigure(encoding="utf-8", errors="replace")
import crypton_cam_exp as c

targets = [('10.0.8.1', 80, False), ('10.0.8.58', 443, True), ('10.0.8.109', 443, True)]
for ip, port, https in targets:
    code, body, hdrs = c.http_get(ip, port, '/', https=https)
    www = hdrs.get('WWW-Authenticate') if hdrs else None
    print(f'{ip}:{port} SIFRESIZ GET / -> HTTP {code} | WWW-Authenticate: {www}')
    code2, _, _ = c.http_get(ip, port, '/', auth=('admin', 'admin'), https=https)
    print(f'{ip}:{port} admin:admin GET / -> HTTP {code2}')
    code3, _, hdrs3 = c.http_get(ip, port, '/ISAPI/System/deviceInfo', https=https)
    www3 = hdrs3.get('WWW-Authenticate') if hdrs3 else None
    print(f'{ip}:{port} ISAPI (sifresiz) -> HTTP {code3} | WWW-Auth: {www3}')
    code4, body4, _ = c.http_get(ip, port, '/ISAPI/System/deviceInfo', auth=('admin', 'admin'), https=https)
    print(f'{ip}:{port} ISAPI (admin:admin) -> HTTP {code4}')
    if code4 == 200 and '<' in (body4 or ''):
        print('   BODY:', body4[:250].replace('\n', ' '))
    print()
