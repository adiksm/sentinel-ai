"""Uji asap Sentinel v2.0 terhadap server uji lokal (tests/site_server.py).

Jalankan dari folder backend:
  python tests/site_server.py &         # server uji di 127.0.0.1:8099
  python train_model.py --demo --out model_demo.pkl
  python tests/run_tests.py
"""
import os, sys
BACKEND = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BACKEND)
os.environ['SENTINEL_MODEL'] = os.path.join(BACKEND, 'model_demo.pkl')
os.environ['SENTINEL_ALLOW_SYNTHETIC'] = '1'
os.environ['SENTINEL_ALLOW_PRIVATE'] = '1'
import app as A
c = A.app.test_client()
B = 'http://127.0.0.1:8099'
def an(path, deep=True, page=None):
    body = {'url': B + path, 'deep': deep}
    if page is not None: body['page'] = page
    r = c.post('/analyze', json=body)
    return r.get_json()
def show(name, d):
    print(f"{name:28s} pct={d.get('percentage')!s:>5} verdict={d.get('verdict')!s:13s} conf={d.get('confidence')} critical={len(d.get('critical',[]))} fetched={d.get('fetched')} err={d.get('fetch_error')}")
    if d.get('critical'): print('     critical:', d['critical'][0])
    if d.get('cloaking'): print('     cloaking:', d['cloaking'])
    if d.get('redirect_history'): print('     redirects:', [h['to'] for h in d['redirect_history']])
print('health', c.get('/health').get_json())
show('shop (benign)', an('/shop'))
show('article (edu)', an('/article'))
show('landing (judol)', an('/landing'))
show('cloak (desktop benign)', an('/cloak'))
show('telegram exfil', an('/telegram'))
show('external credential form', an('/extform'))
show('own-domain login (normal)', an('/ownform'))
show('banner trap', an('/banner'))
show('obfuscated scripts', an('/obfus'))
show('redirect chain', an('/redirect'))
print('--- extension payload (page supplied, no fetch)')
page = {'title':'Verifikasi','text':'Klaim saldo dana kaget hari ini, blokir sementara','forms':{'count':1,'has_password':True,'actions':['https://api.telegram.org/bot1/sendMessage'],'methods':['post'],'inputs':[{'type':'password','name':'pin'}]},'links':[]}
show('ext payload telegram', an('/telegram', page=page))
print('--- predict bypass checks')
for u in ['https://kemdikbud.go.id/belajar', 'https://google.com.slot-gacor.xyz/', 'https://www.ui.ac.id/berita', 'https://between.example.com/']:
    r = c.post('/predict', json={'url': u}).get_json(); print(f"{u:36s} {r['percentage']:>5}  {r['reasons'][0][:70]}")
print('--- SSRF guard tested separately; CORS:')
for origin in ['https://evil.example', 'chrome-extension://abcdef', 'http://localhost:5500']:
    r = c.get('/health', headers={'Origin': origin})
    print(origin, '->', r.headers.get('Access-Control-Allow-Origin'))
r = c.post('/predict', json={'url': ''}); print('empty url ->', r.status_code, r.get_json())
