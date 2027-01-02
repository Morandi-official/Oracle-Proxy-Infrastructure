import base64
import importlib.util
import json
import os
import subprocess
import tempfile
import time
from pathlib import Path
from unittest import skipUnless
from unittest.mock import patch
from django.contrib.auth import get_user_model
from django.contrib.auth.hashers import make_password
from django.test import TestCase, Client, override_settings
from .models import ClientAccount, FlClashProfile, Audit
from . import flclash

spec=importlib.util.spec_from_file_location('flclash_policy_tests',Path(__file__).resolve().parents[1]/'control/test_agent.py')
policy=importlib.util.module_from_spec(spec);spec.loader.exec_module(policy)

@override_settings(ADMIN_AUTH_MODE='local',ADMIN_LOCAL_USERNAME='profile-admin',AUTHENTICATION_BACKENDS=['console.local_auth.LocalAdminBackend'])
class FlClashTests(TestCase):
 def setUp(self):
  self.directory=tempfile.TemporaryDirectory();self.driver=policy.FakeDriver();self.driver.value['networks'].append('fd42:6f70:78:77::1/64')
  self.engine=policy.agent.Engine(Path(self.directory.name)/'ledger.sqlite3',self.driver,time.time);self.engine.tick()
  self.user=self.engine.dispatch({'operation':'user.save','actor':'local:1','data':{'id':None,'name':'Profile user','quota_bytes':1000000,'expires_at':None,'enabled':True,'device_limit':3}})['users'][0]
  self.account=ClientAccount.objects.create(user_id=self.user['id'],username='profile-user',password=make_password('synthetic-pass-12'))
  get_user_model().objects.create_user(username='profile-admin',password='synthetic-admin-12',is_staff=True)
  self.client.post('/login/',{'username':'profile-admin','password':'synthetic-admin-12'},secure=True)
  self.calls=[]
  def call(op,actor,data):
   self.calls.append(op);return self.engine.dispatch({'operation':op,'actor':actor,'data':data})
  self.mock=patch('console.flclash.control.call',side_effect=call);self.mock.start()
  self.v6=patch('console.flclash.ipv6_info',return_value={'prefix':'fd42:6f70:78:77::/64'});self.v6.start()
 def tearDown(self):self.mock.stop();self.v6.stop();self.engine.db.close();self.directory.cleanup()
 def post(self,path,data):return self.client.post(path,json.dumps(data),content_type='application/json',secure=True)
 def create(self):
  return self.post('/api/flclash/create',{'user_id':self.user['id']})
 def link(self,pk):return self.post('/api/flclash/'+str(pk),{'action':'link'}).json()['url']
 def download(self,url):return self.client.get(url,secure=True)
 @skipUnless(os.environ.get('FLCLASH_STOCK_CORE'), 'provide the CLI built from the FlClash v0.9.5 core')
 def test_stock_core_accepts_issued_android_and_windows_subscriptions(self):
  binary=Path(os.environ['FLCLASH_STOCK_CORE']).resolve(strict=True)
  self.create();row=FlClashProfile.objects.get();wireguard=self.link(row.pk)
  options={'server':'192.0.2.1','port':8443,'sni':'oracle-flclash-relay.invalid','fingerprint':'a'*64}
  with patch.object(flclash,'relay_settings',return_value=(options,bytes(range(32)))):
   relay=self.post(f'/api/flclash/{row.pk}',{'action':'hysteria2-link'}).json()['url']
   for platform in ('android','windows'):
    headers={'User-Agent':f'FlClash/v0.9.5 clash-verge Platform/{platform}'}
    auto=self.post(f'/api/flclash/{row.pk}',{'action':'auto-link'}).json()['url']
    variants={'auto':auto,'wireguard':wireguard,'split':wireguard+'?routing=cn-direct&udp=8443',
              'hysteria2':relay,'adaptive':relay+'&tuning=adaptive','throughput':relay+'&tuning=throughput',
              'mobile':relay+'&tuning=mobile'}
    for mode,url in variants.items():
     with self.subTest(platform=platform,mode=mode),tempfile.TemporaryDirectory() as folder:
      response=Client().get(url,secure=True,headers=headers)
      self.assertEqual(response.status_code,200)
      profile=Path(folder)/'profile.yaml'
      profile.write_bytes(response.content)
      result=subprocess.run([binary,'-t','-d',folder,'-f',profile],timeout=20,capture_output=True)
      self.assertEqual(result.returncode,0,'Stock core rejected the issued subscription')
 def test_actual_ledger_enrollment_unique_slot_encrypted_keys_and_udp_only_dualstack(self):
  created=self.create();self.assertEqual(created.status_code,201)
  row=FlClashProfile.objects.get();url=self.link(row.pk);body=self.download(url)
  self.assertEqual(body.status_code,200);data=json.loads(body.content);node=data['proxies'][0]
  self.assertEqual(node['type'],'wireguard');self.assertEqual(node['port'],51820);self.assertEqual(data['rules'],['MATCH,Proxy UDP']);self.assertEqual(data['proxy-groups'],[])
  self.assertEqual(node['dns'],['https://1.1.1.1/dns-query','https://dns.google/dns-query'])
  self.assertEqual(data['hosts'],{'dns.google':['8.8.8.8','8.8.4.4']})
  self.assertEqual(data['dns']['nameserver'],node['dns']);self.assertTrue(node['remote-dns-resolve']);self.assertEqual(node['mtu'],1280);self.assertEqual(len(base64.b64decode(node['private-key'])),32)
  self.assertTrue(node['ipv6'].startswith('fd42:6f70:78:77:'));self.assertTrue(data['dns']['respect-rules']);self.assertTrue(data['tun']['strict-route'])
  self.assertNotIn(node['private-key'],row.encrypted_material);self.assertNotIn(url.split('/')[-2],row.encrypted_material)
  listed=self.client.get('/api/flclash',secure=True).content.decode();self.assertNotIn(node['private-key'],listed);self.assertNotIn(url,listed)
  self.assertEqual(self.engine.device_count(self.user['id']),1);self.assertEqual(body['Referrer-Policy'],'no-referrer');self.assertIn('no-store',body['Cache-Control'])
  before=self.engine.device_count(self.user['id']);self.download(url);self.download(url);self.assertEqual(self.engine.device_count(self.user['id']),before)
  self.assertFalse(Audit.objects.filter(resource__contains=node['private-key']).exists())
 def test_revoke_stops_cached_config_and_link_and_keeps_accounting(self):
  self.create();row=FlClashProfile.objects.get();url=self.link(row.pk)
  self.assertEqual(self.post('/api/flclash/'+str(row.pk),{'action':'revoke'}).status_code,200)
  self.assertEqual(self.download(url).status_code,404);self.assertFalse(FlClashProfile.objects.filter(pk=row.pk).exists());self.assertTrue(self.engine.revoked(row.public_key));self.assertEqual(self.engine.device_count(self.user['id']),0)
  self.assertFalse(any(p['public_key']==row.public_key for p in self.engine.snapshot()['peers']))
  self.assertEqual(self.client.get('/api/flclash',secure=True).json()['profiles'],[])
  self.assertFalse(self.driver.allowed)
 def test_subscription_url_carries_current_account_usage_and_actual_expiry(self):
  self.create();row=FlClashProfile.objects.get();url=self.link(row.pk)
  self.assertEqual(self.download(url)['Subscription-Userinfo'],'upload=0; download=0; total=1000000; expire=0')
  expiry=int(time.time())+86400
  self.engine.db.execute('UPDATE users SET expires=? WHERE id=?',(expiry,self.user['id']))
  used=self.engine.used
  with patch.object(self.engine,'used',side_effect=lambda scope,key,*args: {'rx':23,'tx':87} if scope=='user' and key==self.user['id'] else used(scope,key,*args)):
   response=Client().get(url,secure=True)
  self.assertEqual(response.status_code,200)
  self.assertEqual(response['Subscription-Userinfo'],f'upload=23; download=87; total=1000000; expire={expiry}')
  self.assertEqual(FlClashProfile.objects.count(),1)
 def test_android_0896_subscription_only_relays_flclash_outer_udp(self):
  self.create();url=self.link(FlClashProfile.objects.get().pk)
  android='FlClash/v0.8.96 clash-verge Platform/android'
  with patch.object(flclash,'transport_address',return_value='152.67.156.100'):
   default=self.download(url)
   response=self.client.get(url,secure=True,headers={'User-Agent':android})
   explicit=self.download(url+'?compat=android-0.8.96')
   for user_agent in (android.replace('android','windows'),android.replace('0.8.96','0.8.97'),'clash-verge/v2.4.2'):
    with self.subTest(user_agent=user_agent):
     self.assertEqual(self.client.get(url,secure=True,headers={'User-Agent':user_agent}).content,default.content)
  self.assertEqual(response.status_code,200)
  self.assertEqual(response.content,explicit.content)
  self.assertEqual(response['Subscription-Userinfo'],default['Subscription-Userinfo'])
  self.assertEqual(response['Content-Disposition'],default['Content-Disposition'])
  self.assertIn('User-Agent',response['Vary'])
  self.assertIn('no-store',response['Cache-Control'])
  expected=json.loads(default.content)
  expected['rules'].insert(0,'AND,((IN-TYPE,TUN),(NETWORK,UDP),(IP-CIDR,152.67.156.100/32,no-resolve),'
                              '(DST-PORT,51820),(PROCESS-NAME,com.follow.clash)),DIRECT')
  self.assertEqual(json.loads(response.content),expected)
  self.assertEqual(self.engine.device_count(self.user['id']),1)
 def test_stable_wireguard_paces_tcp_without_changing_routes_key_mtu_or_slot(self):
  self.create();url=self.link(FlClashProfile.objects.get().pk)
  for options in ('', '?routing=cn-direct&udp=8443'):
   baseline=self.download(url+options)
   expected=json.loads(baseline.content)
   expected['tcp-concurrent']=True
   expected['proxies'][0]['ip-stack']={'mode':'mips','congestion-controller':'bbr'}
   expected['proxies'][0]['ip-version']='ipv4-prefer'
   expected['proxies'][0]['dialer-proxy']='DIRECT'
   for platform in ('android','windows'):
    headers={'User-Agent':f'FlClash/v0.9.5 clash-verge Platform/{platform}'}
    with self.subTest(platform=platform,options=options):
     response=Client().get(url+options,secure=True,headers=headers)
     self.assertEqual(json.loads(response.content),expected)
     self.assertEqual(response['Subscription-Userinfo'],baseline['Subscription-Userinfo'])
     self.assertIn('User-Agent',response['Vary'])
     legacy=url+options+('&' if options else '?')+'tuning=legacy'
     self.assertEqual(Client().get(legacy,secure=True,headers=headers).content,baseline.content)
  self.assertEqual(self.engine.device_count(self.user['id']),1)
 def test_flclash_split_and_alternate_udp_require_explicit_profile_options(self):
  self.create();url=self.link(FlClashProfile.objects.get().pk)
  default=json.loads(self.download(url).content)
  self.assertNotIn('nameserver-policy',default['dns'])
  self.assertEqual(default['rules'],['MATCH,Proxy UDP'])
  split=json.loads(self.download(url+'?routing=cn-direct').content)
  domains=[rule.split(',')[1] for rule in split['rules'][:-1]]
  self.assertTrue({'baidu.com','bilibili.com','taobao.com','weixin.qq.com'}<=set(domains))
  self.assertEqual(split['rules'],[f'DOMAIN-SUFFIX,{domain},DIRECT' for domain in domains]+default['rules'])
  self.assertEqual(split['dns']['nameserver-policy'],{
   f'+.{domain}':['udp://223.5.5.5#DIRECT','udp://119.29.29.29#DIRECT'] for domain in domains
  })
  self.assertEqual(split['dns']['nameserver'],default['dns']['nameserver'])
  alternate=json.loads(self.download(url+'?udp=8443&compat=android-0.8.96').content)
  expected=dict(default['proxies'][0],port=8443)
  self.assertEqual(alternate['proxies'],[expected])
  self.assertEqual(alternate['proxy-groups'],[])
  self.assertIn('(DST-PORT,8443)',alternate['rules'][0])
  self.assertEqual(alternate['rules'][-1],default['rules'][0])
  self.assertEqual(json.loads(self.download(url+'?udp=443&routing=direct').content),default)
 def test_browser_files_match_native_subscription_and_reuse_one_identity(self):
  self.create()
  row=FlClashProfile.objects.get()
  url=self.post(f'/api/flclash/{row.pk}',{'action':'auto-link'}).json()['url']
  options={'server':'192.0.2.42','port':8443,'sni':'oracle-flclash-relay.invalid','fingerprint':'a'*64}
  for relay in (None,(options,bytes(range(32)))):
   with patch.object(flclash,'relay_settings',return_value=relay):
    for platform in ('windows','android'):
     native=Client().get(url,secure=True,headers={'User-Agent':f'FlClash/v0.9.5 clash-verge Platform/{platform}'})
     file=Client().get(url+'&file='+platform+'-095',secure=True,headers={'User-Agent':'Mozilla/5.0'})
     self.assertEqual(file.status_code,200)
     self.assertTrue(file.content==native.content)
     self.assertTrue(json.loads(file.content)['tcp-concurrent'])
     self.assertEqual(self.download(url+'&file=generic').content,self.download(url).content)
    self.assertEqual(self.download(url+'&file=typo').status_code,400)
    self.assertEqual(self.download(url+'&file=android-095&file=generic').status_code,400)
    self.assertEqual(self.download(self.link(row.pk)+'?transport=auto&file=android-095').status_code,404)
  self.assertEqual(self.calls.count('peer.enroll'),1)

 def test_expired_enforcement_or_missing_peer_pauses_export_without_revocation(self):
  self.create()
  row=FlClashProfile.objects.get()
  url=self.link(row.pk)
  for missing in (False, True):
   snapshot=self.engine.snapshot()
   if missing:
    next(p for p in snapshot['peers'] if p['public_key']==row.public_key)['present']=False
   else:
    snapshot['enforced_at']=int(time.time())-25
   with patch.object(flclash.control,'call',return_value=snapshot):
    self.assertEqual(self.client.get('/api/flclash',secure=True).json()['profiles'][0]['status'],'blocked')
    self.assertEqual(self.download(url).status_code,503)
    self.assertEqual(self.post(f'/api/flclash/{row.pk}',{'action':'auto-link'}).status_code,400)
    if not missing:self.assertEqual(self.create().json()['error'],'CONTROL_SERVICE_UNAVAILABLE')
  self.assertEqual(self.download(url).status_code,200)
  self.assertEqual(FlClashProfile.objects.count(),1)

 def test_automatic_link_is_scoped_revocable_and_uses_one_device(self):
  self.create();row=FlClashProfile.objects.get();path=f'/api/flclash/{row.pk}'
  original=self.link(row.pk)
  def issue():
   response=self.post(path,{'action':'auto-link'})
   self.assertEqual(response.status_code,200)
   self.assertIn('no-store',response['Cache-Control'])
   return response.json()['url']
  url=issue()
  self.assertTrue(url.endswith('?transport=auto'))
  self.assertNotIn(original.split('/')[-2],url)
  self.assertEqual(self.download(original+'?transport=auto').status_code,404)
  self.assertEqual(self.download(url.split('?')[0]).status_code,404)
  options={'server':'152.67.156.100','port':8443,'sni':'oracle-flclash-relay.invalid','fingerprint':'a'*64}
  with patch.object(flclash,'relay_settings',return_value=(options,bytes(range(32)))):
   old=self.post(path,{'action':'hysteria2-link'}).json()['url']
   self.assertEqual(self.download(old.replace('=hysteria2','=auto')).status_code,404)
   self.assertEqual(self.download(url.replace('=auto','=hysteria2')).status_code,404)
   self.assertEqual(issue(),url)
   for platform in ('android','windows'):
    headers={'User-Agent':f'FlClash/v0.9.5 clash-verge Platform/{platform}'}
    response=Client().get(url,secure=True,headers=headers)
    self.assertEqual(response.status_code,200)
    self.assertEqual(response['Subscription-Userinfo'],self.download(original)['Subscription-Userinfo'])
    self.assertIn('no-store',response['Cache-Control'])
    data=json.loads(response.content)
    target='Mobile Auto' if platform=='android' else 'Proxy UDP'
    self.assertEqual(data['rules'],[f'DOMAIN,{flclash.settings.ADMIN_HOST},DIRECT',f'MATCH,{target}'])
    self.assertEqual(data['hosts'][flclash.settings.ADMIN_HOST],options['server'])
    hy,wg=data['proxies']
    self.assertEqual([hy['type'],wg['type']],['hysteria2','wireguard'])
    self.assertEqual([hy['port'],wg['port']],[8443,51820])
    self.assertFalse(hy['skip-cert-verify'])
    self.assertEqual(hy['fingerprint'],options['fingerprint'])
    self.assertFalse({'up','down','private-key'} & hy.keys())
    self.assertEqual(wg['private-key'],flclash.material(row)['private_key'])
    self.assertEqual(wg['ip-stack']['congestion-controller'],'bbr')
    self.assertEqual(wg['ip-version'],'ipv4-prefer')
    self.assertEqual(wg['dialer-proxy'],'DIRECT')
    self.assertEqual(wg['mtu'],1280)
    self.assertIn('::/0',wg['allowed-ips'])
    group,*extra=data['proxy-groups']
    if platform=='android':
     self.assertEqual(hy['handshake-timeout'],5)
     self.assertEqual(extra,[{'name':'Mobile Auto','type':'fallback','proxies':['Proxy UDP','WireGuard','Hysteria2'],
        'url':'https://www.gstatic.com/generate_204','interval':5,'timeout':3600,'hidden':True,'lazy':True,
        'max-failed-times':2,'empty-fallback':'REJECT'}])
     self.assertNotIn('www.gstatic.com',data['hosts'])
    else:
     self.assertNotIn('handshake-timeout',hy)
     self.assertFalse(extra)
    self.assertEqual(group['type'],'url-test' if platform=='android' else 'fallback')
    self.assertEqual(group['proxies'],[hy['name'],wg['name']])
    self.assertEqual(group['empty-fallback'],'REJECT')
    self.assertFalse(group['lazy'])
    self.assertEqual(group['url'],'https://www.cloudflare.com/cdn-cgi/trace')
    self.assertNotIn('www.cloudflare.com',data['hosts'])
    self.assertTrue(wg['remote-dns-resolve'])
    self.assertEqual(group['interval'],8 if platform=='android' else 10)
    self.assertEqual(group['timeout'],4500 if platform=='android' else 5000)
    self.assertEqual(group.get('tolerance'),650 if platform=='android' else None)
    self.assertEqual(Client().get(url+'&tuning=throughput&udp=8443&routing=cn-direct',secure=True,headers=headers).content,response.content)
   self.engine.db.execute('INSERT INTO user_rates VALUES (?,?,?,?)',(self.user['id'],1,10000000,None))
   limited=json.loads(self.download(url).content)
   self.assertEqual([node['type'] for node in limited['proxies']],['wireguard'])
   self.assertNotIn('password',limited['proxies'][0])
   self.engine.db.execute('DELETE FROM user_rates')
  with patch.object(flclash,'relay_settings',return_value=None):
   self.assertEqual(issue(),url)
   self.assertEqual(json.loads(self.download(url).content),limited)
  self.assertEqual(self.engine.device_count(self.user['id']),1)
  self.assertEqual(self.calls.count('peer.enroll'),1)
  self.engine.db.execute('UPDATE users SET quota=0 WHERE id=?',(self.user['id'],))
  self.assertEqual(self.download(url).status_code,503)
  self.assertEqual(self.post(path,{'action':'revoke'}).status_code,200)
  self.assertEqual(self.download(url).status_code,404)
 def test_android_auto_ipv4_mtu_and_ua_scope(self):
  self.create();row=FlClashProfile.objects.get();path=f'/api/flclash/{row.pk}'
  url=self.post(path,{'action':'auto-link'}).json()['url']
  options={'server':'152.67.156.100','port':8443,'sni':'oracle-flclash-relay.invalid','fingerprint':'a'*64}
  with patch.object(flclash,'relay_settings',return_value=(options,bytes(range(32)))),patch.object(flclash,'ipv6_info',return_value=None):
   for ua,android in (('FlClash/v0.9.5 clash-verge Platform/android',True),
                      ('FlClash/v0.9.5 clash-verge Platform/windows',False),
                      ('FlClash/v0.8.96 clash-verge Platform/android',False),('Android',False)):
    response=Client().get(url,secure=True,headers={'User-Agent':ua})
    self.assertIn('User-Agent',response['Vary'])
    data=json.loads(response.content)
    hy,wg=data['proxies']
    self.assertEqual(wg['allowed-ips'],['0.0.0.0/0'])
    self.assertNotIn('ip-version',wg)
    self.assertEqual(wg.get('dialer-proxy'),'DIRECT' if 'v0.9.5' in ua else None)
    self.assertEqual(wg['mtu'],1200 if android else 1280)
    self.assertEqual(wg['private-key'],flclash.material(row)['private_key'])
    self.assertEqual(len(data['proxy-groups']),2 if android else 1)
    self.assertEqual('handshake-timeout' in hy,android)
   with patch.object(flclash,'relay_allowed',return_value=False):
    restricted=json.loads(Client().get(url,secure=True,headers={'User-Agent':'FlClash/v0.9.5 clash-verge Platform/android'}).content)
    self.assertEqual([p['type'] for p in restricted['proxies']],['wireguard'])
    self.assertEqual(restricted['rules'][-1],'MATCH,Proxy UDP')
    self.assertEqual(restricted['proxy-groups'],[])
  self.assertEqual(self.calls.count('peer.enroll'),1)
 def test_hysteria2_issues_an_independent_link_without_a_new_device(self):
  self.create();row=FlClashProfile.objects.get();original=self.link(row.pk)
  path=f'/api/flclash/{row.pk}'
  options={'server':'152.67.156.100','port':8443,'sni':'oracle-flclash-relay.invalid','fingerprint':'a'*64}
  signing_key=bytes(range(32))
  self.assertEqual(self.post(path,{'action':'hysteria2-link'}).status_code,409)
  with patch.object(flclash,'relay_settings',return_value=(options,signing_key)):
   self.assertTrue(self.client.get('/api/flclash',secure=True).json()['profiles'][0]['hysteria2_available'])
   relay_link=self.post(path,{'action':'hysteria2-link'}).json()['url']
   self.assertNotIn(original.split('/')[-2],relay_link)
   self.assertEqual(self.download(original+'?transport=hysteria2').status_code,404)
   self.assertEqual(self.download(relay_link.split('?')[0]).status_code,404)
   for agent in ('FlClash/v0.8.96 clash-verge Platform/windows', 'FlClash/v0.8.96 clash-verge Platform/android'):
    response=Client().get(relay_link,secure=True,headers={'User-Agent':agent})
    self.assertEqual(response.status_code,200)
    self.assertIn('Proxy-Hysteria2.yaml',response['Content-Disposition'])
    self.assertEqual(response['Subscription-Userinfo'],self.download(original)['Subscription-Userinfo'])
    profile=json.loads(response.content);node,=profile['proxies']
    self.assertEqual(node['type'],'hysteria2');self.assertEqual(node['port'],8443)
    self.assertEqual(node['fingerprint'],options['fingerprint'])
    self.assertEqual(node['password'],flclash.relay_password(row, signing_key))
    self.assertNotIn('private-key',node)
    self.assertEqual('up' in node, not agent.endswith('android'))
    self.assertEqual(node['down'], '62 Mbps')
    self.assertEqual(any('PROCESS-NAME,com.follow.clash' in rule for rule in profile['rules']),agent.endswith('android'))
   for platform in ('android','windows'):
    headers={'User-Agent':f'FlClash/v0.9.5 clash-verge Platform/{platform}'}
    def fetch(suffix):
     response=Client().get(relay_link+suffix,secure=True,headers=headers)
     self.assertEqual(response.status_code,200)
     return json.loads(response.content)
    fixed=fetch('&tuning=legacy')
    fast=fetch('&tuning=throughput')
    self.assertEqual(fast['proxies'][0]['down'],'72 Mbps')
    fast['proxies'][0]['down']='62 Mbps'
    self.assertEqual(fast,fixed)
    current=fetch('')
    adaptive=fetch('&tuning=adaptive')
    self.assertEqual(current['rules'],fixed['rules'])
    self.assertEqual(current['rules'],[f'DOMAIN,{flclash.settings.ADMIN_HOST},DIRECT','MATCH,Proxy UDP'])
    self.assertNotIn('tcp-concurrent',current)
    self.assertEqual(fixed['proxies'][0].pop('up'),'72 Mbps')
    self.assertEqual(fetch('&tuning=mobile'),fixed)
    self.assertEqual(current['proxies'][0].pop('up'),'59 Mbps')
    self.assertEqual(current['proxies'][0].pop('down'),'59 Mbps')
    self.assertEqual(fixed['proxies'][0].pop('down'),'62 Mbps')
    self.assertEqual(current,fixed)
    self.assertEqual(adaptive,current)
   self.assertEqual(self.engine.device_count(self.user['id']),1)
   self.engine.db.execute('INSERT INTO user_rates VALUES (?,?,?,?)',(self.user['id'],1,10000000,None))
   self.assertEqual(self.download(relay_link+'&tuning=throughput').status_code,503)
   self.assertEqual(self.download(relay_link+'&tuning=adaptive').status_code,503)
   self.assertEqual(self.download(relay_link).status_code,503)
   self.assertEqual(self.download(original).status_code,200)
   self.engine.db.execute('DELETE FROM user_rates')
   self.assertEqual(self.post(path,{'action':'revoke'}).status_code,200)
   self.assertEqual(self.download(relay_link).status_code,404)
 def test_two_native_devices_leave_only_one_configuration_without_pending_refusal(self):
  for key in (base64.b64encode(bytes([14])*32).decode(),base64.b64encode(bytes([15])*32).decode()):
   self.engine.dispatch({'operation':'peer.enroll','actor':'local:1','data':{'public_key':key,'user_id':self.user['id'],'name':'native','machine_name':'native','client_version':'0.3.0','confirm':True}})
  self.assertEqual(self.create().status_code,201)
  row=FlClashProfile.objects.get();self.assertEqual(row.name,'profile-user的第1个FlClash设备')
  self.assertEqual(self.create().json()['error'],'DEVICE_LIMIT_REACHED')
  self.assertEqual(FlClashProfile.objects.count(),1);self.assertEqual(self.engine.device_count(self.user['id']),3)
  self.assertEqual(self.download(self.link(row.pk)).status_code,200)
 def test_handshake_records_key_usage_without_inventing_hardware_identity(self):
  self.create();row=FlClashProfile.objects.get();state=self.engine.snapshot()
  peer=next(p for p in state['peers'] if p['public_key']==row.public_key)
  peer['handshake']=int(time.time())
  flclash.observe_usage(state);row.refresh_from_db();self.assertIsNotNone(row.last_used_at)
  self.assertTrue(peer['flclash_used'])
  peer['handshake']=0;flclash.observe_usage(state);row.refresh_from_db();self.assertIsNotNone(row.last_used_at)
  self.assertTrue(peer['flclash_used'])
 def test_disabled_quota_expiry_and_stale_control_never_download_config(self):
  self.create();row=FlClashProfile.objects.get();url=self.link(row.pk)
  self.engine.db.execute('UPDATE users SET quota=0 WHERE id=?',(self.user['id'],));self.engine.enforce()
  self.assertEqual(self.download(url).status_code,503);self.assertFalse(self.driver.allowed)
 def test_anonymous_csrf_bad_token_unconfirmed_and_invalid_account_refused(self):
  anonymous=Client();self.assertEqual(anonymous.get('/api/flclash',secure=True).status_code,401)
  self.assertEqual(anonymous.post('/api/flclash/create',{},secure=True).status_code,401)
  locked=Client(enforce_csrf_checks=True);self.assertEqual(locked.post('/api/flclash/create',{},secure=True).status_code,403)
  self.assertEqual(self.post('/api/flclash/create',{'user_id':'bad','name':'bad','confirm':True}).status_code,400)
  self.assertEqual(self.post('/api/flclash/create',{'user_id':self.user['id'],'name':'bad','confirm':False}).status_code,400)
  self.assertEqual(FlClashProfile.objects.count(),0)
  self.create();row=FlClashProfile.objects.get();url=self.link(row.pk);self.assertEqual(self.download(url.replace(url.split('/')[-2],'A'*43)).status_code,404)
  self.assertEqual(self.client.get('/api/flclash/'+str(row.pk),secure=True).status_code,405)
