"""Browser UI tests with local synthetic RPC/ledger. No production login or user fixtures."""
import importlib.util
import json
import base64
import re
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit, parse_qs
from playwright.sync_api import sync_playwright, expect
import django
from django.conf import settings
from django.template import Context, Engine

settings.configure(USE_I18N=False)
django.setup()

ENDPOINTS = [
 {'public_ipv4':'192.0.2.20','private_ipv4':'10.0.0.6'},
 {'public_ipv4':'198.51.100.20','private_ipv4':'10.0.0.246'},
 {'public_ipv4':'203.0.113.20','private_ipv4':'10.0.0.220'},
]
TEMPLATE = Engine()

ROOT=Path(__file__).resolve().parents[2]
SERVER=ROOT/'server/admin-oracle'
spec=importlib.util.spec_from_file_location('synthetic_policy',SERVER/'control/test_agent.py')
fixture=importlib.util.module_from_spec(spec);spec.loader.exec_module(fixture)


def main():
 with sync_playwright() as playwright:
  for name in ('chromium','firefox'):
   with tempfile.TemporaryDirectory() as temporary:
    driver=fixture.FakeDriver();engine=fixture.agent.Engine(Path(temporary)/'fixture.sqlite3',driver);engine.tick()
    browser=getattr(playwright,name).launch(headless=True);context=browser.new_context(timezone_id='Europe/London');page=context.new_page()
    profiles_fixture=[];long_labels=[False]
    accounts={};official_fixture=[None];pending_fixture=[[]];presence_fixture=[False];presence_at=[int(time.time())]
    engine.official_usage=lambda:official_fixture[0] or {'status':'NOT_QUERIED'}
    errors=[];page.on('pageerror',lambda error:errors.append(str(error)))
    def serve(route):
     path=urlsplit(route.request.url).path
     if path=='/':
      body=TEMPLATE.from_string((SERVER/'templates/dashboard.html').read_text()).render(Context({
       'csrf_token':'synthetic-browser-only-token','local_auth':True,
       'endpoint_catalog':{'primary':ENDPOINTS[0],'backup':ENDPOINTS[1],'revision':6},
       'endpoint_choices':ENDPOINTS,'endpoint_version':'baseline-selection',
      }))
      route.fulfill(status=200,content_type='text/html',body=body)
     elif path=='/login/':
      body=(SERVER/'templates/local_login.html').read_text().replace("{% static 'console/style.css' %}",'/style.css').replace('{% csrf_token %}','<input type="hidden" name="csrfmiddlewaretoken" value="synthetic-browser-only-token">')
      body=re.sub(r'{% load static %}|{% if error %}.*?{% endif %}','',body,flags=re.S)
      route.fulfill(status=200,content_type='text/html',body=body)
     elif path in ('/app.js','/usage.js','/style.css'):
      route.fulfill(status=200,content_type='text/javascript' if path.endswith('.js') else 'text/css',body=(SERVER/'static/console'/path[1:]).read_text())
     else:
      if path=='/api/control':
       if route.request.method=='POST':
        assert route.request.headers['x-csrftoken']=='synthetic-browser-only-token'
        value=route.request.post_data_json
        if value['operation']=='account.save':
         account=value['data']; policy={k:account[k] for k in ('id','name','quota_bytes','expires_at','enabled','device_limit')}
         policy.update({k:account[k] for k in ('download_bps','upload_bps','ingress_access','ingress_preferred') if k in account})
         data=engine.dispatch({'actor':'github:204281968','operation':'user.save','data':policy})
         accounts[data['saved_user_id']]=account['username']
        elif value['operation']=='account.delete':
         data=engine.dispatch({'actor':'github:204281968','operation':'user.delete','data':value['data']})
         accounts.pop(value['data']['user_id'],None)
        else:
         data=engine.dispatch({'actor':'github:204281968',**value})
         if value['operation']=='peer.delete':pending_fixture[0]=[p for p in pending_fixture[0] if p.get('public_key')!=value['data']['public_key']]
       else:data=engine.snapshot()
       for u in data['users']:
        u['username']=accounts.get(u['id']);u['is_admin_account']=u['username']=='owner-ci'
       data['administrator']={'username':'owner-local','device_account_username':'owner-ci'}
       data['ingress_endpoints']={'primary':'192.0.2.20','backup':'198.51.100.20'}
       if long_labels[0]:
        for u in data['users']:u['name']='远程工作站 · '+('Windows_Mixed_连续文字测试_'*3)
        for p in data['peers']:
         p['name']='设备归属核对 · '+('Windows_10_与_Windows_11_双栈设备-'*2)
       data['pending_devices']=pending_fixture[0]
       for p in data['peers']:
        if presence_fixture[0] and p['public_key']==fixture.KEY3:p['client_status']={'online':True,'reported_mode':'connected','transport':'wireguard-udp','last_seen_at':presence_at[0]}
       if official_fixture[0] is not None:data['official_usage']=official_fixture[0]
      elif path.startswith('/api/users/') and path.endswith('/usage'):
       data=engine.dispatch({'operation':'usage.history','actor':'github:204281968','data':{'user_id':path.split('/')[3],'window':parse_qs(urlsplit(route.request.url).query).get('window',['month'])[0]}})
      elif path=='/api/host-status':data={'sample':{'observed_at':int(time.time()),'cpu_count':4,'cpu_percent':25,'cpu_steal_percent':0,'io_wait_percent':0,'memory_percent':30,'memory_used_bytes':3000000000,'memory_total_bytes':10000000000,'load':[1,1,1],'disks':[{'used_percent':20,'used_bytes':20000000000,'total_bytes':100000000000,'available_bytes':80000000000,'inode_percent':3}],'network':{'interfaces':['ens3'],'rx_bytes_per_second':1250000,'tx_bytes_per_second':2500000,'packets_per_second':1000,'drops_delta':0,'errors_delta':0},'conntrack_count':40,'conntrack_max':10000,'tcp_established':12,'tcp_retransmit_percent':0,'alerts':[],'errors':[]},'age_seconds':1,'stale':False,'window':parse_qs(urlsplit(route.request.url).query).get('window',['hour'])[0],'bucket_seconds':60,'recorded_from':int(time.time())-3600,'history':[{'at':int(time.time())-60,'cpu':5,'memory':30,'disk':20,'load':1,'rx':1250000,'tx':2500000},{'at':int(time.time()),'cpu':25,'memory':30,'disk':20,'load':2,'rx':2000000,'tx':3000000}],'events':[]}
      elif path=='/api/admin/endpoint-apply':
       assert route.request.method=='POST' and route.request.headers['x-csrftoken']=='synthetic-browser-only-token'
       assert route.request.post_data_json=={'primary':'203.0.113.20','backup':'198.51.100.20','version':'baseline-selection'}
       data={'changed':True,'primary':ENDPOINTS[2],'backup':ENDPOINTS[1],'revision':7,'version':'applied-selection'}
      elif path=='/api/flclash':data={'profiles':profiles_fixture}
      elif path=='/api/flclash/create':
       assert route.request.headers['x-csrftoken']=='synthetic-browser-only-token'
       value=route.request.post_data_json;assert set(value)=={'user_id'}
       value['name']='ci-user01的第1个FlClash设备'
       key=base64.b64encode(bytes([9])*32).decode()
       engine.dispatch({'operation':'peer.enroll','actor':'github:204281968','data':{'public_key':key,'user_id':value['user_id'],'name':value['name'],'machine_name':value['name'],'client_version':'FlClash-UDP-v1','confirm':True}})
       profiles_fixture.append({'id':'synthetic-profile','user_id':value['user_id'],'name':value['name'],'status':'active','created_at':int(time.time()),'device_id':'fixture-only'})
       data={'profile':profiles_fixture[-1]}
      elif path=='/api/flclash/synthetic-profile':
       assert route.request.headers['x-csrftoken']=='synthetic-browser-only-token'
       action=route.request.post_data_json['action']
       if action=='auto-link':data={'url':'https://management-fixture.invalid/fixture-import/profile.yaml?transport=auto'}
       else:
        assert action=='revoke';engine.dispatch({'operation':'peer.delete','actor':'github:204281968','data':{'public_key':base64.b64encode(bytes([9])*32).decode()}})
        profiles_fixture.clear();data={'deleted':True}
      elif path=='/fixture-import/profile.yaml':
       assert parse_qs(urlsplit(route.request.url).query)=={'transport':['auto'],'file':[target]}
       route.fulfill(status=200,headers={'Content-Type':'application/yaml','Content-Disposition':'attachment; filename=Proxy-UDP.yaml'},body=json.dumps({'proxies':[{'type':'wireguard','port':443}],'rules':['MATCH,Proxy UDP']}));return
      elif path=='/api/port-monitor':
       now=int(time.time())
       data={'available':True,'rows':[
         {'port':443,'windows':{'result':'success','verified_at':now},'android':{'result':'failure','verified_at':now}},
         {'port':8443,'windows':None,'android':{'result':'error','verified_at':now}},
         {'port':51820,'windows':None,'android':{'result':'success','verified_at':now-4000,'stale':True}}]}
      elif path=='/api/status':data={'actor':'Synthetic CI administrator','snapshot':{'wg_service':'ACTIVE','wg_interface':'PRESENT','udp_listener':'LISTENING','observed_at':int(time.time())}}
      elif path=='/api/udp-diagnostics':data={'diagnostics':[{'id':'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa','username':'<b>diagnostic-user</b>','device_id':'aabbccddeeff','started_at':int(time.time()),'phase':'complete','report':{'schema':1,'physical_nic_observation':'not_collected','trials':[{'address':'152.67.156.100','port':443,'client':{'egress_verified':True}}]}}]}
      elif path=='/api/audit':data={'entries':[{'occurred_at':int(time.time())-i,'actor':'fixture','action':'test','resource':'fixture'} for i in range(20)],'activity':[{'username':'ci-user01','count':7}]}
      else:route.fulfill(status=404);return
      route.fulfill(status=200,content_type='application/json',body=json.dumps(data))
    page.route('**/*',serve)
    # Keep programmatic scrolling deterministic before clicking edit/delete actions.
    page.emulate_media(reduced_motion='reduce')
    try:
     # Optional panel failures must not prevent the first account/control snapshot.
     for route_path in ('status','audit','host-status*'):
      page.route('**/api/'+route_path,lambda route:route.fulfill(status=503,json={'error':'UNAVAILABLE'}),times=1)
     page.goto('https://management-fixture.invalid/',wait_until='networkidle')
     expect(page.locator('#user-rows')).to_contain_text('尚无用户')
     expect(page.locator('#observed')).to_have_text('服务状态读取失败')
     expect(page.locator('#audit-freshness')).to_contain_text('审计读取失败')
     expect(page.locator('#host-freshness')).to_have_text('读取失败')
     page.locator('#refresh').click()
     expect(page.locator('#service')).to_have_text('运行中')
     expect(page.locator('#audit-freshness')).to_have_text('最近 10 条')
     expect(page.locator('#host-cpu')).to_have_text('25.0%')
     print(f'SYNTHETIC_{name.upper()}_INDEPENDENT_CONTROL_AND_PANEL_RECOVERY=PASS',flush=True)
     rows=page.locator('#port-status-rows tr')
     expect(rows.nth(0).locator('td').nth(1)).to_have_text('正常')
     expect(rows.nth(0).locator('td').nth(2)).to_have_text('未通过')
     expect(rows.nth(1).locator('td').nth(2)).to_have_text('探测异常')
     expect(rows.nth(2).locator('td').nth(1)).to_have_text('待巡检')
     expect(rows.nth(2).locator('td').nth(2)).to_have_text('正常（过期）')
     expect(page.locator('#remaining')).to_have_text('未知')
     endpoints=page.locator('#endpoint-form')
     expect(endpoints.locator('[name=primary]')).to_have_value('192.0.2.20')
     expect(endpoints.locator('[name=backup]')).to_have_value('198.51.100.20')
     endpoints.locator('[name=primary]').select_option('203.0.113.20')
     endpoints.get_by_role('button',name='应用切换').click()
     expect(page.locator('#endpoint-current-primary')).to_have_text('203.0.113.20')
     expect(page.locator('#endpoint-current-backup')).to_have_text('198.51.100.20')
     expect(page.locator('#endpoint-revision')).to_have_text('7')
     expect(page.locator('#endpoint-apply-status')).to_contain_text('已切换')
     expect(endpoints).to_have_attribute('data-version','applied-selection')
     page.evaluate('scrollTo(0,0)')

     expect(page.locator('#udp-diag-details')).not_to_have_attribute('open','')
     page.locator('#udp-diag-details > summary').click()
     expect(page.locator('#udp-diag-rows')).to_contain_text('1 / 1 通过')
     assert page.locator('#udp-diag-rows b').count()==0
     page.locator('#udp-diag-rows').get_by_role('button',name='查看报告',exact=True).click()
     expect(page.locator('#udp-diag-dialog')).to_be_visible()
     diagnostic=json.loads(page.locator('#udp-diag-report').input_value())
     assert diagnostic['diagnostic_id']=='aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa' and 'username' not in diagnostic
     page.locator('#udp-diag-close').click();page.locator('#udp-diag-details > summary').click()
     print(f'SYNTHETIC_{name.upper()}_UDP_REPORT_EXPAND_DIALOG_AND_TEXT_ESCAPE=PASS',flush=True)
     page.on('dialog',lambda dialog:dialog.accept())
     expect(page.locator('#user-form')).not_to_be_visible()
     help_icon=page.locator('#users .help-icon').first
     help_icon.hover();expect(page.locator('#help-users')).to_be_visible()
     page.keyboard.press('Escape');expect(page.locator('#help-users')).not_to_be_visible()
     help_icon.focus();expect(page.locator('#help-users')).to_be_visible()
     page.keyboard.press('Escape');page.locator('#user-editor > summary').click()
     def save_user():
      # A Playwright click can return before the asynchronous POST. The
      # editor closes only after a successful save and render.
      page.get_by_role('button',name='保存用户',exact=True).click()
      expect(page.locator('#user-form')).not_to_be_visible()

     label='CI browser user <b>literal</b>'
     page.locator('#user-form [name=username]').fill('ci-user01');page.locator('#user-form [name=password]').fill('synthetic-password-only-123')
     page.locator('#user-form [name=name]').fill(label);page.locator('#user-form [name=quota]').fill('1')
     page.locator('#user-form [name=download_mbps]').fill('12.5');page.locator('#user-form [name=upload_mbps]').fill('3')
     save_user()
     row=page.locator('#user-rows tr').filter(has_text=label);expect(row).to_contain_text('可用')
     assert page.locator('#user-rows b').count()==0
     user=engine.snapshot()['users'][0]
     assert user['rate']=={'download_bps':12500000,'upload_bps':3000000}
     assert user['ingress']=={'access':'primary','preferred':'primary'}
     row.get_by_role('button',name='编辑',exact=True).click()
     page.locator('#user-form [name=ingress_access]').select_option('both')
     page.locator('#user-form [name=ingress_preferred]').select_option('backup')
     save_user()
     expect(row).to_contain_text('备用')
     assert engine.ingress_policy(user['id'])=={'access':'both','preferred':'backup'}
     row.get_by_role('button',name='编辑',exact=True).click()
     expect(page.locator('#user-form [name=ingress_preferred]')).to_have_value('backup')
     page.locator('#user-form [name=ingress_access]').select_option('primary')
     expect(page.locator('#user-form [name=ingress_preferred]')).to_have_value('primary')
     assert page.locator('#user-form [name=ingress_preferred] option[value=backup]').evaluate('(option)=>option.disabled')
     save_user()
     assert engine.ingress_policy(user['id'])=={'access':'primary','preferred':'primary'}
     print(f'SYNTHETIC_{name.upper()}_INGRESS_POLICY_DEFAULT_EDIT_PREFERENCE_AND_REVOKE_ROUNDTRIP=PASS',flush=True)
     expect(row).to_contain_text('最终到期：长期');expect(row).to_contain_text('12.5 Mbps')
     row.locator('.user-toggle').click()
     chart=page.locator('#usage-'+user['id']);expect(chart).to_be_visible()
     expect(chart.locator('progress')).to_be_visible()
     select=chart.get_by_label('流量统计范围');select.select_option('day')
     expect(chart.locator('svg rect')).to_have_count(24)
     expect(chart.locator('.history-note')).to_contain_text('未采集')
     select.select_option('week');expect(chart.locator('svg rect')).to_have_count(7)
     select.select_option('month');expect(chart.locator('svg rect')).to_have_count(1)
     control=select.element_handle()
     page.get_by_role('button',name='↻ 刷新',exact=True).click()
     assert control.evaluate('(node)=>node.isConnected'), 'Polling replaced the expanded chart controls'
     expect(row.locator('.user-toggle')).to_have_attribute('aria-expanded','true')
     expect(row).to_contain_text('ci-user01');expect(page.locator('#user-form [name=password]')).to_have_value('')
     assert page.locator('#account-form').count()==0
     assert 'synthetic-password-only-123' not in page.locator('body').inner_text()
     page.locator('#device-editor').evaluate('(el)=>el.open=true')
     page.locator('#peer-form [name=name]').fill('CI Windows PC');page.locator('#peer-form [name=user_id]').select_option(user['id'])
     page.locator('#peer-form [name=public_key]').fill(fixture.KEY1)
     page.get_by_role('button',name='保存设备',exact=True).click()
     expect(page.locator('#pending-device-rows tr').filter(has_text='CI Windows PC')).to_contain_text('ci-user01')
     engine.dispatch({'operation':'peer.enroll','actor':'system:client-api','data':{'public_key':fixture.KEY1,'user_id':user['id'],'name':'CI Windows PC','machine_name':'CI-FIRST','client_version':'0.3.0-rc18','confirm':True}})
     page.get_by_role('button',name='↻ 刷新',exact=True).click()
     expect(page.locator('#peer-rows tr').filter(has_text='CI Windows PC').locator('xpath=preceding-sibling::tr[contains(@class,"device-group")][1]')).to_contain_text(label)
     assert driver.allowed=={'10.250.0.2'}
     assert engine.snapshot()['users'][0]['quota']==1_000_000_000
     engine.dispatch({'operation':'user.save','actor':'github:204281968','data':{'id':user['id'],'name':label,'quota_bytes':1073741824,'expires_at':None,'enabled':True,'device_limit':3}})
     page.get_by_role('button',name='↻ 刷新',exact=True).click()
     row.get_by_role('button',name='编辑',exact=True).click()
     expect(page.locator('#user-form [name=quota]')).to_have_value('1.073741824')
     save_user()
     assert engine.snapshot()['users'][0]['quota']==1073741824
     page.locator('#peer-form [name=name]').fill('CI New Windows PC');page.locator('#peer-form [name=public_key]').fill(fixture.KEY3)
     page.get_by_role('button',name='保存设备',exact=True).click()
     expect(page.locator('#pending-device-rows tr').filter(has_text='CI New Windows PC')).to_contain_text('无客户端确认记录')
     engine.dispatch({'operation':'peer.enroll','actor':'system:client-api','data':{'public_key':fixture.KEY3,'user_id':user['id'],'name':'CI New Windows PC','machine_name':'CI-DESKTOP','client_version':'0.3.0-rc18','confirm':True}})
     pending_fixture[0]=[{'public_key':base64.b64encode(bytes([5])*32).decode(),'id':'a'*12,'name':'CI pending <b>literal</b>','user_id':user['id'],'created_at':int(time.time()),'last_seen_at':presence_at[0]}];presence_fixture[0]=True
     page.get_by_role('button',name='↻ 刷新',exact=True).click()
     confirmed=page.locator('#peer-rows tr').filter(has_text='CI New Windows PC')
     expect(confirmed).to_contain_text('用户已确认');expect(confirmed).to_contain_text('CI-DESKTOP');expect(confirmed).to_contain_text('自报已连接')
     # Polling retains unchanged action nodes and keyboard focus on changed rows.
     manage=confirmed.get_by_role('button',name='管理',exact=True);manage.focus();control=manage.element_handle()
     page.evaluate('refresh()');page.wait_for_timeout(200)
     assert control.evaluate('(node)=>node.isConnected'), 'Polling replaced unchanged device actions'
     expect(manage).to_be_focused()
     driver.value['peers'][fixture.KEY3]['tx']+=1;engine.tick()
     page.evaluate('refresh()');page.wait_for_timeout(200)
     expect(confirmed.get_by_role('button',name='管理',exact=True)).to_be_focused()
     expect(page.locator('#pending-device-rows')).to_contain_text('CI pending <b>literal</b>')
     assert page.locator('#pending-device-rows b').count()==0
     expect(page.locator('#host-cpu')).to_have_text('25.0%')
     expect(page.locator('#host-trends figure')).to_have_count(6)
     expect(page.locator('#host-trends figure').first.locator('svg text')).to_have_count(7)
     for window in ('day','week','month','hour'):
      page.locator('#host-window').select_option(window)
      expect(page.locator('#host-trends figure')).to_have_count(6)
     expect(page.locator('#host-speed')).to_have_text('10.00 / 20.00 Mbps')
     assert engine.device_count(user['id'])==2
     page.locator('#flclash-user').select_option(user['id']);page.get_by_role('button',name='生成配置',exact=True).click()
     profile_row=page.locator('#flclash-rows tr').filter(has_text='ci-user01的第1个FlClash设备');expect(profile_row).to_contain_text('可导入')
     assert engine.device_count(user['id'])==3
     expect(page.get_by_role('button',name='生成配置',exact=True)).to_be_disabled()
     for target in ('windows-095','android-095','generic'):
      page.locator('#flclash-target').select_option(target)
      with page.expect_download() as delivery:profile_row.get_by_role('button',name='下载配置',exact=True).click()
      assert delivery.value.suggested_filename==f'Proxy-Auto-{target}.yaml'
     config=json.loads(Path(delivery.value.path()).read_text());assert config['proxies'][0]['type']=='wireguard' and config['rules']==['MATCH,Proxy UDP']
     expect(profile_row.get_by_role('button',name=re.compile('Hysteria2'))).to_have_count(0)
     profiles_fixture[0]['hysteria2_available']=True
     page.evaluate("Object.defineProperty(navigator,'clipboard',{value:{writeText:async text=>{window.copied=text}}})")
     page.evaluate('refreshFlClash()')
     expect(profile_row).to_contain_text('自动切换')
     expect(profile_row.get_by_role('button',name=re.compile('订阅'))).to_have_count(1)
     profile_row.get_by_role('button',name='复制订阅链接',exact=True).click()
     page.wait_for_function('url => window.copied === url',arg='https://management-fixture.invalid/fixture-import/profile.yaml?transport=auto')
     assert engine.device_count(user['id'])==3
     profile_row.get_by_role('button',name='撤销',exact=True).click();expect(profile_row).to_have_count(0)
     assert engine.device_count(user['id'])==2
     print(f'SYNTHETIC_{name.upper()}_FLCLASH_CONFIRMED_DEVICE_CREATE_DOWNLOAD_REVOKE=PASS',flush=True)
     confirmed.get_by_role('button',name='管理',exact=True).click()
     expect(page.locator('#device-profile')).to_be_visible()
     expect(page.locator('#device-profile')).to_contain_text('设备识别码')
     expect(page.locator('#device-profile')).to_contain_text('192.0.2.20')
     expect(page.locator('#device-profile')).not_to_contain_text('152.67.156.100')
     pending=page.locator('#pending-device-rows tr').filter(has_text='CI pending <b>literal</b>')
     pending.get_by_role('button',name='删除设备',exact=True).click()
     expect(page.locator('#pending-device-rows')).not_to_contain_text('CI pending <b>literal</b>')
     assert not pending_fixture[0]
     driver.value['peers'][fixture.KEY3]['tx']+=8
     confirmed.get_by_role('button',name='删除设备',exact=True).click()
     expect(page.locator('#peer-rows')).not_to_contain_text('CI New Windows PC')
     assert fixture.KEY3 not in driver.value['peers'] and engine.device_count(user['id'])==1
     assert engine.used('user',user['id'])['tx']==9
     print(f'SYNTHETIC_{name.upper()}_DIRECT_DEVICE_AND_PENDING_DELETE_RETAIN_USAGE_AND_RELEASE_SLOT=PASS',flush=True)
     print(f'SYNTHETIC_{name.upper()}_PENDING_CONFIRMED_DEVICE_PRESENCE_AND_TEXT_ESCAPE=PASS',flush=True)
     row.get_by_role('button',name='编辑',exact=True).click();page.locator('#user-form [name=enabled]').uncheck()
     save_user();expect(row).to_contain_text('已禁用');assert not driver.allowed
     row.get_by_role('button',name='编辑',exact=True).click();page.locator('#user-form [name=enabled]').check()
     save_user();expect(row).to_contain_text('可用')
     row.get_by_role('button',name='编辑',exact=True).click();page.locator('#user-form [name=expires]').fill('2020-01-01T00:00')
     save_user();expect(row).to_contain_text('已到期');assert not driver.allowed
     page.locator('#budget-editor > summary').click()
     page.locator('#budget-form [name=source]').select_option('manual')
     page.locator('#budget-form [name=prior]').fill('10');page.locator('#budget-form [name=confirm]').check();page.locator('#budget-form [name=guard]').check()
     page.get_by_role('button',name='保存出站保护策略',exact=True).click()
     expect(page.locator('#balance-basis')).to_have_text('手工核对基线 + 本机增量估算')
     assert engine.budget_state()['estimated_used_bytes']==10_000_000_000
     row.get_by_role('button',name='编辑',exact=True).click()
     page.get_by_role('button',name='删除用户',exact=True).click();expect(page.locator('#user-rows')).to_contain_text('尚无用户')
     assert not engine.snapshot()['users'] and not driver.allowed
     assert all(p['revoked'] for p in engine.snapshot()['peers'] if p['managed'])
     official_fixture[0]={'status':'INSTANCE_PRINCIPAL_READY','free_tier_status':'VERIFIED_USAGE_AND_PRICE_TIER','free_tier_limit_gb':10240,'free_tier_used_gb':1.25,'free_tier_remaining_gb':10238.75,'period':engine.snapshot()['period'],'checked_at':int(time.time()),'billing_through':int(time.time())-86400,'free_tier_policy_checked':'2026-10-23'}
     page.get_by_role('button',name='↻ 刷新',exact=True).click()
     expect(page.locator('#official-remaining')).to_have_text('10,238.75 GB')
     expect(page.locator('#remaining')).to_have_text('10,238.75 GB')
     assert page.locator('#official-progress').evaluate('(el)=>el.max===10240 && el.value===1.25')
     page.locator('#budget-form [name=source]').select_option('official')
     page.locator('#budget-form [name=confirm]').check()
     page.get_by_role('button',name='保存出站保护策略',exact=True).click()
     expect(page.locator('#budget-form [name=source]')).to_have_value('keep')
     assert engine.budget_state()['estimated_used_bytes']>=int(1.25*2**30)
     expect(page.locator('#available')).to_have_count(0)
     official_fixture[0]['free_tier_status']='PAGINATED_INCOMPLETE'
     page.get_by_role('button',name='↻ 刷新',exact=True).click()
     expect(page.locator('#official-remaining')).to_have_text('未知')
     expect(page.locator('#audit-rows tr')).to_have_count(10)
     expect(page.locator('#activity-chart')).to_contain_text('7 次')
     assert 'UTC+8' in page.locator('#official-usage').text_content()
     assert 'GMT+1' not in page.locator('#official-usage').text_content()
     owner=engine.dispatch({'operation':'user.save','actor':'github:204281968','data':{'id':None,'name':'Z owner','quota_bytes':None,'expires_at':None,'enabled':True,'device_limit':3}})['saved_user_id']
     ordinary=engine.dispatch({'operation':'user.save','actor':'github:204281968','data':{'id':None,'name':'A ordinary','quota_bytes':None,'expires_at':None,'enabled':True,'device_limit':3}})['saved_user_id']
     accounts[owner]='owner-ci';accounts[ordinary]='aaa-ordinary'
     pending_fixture[0]=[{'public_key':base64.b64encode(bytes([6])*32).decode(),'id':'b'*12,'name':'Owner pending','user_id':owner,'created_at':int(time.time()),'last_seen_at':None},{'public_key':base64.b64encode(bytes([7])*32).decode(),'id':'c'*12,'name':'Unknown <b>literal</b>','user_id':ordinary,'created_at':int(time.time()),'last_seen_at':None}]
     page.get_by_role('button',name='↻ 刷新',exact=True).click()
     expect(page.locator('#peer-rows .device-group').first).to_contain_text('管理员 · owner-ci')
     expect(page.locator('#peer-rows')).to_contain_text('Owner pending')
     expect(page.locator('#pending-device-rows')).not_to_contain_text('Owner pending')
     expect(page.locator('#pending-device-rows')).to_contain_text('Unknown <b>literal</b>')
     assert page.locator('#pending-device-rows b').count()==0
     print(f'SYNTHETIC_{name.upper()}_ADMIN_FIRST_GROUPED_DEVICES_PENDING_REVIEW_DECIMAL_GB_FIXED_SHANGHAI_TIME=PASS',flush=True)
     page.locator('#user-rows tr').filter(has_text='Z owner').locator('.user-toggle').click()
     expect(page.locator('#usage-'+owner+' progress')).not_to_be_visible()
     page.set_viewport_size({'width':390,'height':844})
     assert page.evaluate('document.documentElement.scrollWidth <= innerWidth'), 'Mobile layout overflows the page'
     assert page.locator('#devices thead th').count()==6
     expect(page.locator('nav a.active')).to_have_count(1)
     mobile_help=page.locator('#users .help-icon').first;mobile_help.click()
     expect(page.locator('#help-users')).to_be_visible()
     expect(mobile_help).to_have_attribute('aria-expanded','true')
     page.locator('#help-users').evaluate('(node)=>node.scrollTop=16')
     expect(page.locator('#help-users')).to_be_visible()
     expect(mobile_help).to_have_attribute('aria-expanded','true')
     bounds=page.locator('#help-users').bounding_box();assert bounds['x']>=0 and bounds['x']+bounds['width']<=390
     print(f'SYNTHETIC_{name.upper()}_HOVER_FOCUS_CLICK_ESCAPE_MOBILE_HELP_AND_PERSISTENT_DAY_WEEK_MONTH_CHART=PASS',flush=True)
     # Overview keeps counts visible while connection rows are progressively disclosed.
     page.locator('nav a[href="#overview"]').click()
     expect(page.locator('#help-users')).not_to_be_visible()
     expect(mobile_help).to_have_attribute('aria-expanded','false')
     expect(page.locator('#overview #connections')).to_be_visible()
     expect(page.locator('nav a[href="#connections"]')).to_have_count(0)
     expect(page.locator('#connection-details')).not_to_have_attribute('open','')
     expect(page.locator('#connection-rows')).not_to_be_visible()
     for metric in ('connected-users','connected-devices','registered-devices'):
      expect(page.locator('#'+metric)).to_be_visible()
     disclosure=page.locator('#connection-details>summary')
     disclosure.focus();page.keyboard.press('Enter')
     expect(page.locator('#connection-rows')).to_be_visible()
     page.locator('#refresh').click()
     expect(page.locator('#connection-details')).to_have_attribute('open','')
     disclosure.focus();page.keyboard.press('Enter')
     expect(page.locator('#connection-rows')).not_to_be_visible()
     links=page.locator('nav a')
     assert all(not re.match(r'^[◈◉▤◇⇄⌁⚙≡]',text.strip()) for text in links.all_text_contents())
     assert page.evaluate("getComputedStyle(document.body).backgroundColor")=='rgb(245, 245, 247)'
     assert page.evaluate("getComputedStyle(document.documentElement).colorScheme")=='light'
     for link in links.all():
      assert link.evaluate("e=>getComputedStyle(e,'::before').content") in ('none','normal')
     print(f'SYNTHETIC_{name.upper()}_OVERVIEW_COUNTS_COLLAPSED_CONNECTIONS_KEYBOARD_REFRESH_AND_NEUTRAL_WORKSPACE=PASS',flush=True)
     # Review artifacts use synthetic identities/ledger only, never production data.
     screenshots=ROOT/'dist/admin-ui-review';screenshots.mkdir(parents=True,exist_ok=True)
     official_fixture[0]['free_tier_status']='VERIFIED_USAGE_AND_PRICE_TIER'
     page.keyboard.press('Escape');page.evaluate('refresh()');page.wait_for_timeout(200);page.emulate_media(reduced_motion='reduce');page.mouse.move(0,0);page.evaluate('document.activeElement.blur()')
     for width in (1440,900,390):
      page.set_viewport_size({'width':width,'height':1000 if width>700 else 844})
      page.evaluate('scrollTo(0,0)');page.wait_for_timeout(150)
      assert page.evaluate('document.documentElement.scrollWidth <= innerWidth'), f'Dashboard page overflow at {width}px'
      page.screenshot(path=str(screenshots/f'{name}-{width}-overview.png'))
      if width==1440:
       figures=page.locator('#host-trends figure')
       expect(figures).to_have_count(6)
       boxes=[node.bounding_box() for node in figures.all()]
       assert len({round(box['y']) for box in boxes})==2, 'Six host charts must use two rows'
       assert len({round(box['x']) for box in boxes})==3, 'Six host charts must use three columns'
       page.locator('#host-trends').screenshot(path=str(screenshots/f'{name}-{width}-host-charts.png'))
      page.locator('#connection-details>summary').click()
      expect(page.locator('#connection-rows')).to_be_visible()
      assert page.evaluate('document.documentElement.scrollWidth <= innerWidth'), f'Expanded overview overflow at {width}px'
      page.locator('#connections').screenshot(path=str(screenshots/f'{name}-{width}-connections-expanded.png'))
      page.locator('#connection-details>summary').click()
      page.locator('#devices').evaluate('(node)=>scrollTo(0,node.getBoundingClientRect().top+scrollY-24)');page.wait_for_timeout(100)
      page.screenshot(path=str(screenshots/f'{name}-{width}-devices.png'))
     # HIG readability: enlarge text without hiding controls or changing functionality.
     long_labels[0]=True;page.evaluate('refresh()')
     expect(page.locator('#user-rows')).to_contain_text('Windows_Mixed_连续文字测试_')
     page.locator('#user-editor').evaluate('(node)=>node.open=true')
     page.locator('#device-editor').evaluate('(node)=>node.open=true')
     for width in (1440,900,390):
      page.set_viewport_size({'width':width,'height':1000 if width>700 else 844})
      page.evaluate("document.documentElement.style.fontSize='200%'")
      assert page.evaluate('document.documentElement.scrollWidth <= innerWidth'), f'Enlarged dashboard page overflow at {width}px'
      clipped=page.evaluate('''()=>[...document.querySelectorAll('.metrics strong,.heading h1,.panel-heading h2,.form-actions button,#refresh,.host-trends figcaption')].filter(e=>e.getClientRects().length && e.clientWidth>0 && e.scrollWidth>e.clientWidth+2).map(e=>e.id || e.tagName)''')
      assert not clipped, f'Enlarged key content was cropped at {width}px: {clipped}'
      icon=page.locator('#users .help-icon').first;icon.click()
      expect(page.locator('#help-users')).to_be_visible()
      bounds=page.locator('#help-users').bounding_box()
      assert bounds['x']>=0 and bounds['x']+bounds['width']<=width and bounds['y']>=0 and bounds['y']+bounds['height']<=page.viewport_size['height'], 'Enlarged help must stay in the viewport'
      page.keyboard.press('Escape')
      if width==900:
       page.locator('#users').evaluate('(node)=>scrollTo(0,node.getBoundingClientRect().top+scrollY-24)')
       page.screenshot(path=str(screenshots/f'{name}-{width}-text-200.png'))
     page.locator('#udp-diag-details').evaluate('(node)=>node.open=true')
     expect(page.locator('#udp-diag-rows')).to_contain_text('1 / 1 通过')
     page.locator('#udp-diag-rows').get_by_role('button',name='查看报告',exact=True).click()
     bounds=page.locator('#udp-diag-dialog').bounding_box()
     assert bounds['x']>=0 and bounds['x']+bounds['width']<=390 and bounds['height']<=844, 'Enlarged report dialog must stay in viewport'
     page.keyboard.press('Escape');expect(page.locator('#udp-diag-dialog')).not_to_be_visible()
     page.evaluate("feedback('这是一条需要阅读后关闭的错误提示。',true)")
     page.get_by_role('button',name='关闭提示',exact=True).click();expect(page.locator('#feedback')).not_to_be_visible()
     print(f'SYNTHETIC_{name.upper()}_TEXT_200_LONG_LABELS_UNCROPPED_KEY_CONTENT_BOUNDED_HELP_DIALOG_AND_DISMISS_FEEDBACK=PASS',flush=True)
     page.goto('https://management-fixture.invalid/login/',wait_until='networkidle')
     for width in (1440,900,390):
      page.set_viewport_size({'width':width,'height':1000 if width>700 else 844})
      assert page.evaluate('document.documentElement.scrollWidth <= innerWidth'), f'Login page overflow at {width}px'
      username=page.locator('[name=username]').bounding_box();password=page.locator('[name=password]').bounding_box()
      assert abs(username['x']-password['x'])<=1 and username['width']>=min(250,width-110), 'Login inputs must share a usable single column'
      page.screenshot(path=str(screenshots/f'{name}-{width}-login.png'))
     print(f'SYNTHETIC_{name.upper()}_RESPONSIVE_1440_900_390_LAYOUT_SCREENSHOTS_AND_SINGLE_COLUMN_LOGIN=PASS',flush=True)
     assert not errors, 'Synthetic management UI raised JavaScript errors'
     print(f'SYNTHETIC_{name.upper()}_UI_USER_PEER_QUOTA_EXPIRY_BUDGET_CSRF_HEADER_AND_TEXT_ESCAPE=PASS',flush=True)
    finally:context.close();browser.close();engine.db.close()


if __name__=='__main__':main()
