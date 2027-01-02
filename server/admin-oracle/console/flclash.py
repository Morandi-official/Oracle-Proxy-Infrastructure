"""Administrator-issued, independently revocable FlClash profiles."""
import base64
import hashlib
import hmac
import ipaddress
import json
import re
import secrets
import stat
import uuid
from pathlib import Path
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from django.conf import settings
from django.db import DatabaseError
from django.http import HttpResponse, JsonResponse
from django.utils import timezone
from django.utils.cache import patch_vary_headers
from django.views.decorators.http import require_GET, require_POST
from . import client_api, control, endpoint_config
from .flclash_hysteria2 import render_hysteria2, with_relay_fallback
from .models import Audit, ClientAccount, FlClashProfile
from .transports import transport_address, ipv6_info

ANDROID_0896_USER_AGENT = ('flclash/v0.8.96', 'clash-verge', 'platform/android')
STABLE_USER_AGENTS = {
    ('flclash/v0.9.5', 'clash-verge', 'platform/android'): 'android',
    ('flclash/v0.9.5', 'clash-verge', 'platform/windows'): 'windows',
}
RELAY_DIR = Path('/etc/oracle-flclash')


def cipher():
    # Domain separation; existing SECRET_KEY backup/rotation policy also protects
    # profiles. Neither private key nor bearer URL is kept in the policy ledger.
    key=hashlib.sha256(('proxy/flclash/profile/v1\0'+settings.SECRET_KEY).encode()).digest()
    return Fernet(base64.urlsafe_b64encode(key))


def summary(row):
    return {'id':str(row.pk),'user_id':str(row.account_id),'name':row.name,
            'device_id':client_api.fingerprint(row.public_key),'status':row.phase,
            'created_at':int(row.created_at.timestamp()),'last_used_at':int(row.last_used_at.timestamp()) if row.last_used_at else None}


def purge_revoked(state):
    """Erase profile material only after an authoritative revocation/deletion."""
    revoked=set(state.get('deleted_public_keys',[]))|{p['public_key'] for p in state.get('peers',[]) if p.get('revoked')}
    FlClashProfile.objects.filter(phase='revoked').delete()
    if revoked:FlClashProfile.objects.filter(public_key__in=revoked).delete()


def observe_usage(state):
    """A handshake proves key use, never physical-device identity."""
    from datetime import datetime, timezone as utc
    purge_revoked(state)
    now=timezone.now().timestamp()
    peers={p['public_key']:p for p in state.get('peers',[])}
    rows=FlClashProfile.objects.exclude(phase='revoked').only('public_key','account_id','last_used_at')
    for row in rows:
        peer=peers.get(row.public_key)
        if not peer or peer.get('user_id')!=str(row.account_id):continue
        handshake=peer.get('handshake')
        if type(handshake) is int and 0<handshake<=now+5 and (not row.last_used_at or handshake>row.last_used_at.timestamp()):
            row.last_used_at=datetime.fromtimestamp(handshake,utc.utc);row.save(update_fields=['last_used_at'])
        peer['client_kind']='flclash'
        peer['flclash_used']=bool(row.last_used_at)
        peer['flclash_last_used_at']=int(row.last_used_at.timestamp()) if row.last_used_at else None


def available_user(state,user_id):
    if not control.policy_fresh(state, timezone.now().timestamp()):
        raise ValueError('CONTROL_SERVICE_UNAVAILABLE')
    user=next((u for u in state['users'] if u['id']==str(user_id)),None)
    if not user or user['status']!='active':raise ValueError('ACCOUNT_UNAVAILABLE')
    if state['budget']['guard_blocked']:raise ValueError('SERVER_BUDGET_BLOCKED')
    if user['device_count']>=user['device_limit']:raise ValueError('DEVICE_LIMIT_REACHED')
    return user


def active_state(row, actor):
    state=control.call('state',actor,{})
    peer=next((p for p in state['peers'] if p['public_key']==row.public_key and p['user_id']==str(row.account_id)),None)
    user=next((u for u in state['users'] if u['id']==str(row.account_id)),None)
    if (row.phase!='active' or not peer or not peer.get('present') or peer.get('revoked') or not user or
        user['status']!='active' or not control.policy_fresh(state, timezone.now().timestamp()) or
        state['budget']['guard_blocked']):raise ValueError('PROFILE_UNAVAILABLE')
    return state,peer,user


def material(row):
    try:return json.loads(cipher().decrypt(row.encrypted_material.encode()))
    except (InvalidToken,ValueError,UnicodeError):raise ValueError('PROFILE_KEY_UNAVAILABLE') from None


def relay_settings():
    """Read only the metadata published by the separate relay installer."""
    try:
        files = [RELAY_DIR / 'profile.json', RELAY_DIR / 'issuer.key']
        for path, limit in zip(files, (1024, 32)):
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022 or info.st_size > limit:
                return None
        spec = json.loads(files[0].read_bytes())
        key = files[1].read_bytes()
        if (set(spec) != {'server', 'port', 'sni', 'fingerprint'} or len(key) != 32
                or spec['server'] != transport_address() or spec['port'] != 8443
                or spec['sni'] != 'oracle-flclash-relay.invalid'
                or not re.fullmatch(r'[a-f0-9]{64}', spec['fingerprint'])):
            return None
        return spec, key
    except (OSError, ValueError, TypeError):
        return None


def relay_allowed(peer, user):
    return bool(peer and peer.get('present') and user
                and user.get('ingress', {}).get('access', 'primary') in ('primary', 'both')
                and not any(user.get('rate', {}).values()))


def transport_secret(key, purpose, value):
    digest = hmac.digest(key, purpose + b'\0' + value.encode('ascii'), 'sha256')
    return base64.urlsafe_b64encode(digest).decode('ascii').rstrip('=')


def automatic_token(row):
    # The combined subscription is an independent capability. Neither old
    # bearer may be upgraded by changing its URL, even when the relay is down.
    return transport_secret(settings.SECRET_KEY.encode(), b'flclash-auto-link/v1',
                            str(row.pk) + ':' + row.token_hash)


def relay_link_token(row, key):
    return transport_secret(key, b'flclash-hysteria2-link/v1', str(row.pk) + ':' + row.token_hash)


def relay_password(row, key):
    public = base64.b64decode(row.public_key, validate=True)
    if len(public) != 32:
        raise ValueError('PROFILE_KEY_UNAVAILABLE')
    identity = base64.urlsafe_b64encode(public).decode('ascii').rstrip('=')
    return identity + '.' + transport_secret(key, b'flclash-hysteria2/v1', identity)


def configuration(row,state,peer,private_key,*,android_0896=False,cn_direct=False,alternate_udp=False,
                  tune_wireguard=False):
    v4=next(str(ipaddress.ip_interface(a).ip) for a in peer['allowed_ips'] if ipaddress.ip_interface(a).version==4)
    v6info=ipv6_info()
    v6=next((str(ipaddress.ip_interface(a).ip) for a in peer['allowed_ips'] if ipaddress.ip_interface(a).version==6 and v6info and ipaddress.ip_interface(a).ip in ipaddress.ip_network(v6info['prefix'])),None)
    tunnel_dns = ['https://1.1.1.1/dns-query', 'https://dns.google/dns-query']
    # Dial the kernel's real UDP listener. 443 and 8443 only reach it through the
    # native-udp iptables REDIRECT rules, which some client networks drop; the
    # listen port is the one path that does not depend on that translation.
    listen_port=int(state.get('listen_port') or 51820)
    node={'name':'Proxy UDP','type':'wireguard','server':transport_address(),'port':listen_port,
          'ip':v4,'private-key':private_key,'public-key':state['server_public_key'],
          'udp':True,'mtu':1280,'persistent-keepalive':25,'remote-dns-resolve':True,
          'dns':tunnel_dns,'allowed-ips':['0.0.0.0/0']+(['::/0'] if v6 else [])}
    if v6:node['ipv6']=v6
    if tune_wireguard:
        # The v0.9.5 core's userspace TCP sender defaults to CUBIC. BBR
        # paces uploads across the tunnel without setting a fixed line rate.
        node['ip-stack'] = {'mode': 'mips', 'congestion-controller': 'bbr'}
        # Track only the encrypted socket to the fixed server. FlClash's
        # close-all step can then retire a stale binding on network change.
        node['dialer-proxy'] = 'DIRECT'
        # An IPv6 TCP handshake can win the race even if data then stalls.
        # Prefer IPv4 destinations inside the tunnel without removing IPv6.
        if v6:
            node['ip-version'] = 'ipv4-prefer'
    catalog=endpoint_config.read();keys=state.get('endpoint_public_keys',{})
    if catalog and catalog['backup']['public_ipv4'] is not None and keys.get('backup'):
        user=next(u for u in state['users'] if u['id']==str(row.account_id))
        preferred=user.get('ingress',{}).get('preferred','primary')
        roles=[preferred,'backup' if preferred=='primary' else 'primary']
        nodes=[]
        for role in roles:
            item=dict(node);item['name']='主 IP UDP' if role=='primary' else '备用 IP UDP'
            item['server']=catalog[role]['public_ipv4'];item['public-key']=keys[role] if role in keys else state['server_public_key']
            nodes.append(item)
        # Both stable nodes are provisioned once. Kernel peer allowlists decide
        # access, so permission changes need no regenerated key, URL or file.
        # Fallback is UDP-only: all probes and requests use WireGuard nodes.
        group={'name':'Proxy UDP','type':'fallback','proxies':[n['name'] for n in nodes],
               'url':'https://1.1.1.1/cdn-cgi/trace','interval':30,'lazy':False,'timeout':5000}
        if tune_wireguard:
            # Trigger an early health check on clustered dial failures, without
            # increasing the regular probe frequency or changing ingress order.
            group['max-failed-times'] = 2
    else:
        # An explicitly selected alternate port still uses one WireGuard
        # outbound. Concurrent outbounds with the same peer key can roam.
        if alternate_udp and listen_port == 51820:
            node['port'] = 8443
        nodes = [node]
        group = None
    rules = []
    if android_0896:
        # Android can capture sockets opened before the VPN starts. Relay only
        # FlClash's recaptured outer UDP packets via a socket opened after TUN.
        for item in nodes:
            endpoint = ipaddress.IPv4Address(item['server'])
            rules.append(
                f'AND,((IN-TYPE,TUN),(NETWORK,UDP),(IP-CIDR,{endpoint}/32,no-resolve),'
                f'(DST-PORT,{item["port"]}),(PROCESS-NAME,com.follow.clash)),DIRECT'
            )
    dns = {'enable':True,'ipv6':bool(v6),'enhanced-mode':'fake-ip',
           'respect-rules':True,'nameserver':tunnel_dns,'proxy-server-nameserver':tunnel_dns}
    if cn_direct:
        # Restrict this opt-in to the named services and their asset domains.
        # Using suffixes avoids requiring a GeoIP/GeoSite download at startup.
        domains = (
            'baidu.com', 'bdimg.com', 'bdstatic.com',
            'bilibili.com', 'bilivideo.com', 'hdslb.com',
            'taobao.com', 'tmall.com', 'alicdn.com', 'tbcdn.cn',
            'weixin.qq.com', 'weixinbridge.com', 'qpic.cn', 'qlogo.cn',
        )
        rules.extend(f'DOMAIN-SUFFIX,{domain},DIRECT' for domain in domains)
        local_dns = ['udp://223.5.5.5#DIRECT', 'udp://119.29.29.29#DIRECT']
        dns['nameserver-policy'] = {f'+.{domain}':local_dns for domain in domains}
    rules.append('MATCH,Proxy UDP')
    # JSON is a strict YAML subset accepted by Mihomo and FlClash.
    # A numeric WireGuard endpoint avoids a bootstrap DNS lookup. FlClash owns
    # enabling its OS TUN / kill switch.
    profile = {'mixed-port':7890,'allow-lan':False,'bind-address':'127.0.0.1',
            'tun':{'enable':True,'stack':'mixed','auto-route':True,'strict-route':True,'auto-detect-interface':True,'dns-hijack':['any:53','tcp://any:53']},
            'mode':'rule','log-level':'warning','ipv6':bool(v6),
            # Bootstrap the named DoH endpoint without system DNS; TLS still
            # verifies dns.google against its certificate.
            'hosts':{'dns.google':['8.8.8.8','8.8.4.4']},
            'dns':dns,
            'proxies':nodes,'proxy-groups':[group] if group else [], 'rules':rules}
    if tune_wireguard:
        # Race destination addresses inside one tunnel, never separate
        # WireGuard outbounds sharing a peer key.
        profile['tcp-concurrent'] = True
    return profile


@require_GET
def profiles(request):
    from .views import deny
    rejected=deny(request)
    if rejected is not None:return rejected
    try:
        state=control.call('state','system:health',{});observe_usage(state)
        rows=[]
        relay_ready = relay_settings() is not None
        fresh = control.policy_fresh(state, timezone.now().timestamp())
        peers = {(p['public_key'], p['user_id']): p for p in state['peers']}
        users = {u['id']: u for u in state['users']}
        for row in FlClashProfile.objects.defer('encrypted_material', 'token_hash').order_by('-created_at')[:2048]:
            item=summary(row)
            peer=peers.get((row.public_key, item['user_id']))
            user=users.get(item['user_id'])
            if item['status']=='active' and (not peer or peer.get('revoked')):item['status']='revoked'
            elif item['status']=='active' and (not fresh or not peer.get('present') or not user or user['status']!='active' or state['budget']['guard_blocked']):item['status']='blocked'
            item['hysteria2_available'] = relay_ready and item['status'] == 'active' and relay_allowed(peer, user)
            rows.append(item)
        return JsonResponse({'profiles':rows})
    except (OSError,TimeoutError,ValueError,DatabaseError):return JsonResponse({'error':'CONTROL_SERVICE_UNAVAILABLE'},status=503)


@require_POST
def create(request):
    from .views import deny,audit_actor
    rejected=deny(request)
    if rejected is not None:return rejected
    try:
        # Accept the previous admin form during rolling deployment. New form
        # has no device-name / confirmation / separate enrollment step.
        value=json.loads(request.body) if request.content_type=='application/json' and len(request.body)<=4096 else None
        if not isinstance(value,dict) or set(value) not in ({'user_id'},{'user_id','name','confirm'}):raise ValueError('INVALID_REQUEST')
        if 'confirm' in value and value['confirm'] is not True:raise ValueError('DEVICE_CONFIRMATION_REQUIRED')
        with client_api.management_lock():
            account=ClientAccount.objects.get(user_id=uuid.UUID(value['user_id']))
            state=control.call('state',audit_actor(request),{})
            available_user(state,account.user_id)
            if FlClashProfile.objects.filter(account=account).exclude(phase='revoked').count()>=32:raise ValueError('DEVICE_LIMIT_REACHED')
            ordinal=FlClashProfile.objects.filter(account=account).count()+1
            name=f'{account.username[:48]}的第{ordinal}个FlClash设备'
            key=X25519PrivateKey.generate()
            private=base64.b64encode(key.private_bytes(serialization.Encoding.Raw,serialization.PrivateFormat.Raw,serialization.NoEncryption())).decode()
            public=base64.b64encode(key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)).decode()
            token=secrets.token_urlsafe(32)
            row=FlClashProfile.objects.create(account=account,name=name,public_key=public,
                token_hash=hashlib.sha256(token.encode()).hexdigest(),
                encrypted_material=cipher().encrypt(json.dumps({'private_key':private,'token':token}).encode()).decode())
            # Persist pending first: if RPC/response is interrupted, the exact
            # public key remains visible and revocable. Never allocate on GET.
            try:
                control.call('peer.enroll',audit_actor(request),{'public_key':public,'user_id':str(account.user_id),'name':name,'machine_name':name,'client_version':'FlClash-UDP-v1','confirm':True})
            except ValueError as error:
                # Explicit quota/account rejection occurs before binding in
                # the root engine. Unknown I/O outcomes remain revocable.
                if str(error) in ('DEVICE_LIMIT_REACHED','ACCOUNT_UNAVAILABLE','SERVER_BUDGET_BLOCKED'):row.delete()
                raise
            row.phase='active';row.save(update_fields=['phase'])
            Audit.objects.create(actor=audit_actor(request),action='flclash.created',resource=client_api.fingerprint(public))
            return JsonResponse({'profile':summary(row)},status=201)
    except ClientAccount.DoesNotExist:return JsonResponse({'error':'ACCOUNT_UNAVAILABLE'},status=400)
    except (ValueError,TypeError,KeyError,AttributeError) as error:
        code=str(error)
        return JsonResponse({'error':code if code in ('DEVICE_LIMIT_REACHED','ACCOUNT_UNAVAILABLE','SERVER_BUDGET_BLOCKED','DEVICE_CONFIRMATION_REQUIRED','CONTROL_SERVICE_UNAVAILABLE') else 'PROFILE_CREATE_REJECTED'},status=400)
    except (OSError,TimeoutError,DatabaseError):return JsonResponse({'error':'CONTROL_SERVICE_UNAVAILABLE'},status=503)


@require_POST
def action(request,profile_id):
    from .views import deny,audit_actor
    rejected=deny(request)
    if rejected is not None:return rejected
    try:
        value=client_api.payload(request,{'action'})
        with client_api.management_lock():
            row=FlClashProfile.objects.select_related('account').get(pk=profile_id)
            if value['action']=='revoke':
                state=control.call('state',audit_actor(request),{})
                if any(p['public_key']==row.public_key for p in state['peers']):
                    control.call('peer.delete',audit_actor(request),{'public_key':row.public_key})
                row.delete()
                Audit.objects.create(actor=audit_actor(request),action='flclash.revoked',resource=client_api.fingerprint(row.public_key))
                return JsonResponse({'deleted':True})
            if value['action'] not in ('link', 'hysteria2-link', 'auto-link'):raise ValueError('INVALID_ACTION')
            _, peer, user = active_state(row, audit_actor(request))
            if value['action'] == 'auto-link':
                token, query = automatic_token(row), '?transport=auto'
            elif value['action'] == 'hysteria2-link':
                relay = relay_settings()
                if relay is None or not relay_allowed(peer, user):
                    return JsonResponse({'error':'HYSTERIA2_UNAVAILABLE'}, status=409)
                token, query = relay_link_token(row, relay[1]), '?transport=hysteria2'
            else:
                token, query = material(row)['token'], ''
            link=request.build_absolute_uri(f'/api/flclash/import/{row.pk}/{token}/profile.yaml{query}')
            response = JsonResponse({'url':link})
            response['Cache-Control'] = 'no-store, private'
            response['Referrer-Policy'] = 'no-referrer'
            return response
    except FlClashProfile.DoesNotExist:return JsonResponse({'error':'PROFILE_NOT_FOUND'},status=404)
    except (ValueError,TypeError,KeyError):return JsonResponse({'error':'PROFILE_UNAVAILABLE'},status=400)
    except (OSError,TimeoutError,DatabaseError):return JsonResponse({'error':'CONTROL_SERVICE_UNAVAILABLE'},status=503)


@require_GET
def download(request,profile_id,token):
    # Secret subscription URL, independent of administrator cookies. Request
    # paths, tokens and config contents must never enter Audit or stdout.
    if len(token)!=43:return HttpResponse(status=404)
    row=FlClashProfile.objects.select_related('account').filter(pk=profile_id,phase='active').first()
    if not row:return HttpResponse(status=404)
    hysteria2 = request.GET.get('transport') == 'hysteria2'
    automatic = request.GET.get('transport') == 'auto'
    relay = relay_settings() if hysteria2 else None
    if automatic:
        if not secrets.compare_digest(automatic_token(row).encode(), token.encode()):
            return HttpResponse(status=404)
    elif hysteria2:
        if not relay or not secrets.compare_digest(relay_link_token(row, relay[1]).encode(), token.encode()):
            return HttpResponse(status=404)
    elif not secrets.compare_digest(row.token_hash,hashlib.sha256(token.encode()).hexdigest()):
        return HttpResponse(status=404)
    try:
        state,peer,user=active_state(row,'system:client-api')
        user_agent = tuple(request.headers.get('User-Agent', '').casefold().split())
        platform = STABLE_USER_AGENTS.get(user_agent)
        # Browser downloads don't carry FlClash's own User-Agent. Only the
        # automatic credential may request an explicit, tested file target.
        if automatic and 'file' in request.GET:
            targets = {'windows-095': 'windows', 'android-095': 'android', 'generic': None}
            files = request.GET.getlist('file')
            if len(files) != 1 or files[0] not in targets:
                return HttpResponse(status=400)
            platform = targets[files[0]]
        tuning = request.GET.get('tuning')
        # v0.9.5 protects Android sockets itself. Keep the older DIRECT
        # exception independent of transport performance preferences.
        android_0896 = (
            user_agent == ANDROID_0896_USER_AGENT
            or request.GET.get('compat') == 'android-0.8.96'
        )
        data=configuration(
            row,state,peer,None if hysteria2 else material(row)['private_key'],android_0896=android_0896,
            cn_direct=not automatic and request.GET.get('routing') == 'cn-direct',
            alternate_udp=not (automatic or hysteria2) and request.GET.get('udp') == '8443',
            tune_wireguard=not hysteria2 and platform is not None and (automatic or tuning != 'legacy'),
        )
        if automatic:
            relay = relay_settings() if relay_allowed(peer, user) else None
            if relay:
                preferred = user.get('ingress', {}).get('preferred', 'primary')
                data = with_relay_fallback(
                    data, **relay[0], password=relay_password(row, relay[1]),
                    android_0896=android_0896, prefer_backup=preferred == 'backup',
                    android_095=platform == 'android' and not android_0896,
                )
        elif hysteria2:
            if not relay_allowed(peer, user):
                return HttpResponse(status=503)
            pacing = 'balanced' if platform and not android_0896 else 'legacy'
            if tuning in ('legacy', 'mobile', 'adaptive', 'throughput'):
                pacing = tuning
            if android_0896 and pacing == 'throughput':
                pacing = 'mobile'
            data = render_hysteria2(
                data, **relay[0], password=relay_password(row, relay[1]),
                android_0896=android_0896, pacing=pacing,
            )
        if hysteria2 or automatic:
            # The relay denies connections back into its host. Let FlClash
            # refresh this subscription using the same verified HTTPS origin.
            data['hosts'][settings.ADMIN_HOST] = relay[0]['server'] if relay else transport_address()
            data['rules'].insert(-1, f'DOMAIN,{settings.ADMIN_HOST},DIRECT')
        result=HttpResponse(json.dumps(data,ensure_ascii=False,indent=2)+'\n',content_type='application/yaml; charset=utf-8')
        patch_vary_headers(result, ['User-Agent'])
        name = 'Proxy-Auto' if automatic else 'Proxy-Hysteria2' if hysteria2 else 'Proxy-UDP'
        result['Content-Disposition'] = f'attachment; filename="{name}.yaml"'
        usage=user['usage']
        result['Subscription-Userinfo']=(f"upload={usage['rx']}; download={usage['tx']}; "
                                         f"total={user['quota'] or 0}; expire={user['expires'] or 0}")
        result['profile-update-interval']='1';result['Cache-Control']='no-store, private';result['Referrer-Policy']='no-referrer'
        return result
    except (ValueError,KeyError,StopIteration,TypeError,OSError,TimeoutError,DatabaseError):return HttpResponse(status=503)
