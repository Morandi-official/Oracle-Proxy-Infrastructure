from time import time
from datetime import timedelta
from django.db import DatabaseError
from django.db.models import Count

from allauth.account.authentication import get_authentication_records
from allauth.mfa.models import Authenticator
from allauth.socialaccount.models import SocialAccount
from django.conf import settings
from django.contrib.auth import authenticate, login as auth_login, logout as auth_logout
from django.http import FileResponse, JsonResponse
from django.shortcuts import redirect, render
from django.utils import timezone
from django.views.decorators.http import require_GET, require_http_methods
from django.views.decorators.debug import sensitive_variables, sensitive_post_parameters
import json
from . import control, client_api, local_auth

from .models import Audit, Snapshot, ClientAccount


def github_identity(request):
    if not request.user.is_authenticated or not request.user.is_active:
        return None
    account = SocialAccount.objects.filter(user=request.user, provider='github',
                                            uid__in=settings.ADMIN_GITHUB_IDS).first()
    return account.uid if account else None


def assurance(request):
    if local_auth.enabled():
        user=request.user
        if not local_auth.permitted(user): return None, 'LOGIN_REQUIRED'
        at=request.session.get('admin_password_at')
        valid=(request.session.get('_auth_user_backend')=='console.local_auth.LocalAdminBackend' and
               isinstance(at,(int,float)) and 0 <= time()-at < settings.ADMIN_REMEMBER_SECONDS)
        return str(user.pk), None if valid else 'LOGIN_REQUIRED'
    uid = github_identity(request)
    if not uid:
        return None, 'LOGIN_REQUIRED'
    enrolled = Authenticator.objects.filter(user=request.user, type=Authenticator.Type.TOTP).exists()
    if not enrolled:
        return uid, 'MFA_ENROLLMENT_REQUIRED'
    records = get_authentication_records(request, request.user)
    # A recovery code used to authorize enrollment is not an MFA login.
    valid = any(r.get('method') == 'mfa' and not r.get('reauthenticated') and
                r.get('type') in ('totp', 'recovery_codes') and
                isinstance(r.get('at'), (int, float)) and 0 <= time() - r['at'] < 3600
                for r in records)
    # A linked SocialAccount alone must never grant access to a password/session bypass.
    social = any(r.get('method') == 'socialaccount' and r.get('provider') == 'github' and
                 r.get('uid') == uid and isinstance(r.get('at'), (int, float)) and
                 0 <= time() - r['at'] < 3600 for r in records)
    return uid, None if valid and social else 'MFA_LOGIN_REQUIRED'


def deny(request):
    uid, reason = assurance(request)
    if reason:
        return JsonResponse({'error': reason}, status=401 if not uid else 403)
    return None


def audit_actor(request):
    return f'local:{request.user.pk}' if local_auth.enabled() else f'github:{github_identity(request)}'


@require_http_methods(['GET','POST'])
def login_page(request):
    if not local_auth.enabled():
        if request.method != 'GET': return JsonResponse({'error':'METHOD_NOT_ALLOWED'},status=405)
        return render(request,'login.html')
    if request.method == 'GET':
        if assurance(request)[1] is None: return redirect('dashboard')
        return render(request,'local_login.html')
    username=request.POST.get('username',''); password=request.POST.get('password','')
    if len(username)>64 or len(password)>256 or not local_auth.throttle(username[:64]):
        return render(request,'local_login.html',{'error':'登录暂不可用，请稍后再试。'},status=429)
    user=authenticate(request,username=username,password=password)
    if user is None:
        Audit.objects.create(actor='system:admin-login',action='admin.login.failed')
        return render(request,'local_login.html',{'error':'账号或密码不正确。'},status=401)
    auth_login(request,user,backend='console.local_auth.LocalAdminBackend')
    request.session['admin_password_at']=time()
    # A fixed expiry, not a rolling timeout extended by background polling.
    request.session.set_expiry(timezone.now()+timedelta(seconds=settings.ADMIN_REMEMBER_SECONDS))
    Audit.objects.create(actor=f'local:{user.pk}',action='admin.login')
    return redirect('dashboard')


@require_http_methods(['POST'])
def logout_page(request):
    auth_logout(request)
    return redirect('login')


@require_http_methods(['POST'])
@sensitive_variables('value')
@sensitive_post_parameters('current_password','new_password','confirm_password')
def admin_password(request):
    rejected=deny(request)
    if rejected is not None:return rejected
    if not local_auth.enabled():return JsonResponse({'error':'LOCAL_ADMIN_REQUIRED'},status=403)
    if request.content_type!='application/json' or len(request.body)>4096:
        return JsonResponse({'error':'INVALID_REQUEST'},status=400)
    try:
        value=json.loads(request.body)
        if not isinstance(value,dict) or set(value)!={'current_password','new_password','confirm_password'} or not all(isinstance(v,str) and len(v)<=256 for v in value.values()):raise ValueError()
    except (ValueError,TypeError):return JsonResponse({'error':'INVALID_REQUEST'},status=400)
    if not local_auth.throttle('password-change:'+request.user.username):
        return JsonResponse({'error':'RATE_LIMITED'},status=429)
    if value['new_password']!=value['confirm_password']:
        return JsonResponse({'error':'PASSWORD_CONFIRMATION_MISMATCH'},status=400)
    if not 12<=len(value['new_password'])<=128:
        return JsonResponse({'error':'PASSWORD_LENGTH_12_TO_128_REQUIRED'},status=400)
    from django.contrib.auth import get_user_model,update_session_auth_hash
    from django.contrib.auth.password_validation import validate_password
    from django.core.exceptions import ValidationError
    from django.db import transaction
    with transaction.atomic():
        user=get_user_model().objects.select_for_update().get(pk=request.user.pk)
        if not user.check_password(value['current_password']):
            Audit.objects.create(actor=audit_actor(request),action='admin.password.change_failed')
            return JsonResponse({'error':'CURRENT_PASSWORD_INCORRECT'},status=400)
        try:validate_password(value['new_password'],user=user)
        except ValidationError:return JsonResponse({'error':'PASSWORD_TOO_WEAK'},status=400)
        user.set_password(value['new_password']);user.save(update_fields=['password'])
        Audit.objects.create(actor=audit_actor(request),action='admin.password.changed')
    update_session_auth_hash(request,user)
    request.session['admin_password_at']=time()
    request.session.set_expiry(timezone.now()+timedelta(seconds=settings.ADMIN_REMEMBER_SECONDS))
    return JsonResponse({'changed':True})


@require_GET
def dashboard(request):
    uid, reason = assurance(request)
    if reason == 'LOGIN_REQUIRED':
        return redirect('login')
    if reason == 'MFA_ENROLLMENT_REQUIRED':
        return redirect('mfa_activate_totp')
    if reason:
        return render(request, 'finish_mfa.html', status=403)
    from . import endpoint_config
    try:
        catalog = endpoint_config.read()
    except (OSError, ValueError):
        catalog = None
    endpoints = [catalog['primary'], catalog['backup'], *catalog['legacy']] if catalog else []
    return render(request, 'dashboard.html', {
        'local_auth': local_auth.enabled(), 'endpoint_catalog': catalog, 'endpoint_choices': endpoints,
        'endpoint_version': endpoint_config.version(catalog) if catalog else '',
        'single_public_endpoint': bool(catalog and catalog['backup']['public_ipv4'] is None),
    })


@require_http_methods(['POST'])
def endpoint_apply(request):
    rejected = deny(request)
    if rejected is not None:
        return rejected
    if request.content_type != 'application/json' or len(request.body) > 1024:
        return JsonResponse({'error': 'INVALID_REQUEST'}, status=400)
    try:
        value = json.loads(request.body)
    except (ValueError, UnicodeError):
        return JsonResponse({'error': 'INVALID_REQUEST'}, status=400)
    if (not isinstance(value, dict) or set(value) != {'primary', 'backup', 'version'}
            or not all(isinstance(item, str) and len(item) <= 64 for item in value.values())):
        return JsonResponse({'error': 'INVALID_REQUEST'}, status=400)
    try:
        result = control.call('endpoint.apply', audit_actor(request), value)
    except (OSError, TimeoutError):
        return JsonResponse({'error': 'ENDPOINT_RESULT_UNCONFIRMED'}, status=503)
    except ValueError as error:
        code = str(error)
        status = 409 if code in ('ENDPOINT_CATALOG_STALE', 'ENDPOINT_SELECTION_BUSY') else (
            503 if code in ('INGRESS_ISOLATION_NOT_READY', 'ENDPOINT_CATALOG_UNAVAILABLE',
                            'ENDPOINT_ROLLBACK_UNVERIFIED') else 400)
        return JsonResponse({'error': code}, status=status)
    if result['changed']:
        try:
            Audit.objects.create(actor=audit_actor(request), action='endpoint.applied',
                                 resource=f'{value["primary"]} / {value["backup"]}')
        except DatabaseError:
            pass  # The root controller has already recorded the committed change.
    return JsonResponse(result)



@require_GET
def status(request):
    rejected = deny(request)
    if rejected is not None:
        return rejected
    row = Snapshot.objects.order_by('-observed_at').first()
    age = max(0, int((timezone.now() - row.observed_at).total_seconds())) if row else None
    Audit.objects.create(actor=audit_actor(request), action='status.read')
    return JsonResponse({'node_id': settings.NODE_ID, 'actor': request.user.username,
                         'snapshot': row.payload if row else None, 'age_seconds': age,
                         'freshness': 'unknown' if row is None else ('fresh' if age <= 180 else 'stale'),
                         'capabilities': {'status': True, 'peers': True, 'usage': True, 'configuration': False},
                         'vpn_release': 'experimental-unverified'})


@require_GET
def audit(request):
    rejected = deny(request)
    if rejected is not None:
        return rejected
    entries = [{'occurred_at': int(row.occurred_at.timestamp()), 'actor': row.actor,
                'action': row.action, 'resource': row.resource}
               for row in Audit.objects.order_by('-occurred_at', '-id')[:10]]
    since=timezone.now()-timedelta(hours=24)
    names={str(a.user_id):a.username for a in ClientAccount.objects.all()}
    grouped=[]
    for row in Audit.objects.filter(occurred_at__gte=since,actor__startswith='client:').values('actor').annotate(count=Count('id')).order_by('-count','actor')[:256]:
        identity=row['actor'].removeprefix('client:')
        grouped.append({'user_id':identity,'username':names.get(identity,'已删除账号'),'count':row['count']})
    return JsonResponse({'entries': entries,'activity':grouped,'activity_window_hours':24})


@require_GET
def port_monitor_status(request):
    rejected=deny(request)
    if rejected is not None:return rejected
    from .port_monitor import snapshot
    return client_api.response(snapshot())


@require_http_methods(['GET','POST'])
def management(request):
    rejected = deny(request)
    if rejected is not None: return rejected
    operation, data = 'state', {}
    if request.method == 'POST':
        if request.content_type != 'application/json' or len(request.body)>8192:
            return JsonResponse({'error':'INVALID_REQUEST'},status=400)
        try:
            value = json.loads(request.body)
            if not isinstance(value,dict) or set(value)!={'operation','data'} or value['operation'] not in (
                    'peer.assign','peer.create','peer.revoke','peer.delete','account.save','account.delete','budget.set','budget.calibrate') or not isinstance(value['data'],dict):
                raise ValueError()
            operation, data = value['operation'], value['data']
        except (ValueError,TypeError): return JsonResponse({'error':'INVALID_REQUEST'},status=400)
    try:
        if operation == 'account.save': result = client_api.save_account(request,data)
        elif operation == 'account.delete': result = client_api.delete_account(request,data)
        elif operation == 'peer.delete': result = client_api.delete_device(request,data)
        else: result = control.call(operation, audit_actor(request), data)
    except (OSError,TimeoutError,json.JSONDecodeError,DatabaseError):
        return JsonResponse({'error':'CONTROL_SERVICE_UNAVAILABLE'},status=503)
    except ValueError as error:
        return JsonResponse({'error':str(error)},status=400)
    if operation!='state':
        Audit.objects.create(actor=audit_actor(request),action=operation,resource='policy-control')
    accounts = {str(a.user_id):a.username for a in ClientAccount.objects.all()}
    for user in result.get('users',[]):
        user['username'] = accounts.get(user['id'])
        user['is_admin_account'] = bool(user['username'] and
            user['username'].casefold() == settings.ADMIN_DEVICE_ACCOUNT_USERNAME)
    result['administrator'] = {'username':request.user.username,
        'device_account_username':settings.ADMIN_DEVICE_ACCOUNT_USERNAME}
    return JsonResponse(client_api.annotate_devices(result))


@require_GET
def user_usage(request,user_id):
    rejected=deny(request)
    if rejected is not None:return rejected
    if set(request.GET)-{'window'} or len(request.GET.getlist('window'))>1:
        return JsonResponse({'error':'INVALID_HISTORY_WINDOW'},status=400)
    window=request.GET.get('window','month')
    if window not in ('day','week','month'):
        return JsonResponse({'error':'INVALID_HISTORY_WINDOW'},status=400)
    try:
        return JsonResponse(control.call('usage.history',audit_actor(request),{'user_id':str(user_id),'window':window}))
    except ValueError as error:
        return JsonResponse({'error':str(error)},status=404 if str(error)=='USER_NOT_FOUND' else 400)
    except (OSError,TimeoutError,json.JSONDecodeError,DatabaseError):
        return JsonResponse({'error':'CONTROL_SERVICE_UNAVAILABLE'},status=503)


@require_GET
def asset(request, name):
    rejected = deny(request)
    if rejected is not None:
        return rejected
    path = settings.BASE_DIR / 'static' / 'console' / name
    return FileResponse(path.open('rb'), content_type='text/javascript' if name.endswith('.js') else 'text/css')


@require_GET
def health(request):
    # Reverse proxy exposes this only to the local deployment health checker.
    if request.META.get('REMOTE_ADDR') not in ('127.0.0.1', '::1'):
        return JsonResponse({'error': 'NOT_FOUND'}, status=404)
    Snapshot.objects.exists()  # Include database/migration readiness.
    summary = {'ready':False}
    try:
        data=control.call('state','system:health' if local_auth.enabled() else f'github:{next(iter(settings.ADMIN_GITHUB_IDS))}',{})
        summary={'ready':bool(data.get('observed_at') and not data.get('error')),
                 'observed_at':data.get('observed_at'),'error':data.get('error'),
                 'user_count':len(data['users']),'peer_count':len(data['peers']),
                 'managed_peer_count':sum(p['managed'] for p in data['peers']),
                 'guard_enabled':data['budget']['guard_enabled'],
                 'balance_known':data['budget']['remaining_bytes'] is not None}
    except (OSError,ValueError,TimeoutError,KeyError): pass
    return JsonResponse({'ready': True,'control':summary})


@require_GET
def privacy_check(request):
    from . import endpoint_config, transports

    try:
        catalog = endpoint_config.read()
    except (OSError, ValueError):
        catalog = None
    exits = list(catalog['egress_ipv4']) if catalog else []
    if catalog and (ipv6 := transports.ipv6_info()):
        exits.append(ipv6['egress'])
    return render(request, 'privacy.html', {'expected_exits': exits})


@require_GET
def privacy_asset(request,name):
    if name not in ('privacy.js','style.css'):return JsonResponse({'error':'NOT_FOUND'},status=404)
    return FileResponse((settings.BASE_DIR/'static'/'console'/name).open('rb'),content_type='text/javascript' if name.endswith('.js') else 'text/css')


@require_GET
def host_status(request):
    rejected=deny(request)
    if rejected is not None:return rejected
    from .host_health import public
    from . import host_history
    window=request.GET.get('window','hour')
    if window not in host_history.WINDOWS:return JsonResponse({'error':'INVALID_WINDOW'},status=400)
    rows=list(Snapshot.objects.order_by('-observed_at')[:3])
    current=next((r.payload['health'] for r in rows if r.payload.get('health')),None)
    delta=timezone.now().timestamp()-current['observed_at'] if current else None
    age=int(delta) if delta is not None else None
    history=host_history.series(window)
    events=[{'at':int(a.occurred_at.timestamp()),'action':a.action,'code':a.resource} for a in Audit.objects.filter(action__startswith='server.health.').order_by('-occurred_at')[:10]]
    return JsonResponse({'sample':public(current) if current else None,'age_seconds':age,'stale':age is None or age<0 or age>30,'sample_interval_seconds':10,**history,'events':events})
