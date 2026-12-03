using System.Net.NetworkInformation;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Org.BouncyCastle.Math.EC.Rfc7748;
namespace OracleProxy.Product;
internal sealed partial class VpnRuntime : IDisposable
{
    private DurableState _secret=null!;
    private readonly AccountApi _api=new();
    private readonly CoreProcess _core=new();
    private readonly SemaphoreSlim _gate=new(1,1);
    private JsonObject? _state;
    private UuInventory? _uuInventory;
    private DateTimeOffset _received;
    private bool _recentAccountRestored;
    private readonly RuntimeWake _wake=new();
    private string _mode="starting",_error="";
    private string _stage="IDLE";
    private JsonObject? _failure;
    private int _probeFailures;
    private bool _interactiveAuthenticated;
    private bool SessionAuthorized=>LoginPolicy.Authorized(_secret,_interactiveAuthenticated,DateTimeOffset.UtcNow.ToUnixTimeSeconds());
    private void ClearRecentAccount(){_secret.RecentAccountState=null;_secret.RecentAccountScope="";}
    private void ForgetLogin(){ClearRecentAccount();if(!Diagnosing){_udpDiagnostics?.Dispose();_udpDiagnostics=null;}LoginPolicy.Forget(_secret);_secret.GuiAuthenticated=false;_interactiveAuthenticated=false;_state=null;_secret.Save();}
    private void RememberVerifiedPort(){
        if(_core.NativePort is not int port || _secret.NativeUdpPortPreference!=0)return;
        string network=CarrierMemory.NetworkHash(EffectiveState());
        if(_secret.NativeUdpPortHint!=port || _secret.CarrierNetworkHash!=network || _secret.CarrierHintUntil<DateTimeOffset.UtcNow.ToUnixTimeSeconds()+60){
            _secret.NativeUdpPortHint=port;_secret.CarrierNetworkHash=network;_secret.CarrierHintUntil=DateTimeOffset.UtcNow.AddMinutes(5).ToUnixTimeSeconds();_secret.Save();
        }
    }
    private JsonObject? _nativeUdpAttempt;
    private void RecordNativeProbe(bool verified)
    {
        if(_nativeUdpAttempt is null)return;
        _nativeUdpAttempt["selected_port"]=_core.NativePort;
        _nativeUdpAttempt["ports"]=_core.NativeEvidence;
        _nativeUdpAttempt["server_handshake_at_observed"]=_state?["device"]?["handshake_at"]?.DeepClone();
        _nativeUdpAttempt["probe_result"]=verified?"oracle_egress_verified":CodeForNativeProbe();
        if(!verified)_nativeUdpAttempt["probe_failures"]=_nativeUdpAttempt["probe_failures"]!.GetValue<int>()+1;
        else{_nativeUdpAttempt["probe_failures"]=0;if(_nativeUdpAttempt["verified_after_start_ms"] is null)_nativeUdpAttempt["verified_after_start_ms"]=(long)System.Diagnostics.Stopwatch.GetElapsedTime(_carrierStarted).TotalMilliseconds;}
        _nativeUdpAttempt["core_age_ms"]=System.Diagnostics.Stopwatch.GetElapsedTime(_carrierStarted).Ticks/TimeSpan.TicksPerMillisecond;
    }
    private string CodeForNativeProbe()=>_error switch{"ORACLE_PROBE_TIMEOUT"=>"egress_probe_timeout","ORACLE_PROBE_HTTP_FAILED"=>"egress_probe_http_failed",_=>"egress_not_verified"};
    private Task<JsonObject>? _refreshPending;
    private CancellationTokenSource? _refreshCancel;
    private Task? _holderPreparation;
    private CancellationTokenSource? _holderCancel;
    private string _refreshToken="";
    private Task<long>? _probePending;
    private uint _probePid;
    private long _generation,_probeGeneration,_verifiedGeneration=-1,_carrierStarted;
    private DateTimeOffset _nextRefresh,_nextProbe,_prepareUntil,_verified;
    private DateTimeOffset _prepareRetryAfter;
    private bool _prepareMayStartCore;
    private long? _connectMs;
    private JsonObject? _switchTimings;
    private readonly CarrierMemory _carriers=new();
    private DateTimeOffset _nextNetworkCheck;
    private long _clickStarted;
    private long? _readyMs;
    private void MarkConnected(){if(!NativeGuard.RoutesReady)throw new IOException("TUN_ROUTE_NOT_ACTIVE");_mode="connected";if(_clickStarted!=0 && _readyMs is null)_readyMs=System.Diagnostics.Stopwatch.GetElapsedTime(_clickStarted).Ticks/TimeSpan.TicksPerMillisecond;}
    private bool WarmReady=>!_secret.ConnectIntent && _secret.DirectApplications.Length==0 && !_core.Parked && _core.Running && !_core.TunActive && _verifiedGeneration==_generation && ActivePolicy() && _runningProfile==Profile() && DateTimeOffset.UtcNow-_verified<TimeSpan.FromSeconds(15);
    private bool Preparing=>!_core.Parked && !_secret.ConnectIntent && SessionAuthorized && DeviceRegistration.Confirmed(_state) && _secret.Token.Length>0 &&
        DateTimeOffset.UtcNow<_prepareUntil && (_core.Running || _prepareMayStartCore && DateTimeOffset.UtcNow>=_prepareRetryAfter);
    // Retaining an existing dormant core is not permission to replace it after
    // a fallback/profile change stops it during this same maintenance pass.
    private bool CanCreateCore=>_secret.ConnectIntent || _prepareMayStartCore && Preparing;
    private void Failed(Exception error){_error=Code(error);_failure=ConnectionFailure.Capture(_stage,error,_core.SafeStage);if(_stage=="ORACLE_EGRESS_PROBE" && _error is "ORACLE_PROBE_TIMEOUT" or "ORACLE_PROBE_HTTP_FAILED")_probeFailures++;}
    private long? _latency;
    private string _runningProfile="";
    private string _runningAddress="";
    private long _coreStartedAt;
    private int _configuredNativePortCount;
    private bool _usingBackup;
    private JsonObject EffectiveState()=>EndpointCatalog.ForIngress(_state!,_usingBackup);
    private string Profile()=>Convert.ToHexString(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(EffectiveState()["tunnel"]!.ToJsonString())));
    internal async Task Initialize(Task? startupBundle=null)
    {
        if(!Platform.IsSystem)throw new UnauthorizedAccessException();
        Platform.VerifyProtected(Platform.Root);Platform.VerifyProtected(Platform.StateRoot);
        Task bundle=startupBundle ?? Task.Run(()=>Platform.VerifyBundle(Platform.Root));
        bool missing=!File.Exists(Path.Combine(Platform.StateRoot,"state.dpapi"));
        _secret=DurableState.Load();
        string owner=File.ReadAllText(Path.Combine(Platform.Root,"owner.sid")).Trim();
        var previousClients=_secret.UiClients;
        _secret.UiClients=previousClients.Where(x=>x.Sid==owner && x.Alive()!=false).ToArray();
        bool previousGuiExited=previousClients.Length>0 && _secret.UiClients.Length==0;
        _hadClient=_secret.UiClients.Length>0;
        _holderOwners.AddRange(_secret.UiClients.Where(x=>x.ProductWindow && x.Alive()==true));
        _windowControlled=_manageClientLifetime && _secret.ConnectIntent && _holderOwners.Count!=0;
        _interactiveAuthenticated=_secret.GuiAuthenticated && _secret.UiClients.Any(x=>x.Alive()==true);
        var recent=RecentAccountProof.Restore(_secret.RecentAccountState,_secret.RecentAccountScope,_secret.Token,_secret.PublicKey,
            _secret.UiClients.Any(x=>x.Alive()==true),SessionAuthorized,_secret.ConnectIntent,_secret.RecoveryRequired,DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        if(recent is not null){_state=recent;_received=DateTimeOffset.FromUnixTimeSeconds(recent["observed_at"]!.GetValue<long>());_recentAccountRestored=true;}
        _carriers.Observe(CarrierMemory.Scope(_state));
        _nextNetworkCheck=DateTimeOffset.UtcNow.AddSeconds(1);
        // Independent protected-state reads may overlap the first full image
        // digest. Never load the native module or admit a pipe command first.
        await bundle;
        // When hashing began before SCM OnStart, check that the current protected
        // paths still resolve to both locked file objects, or rehash replacements.
        if(startupBundle is not null)Platform.VerifyBundle(Platform.Root);
        if(missing && NativeGuard.Active){
            // A lost state file is not an explicit Off request. Keep the last
            // persistent policy (including existing UU exceptions) and require
            // local recovery rather than opening ordinary application egress.
            _secret.ConnectIntent=true;_secret.RecoveryRequired=true;_secret.Save();
            _mode="recovery";_error="STATE_MISSING_RECOVERY_REQUIRED";return;
        }
        // A read-only service upgrade must preserve the existing DPAPI bytes.
        // Persist this hint migration with the next normal state mutation.
        NativeUdpPortPolicy.Upgrade(_secret);
        if(_secret.ConnectIntent){NativeGuard.Apply(_secret.UuPaths.Where(UuDiscovery.Trusted).ToArray());_mode="protected";}
        else{await AuditStoppedTunnel(EnsureTunnelRemoved,RecoverStoppedTunnel);NativeGuard.Clear();_mode="disconnected";}
        if(_manageClientLifetime && previousGuiExited){
            // A previous GUI died while this backend was stopped. Clean its
            // intent before admitting a new GUI, but keep startup grace so the
            // new window does not race an immediate service self-stop.
            await Disconnect(keepPrepared:false);
            if(_secret.RememberLoginUntil==0)ForgetLogin();
        }
    }
    internal async Task Run(CancellationToken cancel)
    {
        while(!cancel.IsCancellationRequested){
            if(Diagnosing){await Task.Delay(200,cancel);if(!_manageClientLifetime)continue;}
            await _gate.WaitAsync(cancel);
            try{
                // A diagnostic can start while this loop waits for the gate.
                // Recheck under it so the normal core never competes for the
                // same peer/socket with a diagnostic trial.
                await CheckClientLifetime();
                if(_shutdown.Task.IsCompleted)return;
                if(Diagnosing)continue;
                if(_secret.ConnectIntent && _mode=="connected" && !NativeGuard.RoutesReady){_mode="protected";_error="TUN_ROUTE_NOT_ACTIVE";}
                if(_secret.ConnectIntent && !NativeGuard.Active){
                    _secret.RecoveryRequired=true;_secret.Save();_mode="recovery";_error="WFP_POLICY_LOST";
                    await StopCore();NativeGuard.Apply(_secret.UuPaths.Where(UuDiscovery.Trusted).ToArray());
                }
                try{
                    long now=DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                    if(_secret.Token.Length>0 && _secret.LoginIssuedAt>0 && (now>=_secret.SessionExpiresAt || now-_secret.LoginIssuedAt>=LoginPolicy.MaximumAge || now<_secret.LoginIssuedAt)){
                        ForgetLogin();_prepareUntil=default;_prepareMayStartCore=false;await StopCore();_error="LOGIN_REQUIRED";if(_secret.ConnectIntent)_mode="protected";
                    }
                    if(_holderPreparation?.IsCompleted==true)await JoinHolderPreparation();
                    if(DateTimeOffset.UtcNow>=_nextNetworkCheck){
                        if(_core.WasParked && !_core.StrictParked){await StopCore();await AuditStoppedTunnel(EnsureTunnelRemoved,RecoverStoppedTunnel);}
                        _nextNetworkCheck=DateTimeOffset.UtcNow.AddSeconds(1);
                        if(_carriers.Observe(CarrierMemory.Scope(_state))){_usingBackup=false;
                            _nativeUdpAttempt=null;_secret.CarrierHintUntil=0;if(!_core.Parked)await StopCore();_probeFailures=0;
                            if(_secret.ConnectIntent)_mode="protected";
                        }
                    }
                    if(_refreshPending?.IsCompleted==true){
                        var pending=_refreshPending;_refreshPending=null;
                        if(_refreshToken==_secret.Token){
                            _state=await pending;_received=DateTimeOffset.UtcNow;
                            if(_error=="ACCOUNT_API_UNREACHABLE"){_error="";_failure=null;}
                        }
                        else{try{await pending;}catch{}}
                    }
                    if(_probePending?.IsCompleted==true)await CompleteEgressProbe();
                    if(_holderPreparation is null && !_core.Parked && _secret.Token.Length>0 && _refreshPending is null && DateTimeOffset.UtcNow>=_nextRefresh){
                        string token = _secret.Token;
                        var presence = new JsonObject {
                            ["mode"] = DeviceRegistration.ReportMode(_mode,DeviceRegistration.Confirmed(_state),_secret.RecoveryRequired),
                            ["transport"] = _mode=="connected" && _secret.ConnectIntent && NativeGuard.TunPermitted ? "wireguard-udp" : null
                        };
                        // The HTTP client audits WFP and selects a route before its first await.
                        // Run that work outside the command gate, using this exact account snapshot.
                        _refreshToken = token;
                        _refreshCancel?.Dispose();_refreshCancel=new();
                        var refreshCancel=_refreshCancel.Token;
                        _refreshPending = Task.Run(() => _api.Call("presence",token,presence,refreshCancel));
                        _nextRefresh = DateTimeOffset.UtcNow.AddSeconds(5);
                        // Publish the completed refresh without waiting for the next maintenance tick.
                        _=_refreshPending.ContinueWith(_=>_wake.Pulse(),CancellationToken.None,TaskContinuationOptions.ExecuteSynchronously,TaskScheduler.Default);
                    }
                    if((_secret.ConnectIntent && !_secret.RecoveryRequired) || Preparing){
                        if(!ActivePolicy()){
                            await StopCore();_latency=null;
                            if(_secret.ConnectIntent)_mode="protected";
                        }else{
                            if(_probeFailures>=2 && UdpRetryPolicy.ShouldRetry(_verifiedGeneration==_generation,
                                _core.HandshakeReplyReceived,_core.NativeEvidence,
                                _probeFailures,(long)System.Diagnostics.Stopwatch.GetElapsedTime(_carrierStarted).TotalMilliseconds,_probePending is not null,_configuredNativePortCount)
                                ){
                                if(!_usingBackup && _state?["tunnel"]?["backup_address"] is JsonValue backup && EndpointCatalog.Public(backup.GetValue<string>())!=TransportPolicy.IngressAddress(_state)){
                                    _usingBackup=true;_probeFailures=0;_stage="BACKUP_INGRESS";await StopCore();continue;
                                }
                                _error="UDP_ALLOWED_INGRESS_UNREACHABLE";_stage="WAITING_FOR_ALLOWED_INGRESS";
                                _usingBackup=false;await StopCore();_carrierStarted=System.Diagnostics.Stopwatch.GetTimestamp();_probeFailures=0;continue;
                            }
                            if(_core.Running && (_runningProfile!=Profile() || (_secret.ConnectIntent && !NativeGuard.TunPermitted)))await StopCore();
                            if(!_core.Running && CanCreateCore){
                                if(!_secret.ConnectIntent){
                                    _stage="UU_DISCOVERY";_uuInventory=UuDiscovery.Discover();
                                    _secret.UuPaths=_uuInventory.Paths;_secret.Save();
                                }
                                await StartCore(!_secret.ConnectIntent);
                            }
                            if(_core.Running && _probePending is null && DateTimeOffset.UtcNow>=_nextProbe){
                                BeginEgressProbe();
                            }
                        }
                    }else if(!_secret.ConnectIntent && _core.Running && _holderPreparation is null && !_core.Parked){await StopCore();_probeFailures=0;}
                }catch(Exception error){
                    if(error is ApiException && error.Message is "LOGIN_REQUIRED" or "DEVICE_REVOKED"){ForgetLogin();await StopCore();}
                    Failed(error);
                    // A rejected inventory must not be rediscovered every
                    // 200ms under the same gate needed by Status and Quit.
                    if(!_secret.ConnectIntent)_prepareRetryAfter=DateTimeOffset.UtcNow.AddSeconds(30);
                    if(_secret.ConnectIntent){if(!NativeGuard.Active)await StopCore();_mode=_secret.RecoveryRequired?"recovery":"protected";_latency=null;}
                }
            }finally{_gate.Release();}
            await _wake.Wait(200,cancel);
        }
    }
    private void InvalidateProof(){
        _generation++;
        var pending=_probePending;_probePending=null;
        if(pending is not null)_=pending.ContinueWith(t=>{_ = t.Exception;},CancellationToken.None,TaskContinuationOptions.OnlyOnFaulted|TaskContinuationOptions.ExecuteSynchronously,TaskScheduler.Default);
        _verified=default;_verifiedGeneration=-1;_latency=null;_runningProfile="";_nextProbe=default;
    }
    private async Task StopAccountObservation()
    {
        var pending=_refreshPending;_refreshPending=null;
        _refreshCancel?.Cancel();
        if(pending is not null){try{await pending;}catch(Exception error)when(error is IOException or OperationCanceledException or ApiException){}}
        _refreshCancel?.Dispose();_refreshCancel=null;
    }
    private async Task JoinHolderPreparation(bool cancel=false)
    {
        Task? pending=_holderPreparation;
        if(pending is null)return;
        if(cancel)_holderCancel?.Cancel();
        try{await pending;}
        catch{
            await _core.Stop();await AuditStoppedTunnel(EnsureTunnelRemoved,RecoverStoppedTunnel);
            if(!cancel)throw;
        }
        finally{_holderPreparation=null;_holderCancel?.Dispose();_holderCancel=null;}
    }
    private async Task StopCore(){
        InvalidateProof();await JoinHolderPreparation(cancel:true);await _core.Stop();
    }
    private async Task CompleteEgressProbe()
    {
        if(_probePending is not Task<long> pending)return;
        _probePending=null;
        uint pid=_probePid;long generation=_probeGeneration;
        try{
            long latency=await pending;
            if(!_core.Running || pid!=_core.Pid || generation!=_generation)return;
            _latency=latency;RememberVerifiedPort();RecordNativeProbe(true);
            _verified=DateTimeOffset.UtcNow;_verifiedGeneration=_generation;_failure=null;_probeFailures=0;_error="";
            if(_secret.ConnectIntent && NativeGuard.TunPermitted)MarkConnected();
        }catch(Exception error){
            if(!_core.Running || pid!=_core.Pid || generation!=_generation)return;
            _verified=default;_stage="ORACLE_EGRESS_PROBE";Failed(error);RecordNativeProbe(false);
            if(_secret.ConnectIntent){_mode="protected";_latency=null;}
            if(_error is not ("ORACLE_PROBE_TIMEOUT" or "ORACLE_PROBE_HTTP_FAILED"))await StopCore();
        }
    }
    private void BeginEgressProbe()
    {
        _stage="ORACLE_EGRESS_PROBE";_probePid=_core.Pid;_probeGeneration=_generation;_probePending=_core.Probe(_verified==default?3:12);
        _nextProbe=DateTimeOffset.UtcNow.AddSeconds(_verified==default?2:10);
        _=_probePending.ContinueWith(_=>_wake.Pulse(),CancellationToken.None,TaskContinuationOptions.ExecuteSynchronously,TaskScheduler.Default);
    }
    private async Task Refresh(){_stage="ACCOUNT_STATE";_state=await _api.Call("state",_secret.Token);_received=DateTimeOffset.UtcNow;_error="";}
    private bool ActivePolicy()=>DeviceRegistration.Confirmed(_state) && _state?["account"]?["status"]?.GetValue<string>()=="active" && _state["observed_at"]?.GetValue<long>() is long at && Math.Abs(DateTimeOffset.UtcNow.ToUnixTimeSeconds()-at)<=RecentAccountProof.MaximumAgeSeconds;
    private async Task StartCore(bool standby=false,bool guardInstalled=false,bool overlapProtection=false)
    {
        if(overlapProtection && (standby || guardInstalled))throw new IOException("CORE_STARTUP_MODE_INVALID");
        if(!ActivePolicy())throw new IOException("ACCOUNT_NOT_ACTIVE");
        // In the overlap path Apply verifies the same executable paths before
        // installing WFP. Only a private, unconfigured core can start in parallel.
        if(!overlapProtection && _secret.UuPaths.Any(path=>!UuDiscovery.Trusted(path)))throw new IOException("UU_TRUST_CHANGED_REFRESH_REQUIRED");
        // A dead prepared core's proof cannot survive cleanup failure or be
        // inherited by a replacement. Dispose it and invalidate its generation
        // before inspecting any persistent adapter identity.
        bool retained=!standby && _core.Parked && HasHolderOwner;
        if(retained)InvalidateProof();
        else{
            await StopCore();
            _stage="TUN_CLEANUP";
            if(NativeGuard.TunPresent){
                if(_secret.ConnectIntent && NativeGuard.Active)await TunReceipt.RecoverOrphan();
                else if(standby && !_secret.ConnectIntent && !_secret.RecoveryRequired)await TunReceipt.RecoverDormantOrphan();
            }
            await EnsureTunnelRemoved();
        }
        if(!standby && !overlapProtection){_stage="GUARD_INSTALL";if(!guardInstalled)NativeGuard.Apply(_secret.UuPaths);_mode="protected";}
        try{
            _stage="CORE_START";_probeFailures=0;_generation++;_verified=default;_verifiedGeneration=-1;_latency=null;_carrierStarted=System.Diagnostics.Stopwatch.GetTimestamp();
            _runningAddress=TransportPolicy.IngressAddress(EffectiveState());_coreStartedAt=DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            var attempt=_nativeUdpAttempt=new JsonObject{
                ["transport_address"]=_runningAddress,
                ["endpoint_port"]=int.Parse(_state!["tunnel"]!["endpoint"]!.GetValue<string>().Split(':')[1]),
                ["started_at"]=DateTimeOffset.UtcNow.ToUnixTimeSeconds(),["started_without_tun"]=standby,
                ["inner_mtu"]=_state!["tunnel"]?["ipv6_policy"]?.GetValue<string>()=="tunnel"?1280:1200,["preferred_port"]=_secret.NativeUdpPortPreference,["socket_binding"]=_secret.NativeUdpPortPreference==8443?"native_udp_fixed_8443":_secret.NativeUdpAdaptive?"native_udp_adaptive":"native_udp_dual_port",["probe_result"]="pending",["probe_failures"]=0,["core_age_ms"]=0};
            var coreTimer=System.Diagnostics.Stopwatch.StartNew();
            // Only private, unconfigured preparation may overlap WFP work.
            // Both tasks must finish successfully before ACTIVATE is sent.
            Task protection=overlapProtection?Task.Run(()=>NativeGuard.Apply(_secret.UuPaths)):Task.CompletedTask;
            await Task.WhenAll(protection,_core.Start(EffectiveState(),_secret,standby:true,probeReady:standby?null:BeginEgressProbe,
                configuredPorts:ports=>{_configuredNativePortCount=ports.Length;attempt["port_order"]=string.Join(",",ports);}));
            if(overlapProtection){_mode="protected";if(_switchTimings is not null)_switchTimings["protection_joined_ms"]=coreTimer.ElapsedMilliseconds;}
            if(_switchTimings is not null)_switchTimings["core_process_ms"]=coreTimer.ElapsedMilliseconds;
            if(!standby && _windowControlled && !HasHolderOwner)throw new IOException("CLIENT_WINDOW_CLOSED");
            if(!standby){_stage="TUN_ACTIVATE";await _core.Activate();_stage="TUN_AUTHORIZE";NativeGuard.AuthorizeTun(_core.Pid);}
            if(_switchTimings is not null)_switchTimings["core_active_and_authorized_ms"]=coreTimer.ElapsedMilliseconds;
            _runningProfile=Profile();
            // Preserve the retry schedule of an already-started private probe.
            if(_probePending is null)_nextProbe=default;
            if(!standby && _probePending is null)BeginEgressProbe();
        }catch{await StopCore();if(!standby)_mode="protected";throw;}
    }
    internal async Task<JsonObject> Command(JsonObject value,CancellationToken admission=default,ClientIdentity? client=null)
    {
        if(!value.TryGetPropertyValue("version",out var version)||version?.GetValue<int>()!=1)throw new IOException("INVALID_PROTOCOL");
        string command=value["command"]?.GetValue<string>() ?? "";
        bool attachedAction=command is "AttachConnect" or "AttachPrepare" or "AttachDisconnect" or "AttachQuit";
        bool directAppAction=command is "AddDirectApplication" or "RemoveDirectApplication";
        var fields=directAppAction?new[]{"version","command","expected_version","path"}:attachedAction?new[]{"version","command","expected_version"}:command is "Login" or "LoginRemembered"?new[]{"version","command","username","password"}:command=="ConfirmDevice"?new[]{"version","command","device_name","confirm"}:command=="DeleteDevice"?new[]{"version","command","device_id"}:new[]{"version","command"};
        if(value.Count!=fields.Length || fields.Any(field=>!value.ContainsKey(field)))throw new IOException("INVALID_FIELDS");
        if(!directAppAction && command is not ("Status" or "Login" or "LoginRemembered" or "ConfirmDevice" or "Connect" or "Disconnect" or "Quit" or "Logout" or "CheckUuMaintenance" or "RefreshUu" or "Prepare" or "PreferUdp" or "PreferUdpAdaptive" or "PreferUdp8443" or "PreferUdp443" or "PreferUdp51820" or "DeleteDevice" or "StartUdpDiagnostics" or "CancelUdpDiagnostics" or "AttachClient" or "AttachConnect" or "AttachPrepare" or "AttachDisconnect" or "AttachQuit"))throw new IOException("UNKNOWN_COMMAND");
        if((attachedAction || directAppAction) && value["expected_version"]?.GetValue<string>()!=DeviceRegistration.Version)throw new IOException("SERVICE_VERSION_NOT_VERIFIED");
        if((attachedAction || directAppAction) && client is null)throw new IOException("CLIENT_IDENTITY_REQUIRED");
        string selectedPath="";
        if(directAppAction && (value["path"] is not JsonValue path || !path.TryGetValue(out selectedPath!) || selectedPath is null))throw new IOException("INVALID_FIELDS");
        await _gate.WaitAsync(admission);
        bool admitted=false;
        try{
            // A closed/timed-out GUI may withdraw a queued request. Once this
            // point is passed, finish its intent changes under this same gate.
            admission.ThrowIfCancellationRequested();
            admitted=true;
            if(directAppAction || command is "CheckUuMaintenance" or "RefreshUu"){
                bool ready=!Diagnosing && !_shutdown.Task.IsCompleted && _mode=="disconnected" &&
                    !_secret.ConnectIntent && !_secret.RecoveryRequired && NativeGuard.ConfirmedAbsent && !NativeGuard.TunPermitted;
                if(!ready){
                    var refused=Snapshot(false);refused["error"]=directAppAction?"DIRECT_APPS_DISCONNECT_REQUIRED":"UU_REPAIR_DISCONNECT_REQUIRED";return refused;
                }
                if(command=="CheckUuMaintenance")return Snapshot();
            }
            if(directAppAction){
                try{
                    if(client?.ProductWindow!=true || client.Alive()!=true)throw new IOException("CLIENT_WINDOW_NOT_VERIFIED");
                    if(!SessionAuthorized)throw new IOException("LOGIN_REQUIRED");
                    Attach(client);
                    UpdateDirectApplication(selectedPath,command=="AddDirectApplication");
                    return Snapshot();
                }catch(Exception error)when(error is IOException or UnauthorizedAccessException or ArgumentException){
                    var refused=Snapshot(false);refused["error"]=Code(error);return refused;
                }
            }
            if(client is not null && (command=="AttachClient" || attachedAction))Attach(client);
            if(Diagnosing && command is not ("Status" or "CancelUdpDiagnostics" or "AttachDisconnect" or "AttachQuit" or "Disconnect" or "Quit" or "Logout"))throw new IOException("DIAGNOSTIC_BUSY");
            switch(command){
            case "AttachClient":
                // The pipe attachment has authenticated the local client.
                // WAN recovery belongs to the background account refresh.
                if(SessionAuthorized && _state is null && _refreshPending is null)_nextRefresh=default;
                if(client is not null && !SessionAuthorized && !_secret.ConnectIntent && !_secret.RecoveryRequired && NativeGuard.ConfirmedAbsent)
                    _api.WarmDisconnectedRoute();
                break;
            case "DeleteDevice":
                if(!SessionAuthorized)throw new IOException("LOGIN_REQUIRED");
                string deviceId=value["device_id"]?.GetValue<string>()??"";
                if(deviceId.Length!=12 || deviceId.Any(c=>!Uri.IsHexDigit(c)))throw new IOException("INVALID_DEVICE_ID");
                var removed=await _api.Call("device-delete",_secret.Token,new JsonObject{["device_id"]=deviceId});
                if(removed["current"]?.GetValue<bool>()==true){await Disconnect(keepPrepared:false);ForgetLogin();_mode="disconnected";}else{
                    await Refresh();
                    if(!DeviceRegistration.Confirmed(_state)){
                        var enrolledAfterDelete=await _api.Call("enroll",_secret.Token,new JsonObject{["device_name"]=Environment.MachineName,["confirm"]=true});
                        if(!DeviceRegistration.Confirmed(enrolledAfterDelete))throw new IOException("DEVICE_CONFIRMATION_REQUIRED");
                        LoginPolicy.Enrolled(_secret,DateTimeOffset.UtcNow.ToUnixTimeSeconds());_secret.Save();_state=enrolledAfterDelete;_received=DateTimeOffset.UtcNow;_error="";
                    }
                }
                break;
            case "StartUdpDiagnostics":await BeginUdpDiagnostics();break;
            case "CancelUdpDiagnostics":_udpDiagnostics?.Cancel();break;
            case "AttachPrepare":{
                if(!SessionAuthorized || !DeviceRegistration.Confirmed(_state))throw new IOException("LOGIN_REQUIRED");
                if(_secret.ConnectIntent || _secret.RecoveryRequired || _core.Parked || _holderPreparation is not null || client?.ProductWindow!=true || !HasHolderOwner)break;
                if(!NativeGuard.ConfirmedAbsent || NativeGuard.TunPermitted)throw new IOException("DISCONNECT_BEFORE_PREPARING");
                _prepareUntil=default;_prepareMayStartCore=false;
                await StopCore();await AuditStoppedTunnel(EnsureTunnelRemoved,RecoverStoppedTunnel);
                await StopAccountObservation();
                _windowControlled=true;
                _holderCancel=new();
                _holderPreparation=_core.PrepareHolder(_holderCancel.Token);
                _=_holderPreparation.ContinueWith(_=>_wake.Pulse(),CancellationToken.None,TaskContinuationOptions.ExecuteSynchronously,TaskScheduler.Default);
                break;}
            case "Prepare":if(!SessionAuthorized)throw new IOException("LOGIN_REQUIRED");_prepareUntil=DateTimeOffset.UtcNow.AddMinutes(5);_prepareMayStartCore=true;_prepareRetryAfter=default;break;
            case "PreferUdp443":case "PreferUdp51820":case "PreferUdp":case "PreferUdpAdaptive":case "PreferUdp8443":
                if(_secret.ConnectIntent)throw new IOException("DISCONNECT_BEFORE_TRANSPORT_CHANGE");
                if((command is "PreferUdp8443") && !TransportPolicy.Native8443Available(_state))throw new IOException("NATIVE_UDP8443_NOT_AVAILABLE");
                await StopCore();_nativeUdpAttempt=null;_probeFailures=0;_usingBackup=false;
                _secret.NativeUdpAdaptive=command is "PreferUdpAdaptive";
                _secret.NativeUdpPortPreference=command switch{"PreferUdp8443"=>8443,"PreferUdp443"=>443,"PreferUdp51820"=>51820,_=>0};
                _secret.CarrierHintUntil=0;_secret.Save();
                _prepareUntil=default;_prepareMayStartCore=false;_prepareRetryAfter=default;_error="";_failure=null;_connectMs=null;_switchTimings=null;_clickStarted=0;_readyMs=null;break;
            case "Login":case "LoginRemembered":
                if(_secret.ConnectIntent)throw new IOException("DISCONNECT_BEFORE_LOGIN");
                await StopCore();_probeFailures=0;_nativeUdpAttempt=null;
                _stage="ACCOUNT_LOGIN";string username=value["username"]!.GetValue<string>(),password=value["password"]!.GetValue<string>();
                if(username.Length is <3 or >64 || password.Length is <1 or >128)throw new IOException("INVALID_CREDENTIALS");
                // Never reveal an earlier account while a new login/enrollment is pending.
                ForgetLogin();
                void NewIdentity(){
                    byte[] key=RandomNumberGenerator.GetBytes(32),pub=new byte[32];key[0]&=248;key[31]&=127;key[31]|=64;
                    try{X25519.GeneratePublicKey(key,0,pub,0);_secret.PrivateKey=Convert.ToBase64String(key);_secret.PublicKey=Convert.ToBase64String(pub);_secret.Save();}
                    finally{CryptographicOperations.ZeroMemory(key);CryptographicOperations.ZeroMemory(pub);}
                }
                if(_secret.PrivateKey.Length==0)NewIdentity();
                var login=await LoginAdmission.Run((action,token,body)=>{
                    _stage=action=="authenticate"?"ACCOUNT_AUTHENTICATE":"DEVICE_ADMISSION";
                    return _api.Call(action,token,body);
                },()=>_secret.PublicKey,NewIdentity,username,password,Environment.MachineName);
                ClearRecentAccount();_secret.Token=login["token"]!.GetValue<string>();login.Remove("token");LoginPolicy.Start(_secret,login["token_expires_at"]!.GetValue<long>(),command=="LoginRemembered",username,DateTimeOffset.UtcNow.ToUnixTimeSeconds());_interactiveAuthenticated=true;_secret.GuiAuthenticated=true;_secret.Save();_state=login;_received=DateTimeOffset.UtcNow;_error=login["admission_error"]?.GetValue<string>()??"";_failure=null;_mode="disconnected";_prepareUntil=default;_prepareMayStartCore=false;_prepareRetryAfter=default;break;
            case "ConfirmDevice":{
                if(_secret.ConnectIntent)throw new IOException("DISCONNECT_BEFORE_ENROLLMENT");
                if(!SessionAuthorized)throw new IOException("LOGIN_REQUIRED");
                if(_secret.RecoveryRequired)throw new IOException("RECOVERY_REQUIRED");
                if(value["confirm"] is not JsonValue confirmation || !confirmation.TryGetValue<bool>(out bool confirmed) || !confirmed)throw new IOException("DEVICE_CONFIRMATION_REQUIRED");
                string name=value["device_name"]?.GetValue<string>()?.Trim() ?? "";
                if(name.Length is <1 or >80 || name.Any(char.IsControl))throw new IOException("INVALID_NAME");
                _stage="DEVICE_CONFIRMATION";
                var registered=await _api.Call("enroll",_secret.Token,new JsonObject{["device_name"]=name,["confirm"]=true});
                if(!DeviceRegistration.Confirmed(registered))throw new IOException("DEVICE_CONFIRMATION_REQUIRED");
                LoginPolicy.Enrolled(_secret,DateTimeOffset.UtcNow.ToUnixTimeSeconds());_secret.Save();_state=registered;_received=DateTimeOffset.UtcNow;_error="";_failure=null;_mode="disconnected";_prepareUntil=default;_prepareMayStartCore=false;_prepareRetryAfter=default;
                break;
            }
            case "AttachConnect":case "Connect":{
                _prepareRetryAfter=default;
                var commandStarted=System.Diagnostics.Stopwatch.GetTimestamp();
                var timer=System.Diagnostics.Stopwatch.StartNew();_connectMs=null;
                _switchTimings=new JsonObject{
                    ["adapter_preparing_at_click"]=_holderPreparation is {IsCompleted:false},
                    ["adapter_parked_at_click"]=_core.StrictParked};
                if(!SessionAuthorized)throw new IOException("LOGIN_REQUIRED");
                // A parked peer has no lease, handshake or continuing account
                // observations. Acquire an authoritative policy on every reuse.
                if(_core.WasParked || _holderPreparation is not null || (!_secret.ConnectIntent && _windowControlled) || _state is null){
                    await Refresh();
                    if(_holderPreparation is not null){
                        // Authorization can overlap any local PnP already in flight.
                        // Receipt/audit failures fully clean the holder before a cold start.
                        try{await JoinHolderPreparation();}catch(IOException)when(!NativeGuard.TunPresent){}
                    }
                    if(!ActivePolicy() && _core.Parked)await StopCore();
                }
                if(command=="AttachConnect" && client!.Alive()!=true)throw new IOException("CLIENT_WINDOW_CLOSED");
                if(!DeviceRegistration.Confirmed(_state))throw new IOException("DEVICE_CONFIRMATION_REQUIRED");
                if(_secret.RecoveryRequired)throw new IOException("RECOVERY_REQUIRED");
                if(_core.Running && _mode=="connected" && _secret.ConnectIntent)break;
                if(_secret.ConnectIntent && _core.Running && NativeGuard.TunPermitted){_nextProbe=default;break;}
                _windowControlled=command=="AttachConnect" && client?.ProductWindow==true;
                _clickStarted=commandStarted;_readyMs=null;
                bool warm=WarmReady;
                bool reusable=_secret.DirectApplications.Length==0 && _core.Running && !_core.Parked && !_core.TunActive && ActivePolicy() && _runningProfile==Profile();
                if(!_secret.ConnectIntent && !reusable && !_core.Parked){await StopCore();_probeFailures=0;}
                using var uuMaintenance=UuAclRepair.AcquireMaintenance();
                if(_carriers.Observe(CarrierMemory.Scope(_state))){_usingBackup=false;if(!_core.Parked)await StopCore();_probeFailures=0;warm=false;reusable=false;}
                long signatureChecks=UuDiscovery.SignatureVerificationCount;
                _stage="UU_DISCOVERY";var inventory=UuDiscovery.Discover();_uuInventory=inventory;_switchTimings["uu_discovery_ms"]=timer.ElapsedMilliseconds;
                _switchTimings["uu_signature_verifications"]=UuDiscovery.SignatureVerificationCount-signatureChecks;
                // An empty verified list uses the ordinary protected route.
                // Process exceptions are part of the prepared configuration.
                if(reusable && !_secret.UuPaths.SequenceEqual(inventory.Paths,StringComparer.OrdinalIgnoreCase)){await StopCore();warm=false;reusable=false;}
                _secret.UuPaths=inventory.Paths;_secret.ConnectIntent=true;_secret.Save();_switchTimings["state_saved_ms"]=timer.ElapsedMilliseconds;
                bool parallelProtection=!warm && !reusable && ActivePolicy();
                if(!parallelProtection){_stage="GUARD_INSTALL";NativeGuard.Apply(_secret.UuPaths);_mode="protected";_switchTimings["guard_installed_ms"]=timer.ElapsedMilliseconds;}
                if(!warm && !reusable){
                    // AttachClient/normal presence just obtained an authoritative
                    // account snapshot. Reuse the same bounded active-policy
                    // proof already required by warm activation, rather than
                    // paying for another identical WAN round trip.
                    if(!ActivePolicy())await Refresh();
                    await StartCore(guardInstalled:!parallelProtection,overlapProtection:parallelProtection);
                }
                else{
                    _stage="TUN_ACTIVATE";await _core.Activate();_switchTimings["tun_active_ms"]=timer.ElapsedMilliseconds;_stage="TUN_AUTHORIZE";
                    NativeGuard.AuthorizeTun(_core.Pid);
                    if(warm){MarkConnected();_error="";_failure=null;}
                    _nextProbe=default;
                }
                _connectMs=timer.ElapsedMilliseconds;_switchTimings["complete_ms"]=_connectMs;
                if(command=="AttachConnect" && _probePending is Task<long> firstProbe){
                    // The pending task verifies both configured address families.
                    // Consume the same generation-bound proof used by Run, then
                    // return its real state without a GUI polling round trip.
                    // Slow or silent networks must not keep the command gate
                    // and the GUI Disconnect button waiting for the full probe
                    // retry budget. Leave the same pending proof to Run.
                    await Task.WhenAny(firstProbe,Task.Delay(750));
                    if(firstProbe.IsCompleted)await CompleteEgressProbe();
                    _switchTimings["initial_probe_ms"]=timer.ElapsedMilliseconds;
                }
                break;}
            case "AttachDisconnect":await EndUdpDiagnostics();await Disconnect(keepPrepared:client?.ProductWindow==true && HasHolderOwner);break;
            case "Disconnect":await EndUdpDiagnostics();await Disconnect(keepPrepared:false);break;
            case "AttachQuit":
                if(DetachWindow(client!)){var detached=Snapshot();detached["window_detached"]=true;return detached;}
                goto case "Quit";
            case "Quit":await EndUdpDiagnostics();await Disconnect(keepPrepared:false);if(_secret.RememberLoginUntil==0)ForgetLogin();break;
            case "Logout":
                await EndUdpDiagnostics();await Disconnect(keepPrepared:false);
                _prepareUntil=default;await StopCore();
                if(_secret.Token.Length>0){try{await _api.Call("logout",_secret.Token,new JsonObject());}catch{ /* expire remotely; locally erase bearer regardless */ }}
                ForgetLogin();break;
            case "RefreshUu":
                using(UuAclRepair.AcquireMaintenance()){
                    _stage="UU_DISCOVERY";
                    var found=UuDiscovery.Discover();
                    if(!_secret.UuPaths.SequenceEqual(found.Paths,StringComparer.OrdinalIgnoreCase)){
                        // An empty adapter has no loaded routing configuration.
                        if(_core.Running && !_core.Parked && _holderPreparation is null)await StopCore();
                        _secret.UuPaths=found.Paths;_secret.Save();
                    }
                    _uuInventory=found;_prepareRetryAfter=default;
                    if(_error is "UU_TRUST_NOT_VERIFIED" or "UU_SIGNATURE_OR_DIRECTORY_CHANGED" or "UU_TRUST_CHANGED_REFRESH_REQUIRED" or "UU_MAINTENANCE_BUSY"){
                        _error="";_failure=null;
                    }
                }
                break;
            }
            var response=Snapshot();
            if(_manageClientLifetime && (command is "Disconnect" or "AttachDisconnect" or "AttachQuit" or "Quit") && !_secret.ConnectIntent && !_core.Running && !_secret.RecoveryRequired)
                response["shutdown_after_response"]=true;
            return response;
        }catch(OperationCanceledException)when(!admitted && admission.IsCancellationRequested){throw;}
        catch(Exception e){if(e is ApiException && e.Message is "LOGIN_REQUIRED" or "DEVICE_REVOKED"){ForgetLogin();await StopCore();}Failed(e);if(!_secret.ConnectIntent)_prepareRetryAfter=DateTimeOffset.UtcNow.AddSeconds(30);if(_secret.ConnectIntent){if(!NativeGuard.Active)await _core.Stop();_latency=null;_mode="protected";}return Snapshot(false);}
        finally{_gate.Release();if(command is not ("Status" or "CheckUuMaintenance"))_wake.Pulse();}
    }

    private void UpdateDirectApplication(string path,bool add)
    {
        var previous=_secret.DirectApplications;
        if(add)path=DirectApplicationLease.Normalize(path);
        var remaining=previous.Where(app=>!StringComparer.OrdinalIgnoreCase.Equals(app.Path,path)).ToArray();
        if(add){
            if(remaining.Length>=DirectApplicationLease.Limit)throw new IOException("DIRECT_APPS_LIMIT_REACHED");
            using var lease=new DirectApplicationLease(path);
            remaining=[..remaining,lease.Application];
        }else if(remaining.Length==previous.Length)return;
        _secret.DirectApplications=remaining;
        try{_secret.Save();}catch{_secret.DirectApplications=previous;throw;}
    }
    private JsonObject? _disconnectTimings;
    private async Task Disconnect(bool keepPrepared=false)
    {
        // Off may retain an already-audited dormant core, but never schedules
        // a replacement core or new repeated UU checks after that core exits.
        _prepareMayStartCore=false;_prepareRetryAfter=default;_prepareUntil=default;
        var timer=System.Diagnostics.Stopwatch.StartNew();_disconnectTimings=new JsonObject();
        try{
            _stage="DISCONNECT";
            if(keepPrepared)await StopAccountObservation();
            _disconnectTimings["account_observation_stopped_ms"]=timer.ElapsedMilliseconds;
            bool keep=keepPrepared && !_secret.RecoveryRequired && SessionAuthorized && DeviceRegistration.Confirmed(_state) &&
                _state?["account"]?["status"]?.GetValue<string>()=="active" && _core.Running && _core.StandbyCapable;
            _stage="DISCONNECT_DEACTIVATE";
            if(keep){
                try{
                    InvalidateProof();await _core.Park();
                    if(!HasHolderOwner){keep=false;await StopCore();}
                }catch(Exception error)when(error is IOException or TimeoutException or OperationCanceledException or InvalidOperationException or UnauthorizedAccessException){keep=false;await StopCore();}
            }else await StopCore();
            _disconnectTimings["core_stopped_ms"]=timer.ElapsedMilliseconds;
            _stage="DISCONNECT_AUDIT";
            keep=await AuditDisconnectedTunnel(keep,StopCore);
            _disconnectTimings["tunnel_audited_ms"]=timer.ElapsedMilliseconds;
            _stage="DISCONNECT_STATE";
            _secret.ConnectIntent=false;_secret.RecoveryRequired=false;
            // Keep only the already-authoritative 20s proof in SYSTEM DPAPI.
            // The same live GUI may reconnect without a duplicate WAN state
            // read after this backend fully exits. New GUI/expired proof cannot.
            ClearRecentAccount();
            if(SessionAuthorized && ActivePolicy()){
                _secret.RecentAccountState=(JsonObject)_state!.DeepClone();
                _secret.RecentAccountScope=RecentAccountProof.Scope(_secret.Token);
            }
            _secret.Save();
            _disconnectTimings["state_saved_ms"]=timer.ElapsedMilliseconds;
            _stage="DISCONNECT_GUARD_CLEAR";
            NativeGuard.Clear();_mode="disconnected";_error="";_latency=null;_failure=null;_stage="IDLE";_probeFailures=0;
            _windowControlled=keep;_nativeUdpAttempt=null;_carrierStarted=0;_runningAddress="";_coreStartedAt=0;
            _connectMs=null;_readyMs=null;_clickStarted=0;_switchTimings=null;
            _disconnectTimings["complete_ms"]=timer.ElapsedMilliseconds;
        }catch(Exception error){
            _secret.ConnectIntent=true;_secret.RecoveryRequired=true;_secret.Save();
            try{NativeGuard.Apply(_secret.UuPaths.Where(UuDiscovery.Trusted).ToArray());}catch{}
            _mode="recovery";throw new IOException("RECOVERY_REQUIRED",error);
        }
    }
    // A dormant core is a reconnect optimization, not a prerequisite for Off.
    // If its adapter fails the full inactivity audit, close our core and require
    // complete adapter removal before committing Off or clearing any guard.
    internal static async Task<bool> AuditDisconnectedTunnel(bool keep,Func<Task> stopCore)
    {
        if(keep){
            try{await EnsureTunnelInactive();return true;}
            catch(IOException error)when(error.Message=="OWNED_TUNNEL_CLEANUP_NOT_VERIFIED"){
                await stopCore();
            }
        }
        await AuditStoppedTunnel(EnsureTunnelRemoved,RecoverStoppedTunnel);return false;
    }
    // An owned orphan is recoverable by this SYSTEM service without another UAC
    // prompt. Keep the guard until the receipt-bound helper and final audit pass.
    private static Task RecoverStoppedTunnel()=>RecoverStoppedTunnel(CancellationToken.None);
    internal static Task RecoverStoppedTunnel(CancellationToken cancel)=>NativeGuard.Active?TunReceipt.RecoverOrphan(cancel):TunReceipt.RecoverDormantOrphan(cancel);
    internal static async Task AuditStoppedTunnel(Func<Task> audit,Func<Task> recover)
    {
        try{await audit();return;}
        catch(IOException error)when(error.Message=="OWNED_TUNNEL_REMOVAL_NOT_VERIFIED"){}
        await recover();
        await audit();
    }
    internal static async Task EnsureTunnelInactive()
    {
        for(int i=0;i<30;i++){
            if(TunnelInactive() && (!NetworkInterface.GetAllNetworkInterfaces().Any(n=>n.Name=="OracleProxy") || NativeGuard.TunDormant))return;
            await Task.Delay(100);
        }
        throw new IOException("OWNED_TUNNEL_CLEANUP_NOT_VERIFIED");
    }
    // Only the already-running private core can retain a dormant adapter. A new
    // core must never adopt an unrelated/stale adapter merely by its name.
    // Managed adapter descriptions are diagnostic metadata. Require a successful
    // native interface-table query with no fixed-alias row, regardless of state.
    internal static async Task EnsureTunnelRemoved()
    {
        for(int i=0;i<30;i++){
            if(!NativeGuard.TunPresent)return;
            await Task.Delay(100);
        }
        throw new IOException("OWNED_TUNNEL_REMOVAL_NOT_VERIFIED");
    }
    internal static bool TunnelInactive()=>!NetworkInterface.GetAllNetworkInterfaces().Any(n=>n.Name=="OracleProxy" &&
        (n.OperationalStatus==OperationalStatus.Up || n.GetIPProperties().UnicastAddresses.Any(a=>!a.Address.IsIPv6LinkLocal)));
    private JsonObject Snapshot(bool ok=true)
    {
        // Local TUN interface octets, not the delayed server billing totals.
        // Missing/stopped interfaces produce no sample rather than a false zero.
        JsonObject? traffic=null;
        bool guardActive=_secret.ConnectIntent && NativeGuard.Active;
        bool tunPermitted=_secret.ConnectIntent && NativeGuard.TunPermitted;
        if(_secret.ConnectIntent && _core.Running && tunPermitted){
            try{
                var nic=NetworkInterface.GetAllNetworkInterfaces().FirstOrDefault(n=>n.Name=="OracleProxy" && n.OperationalStatus==OperationalStatus.Up);
                if(nic is not null){var stats=nic.GetIPv4Statistics();traffic=new(){["sample_ms"]=Environment.TickCount64,["rx_bytes"]=stats.BytesReceived,["tx_bytes"]=stats.BytesSent};}
            }catch(NetworkInformationException){}catch(System.Net.Sockets.SocketException){}
        }
        return new(){["adapter_parked"]=_core.StrictParked,["adapter_preparing"]=_holderPreparation is {IsCompleted:false},["service_worker_minimum"]=ServiceThreads.Minimum,["service_worker_threads"]=ThreadPool.ThreadCount,["core_start_timings"]=_core.StartTimings,["egress_probe_protocol"]=_core.ProbeProtocol,["recent_account_proof_restored"]=_recentAccountRestored,["tun_route_mask"]=_core.TunActive?NativeGuard.RouteMask:0,["transport_private_address"]=_state is null?"":EndpointCatalog.PrivateAddress(_state,_core.Running && !_core.Parked?_runningAddress:TransportPolicy.IngressAddress(EffectiveState())),["transport_port"]=_core.Running?_core.NativePort:null,["network_endpoints"]=EndpointCatalog.Display(_state),["udp_diagnostics_available"]=_state?["udp_diagnostics_available"]?.DeepClone(),["udp_diagnostic"]=_udpDiagnostics?.Snapshot(),["login_authenticated"]=SessionAuthorized,["login_remembered_until"]=SessionAuthorized?_secret.RememberLoginUntil:0,["remembered_username"]=SessionAuthorized?_secret.RememberedUsername:"",["registration"]=_state?["registration"]?.DeepClone(),["devices"]=_state?["devices"]?.DeepClone(),["device_registered"]=DeviceRegistration.Confirmed(_state),["traffic"]=traffic,["verified_exit_ip"]=_mode=="connected" && _verifiedGeneration==_generation && tunPermitted?_core.VerifiedIPv4:null,["ok"]=ok,["schema"]=1,["mode"]=_secret.RecoveryRequired || (_secret.ConnectIntent && !guardActive)?"recovery":_mode=="connected" && !tunPermitted?"protected":_mode,["error"]=_error,["intent"]=_secret.ConnectIntent,["guard"]=guardActive,["latency_ms"]=_latency,["received_at"]=_received==default?null:_received.ToUnixTimeSeconds(),["observed_at"]=_state?["observed_at"]?.DeepClone(),["account"]=SessionAuthorized?_state?["account"]?.DeepClone():null,["period"]=_state?["period"]?.DeepClone(),["uu_verified_programs"]=_secret.UuPaths.Length,
        ["ipv6_policy"]=_state?["tunnel"]?["ipv6_policy"]?.DeepClone(),["verified_exit_ipv6"]=_mode=="connected" && _verifiedGeneration==_generation && tunPermitted && _state?["tunnel"]?["ipv6_policy"]?.GetValue<string>()=="tunnel"?"2603:c020:c015:8100::10":null,
        ["transport_address"]=_state is null?"":_core.Running && !_core.Parked?_runningAddress:TransportPolicy.IngressAddress(EffectiveState()),["native_udp_adaptive"]=_secret.NativeUdpAdaptive,["native_udp_port_preference"]=_secret.NativeUdpPortPreference,["native_udp_ports"]=_state?["tunnel"]?["native_udp_ports"]?.DeepClone(),["native_udp_8443_available"]=TransportPolicy.Native8443Available(_state),["carrier_stage"]=_core.CarrierStage,["failure"]=_failure?.DeepClone(),["connection_stage"]=_stage,["core_stage"]=_core.SafeStage,["core_pid"]=_core.Pid,["tun_permitted"]=tunPermitted,["transport"]="wireguard-udp",
        ["server_handshake_at"]=_state?["device"]?["handshake_at"]?.DeepClone(),["peer_rx_bytes"]=_state?["device"]?["usage"]?["rx"]?.DeepClone(),["peer_tx_bytes"]=_state?["device"]?["usage"]?["tx"]?.DeepClone(),
        ["native_udp_attempt"]=_nativeUdpAttempt?.DeepClone(),["native_udp_selected_port"]=_core.NativePort,["client_handshake_reply"]=_core.HandshakeReplyReceived,["quick_ready"]=WarmReady,["preparing"]=Preparing,["verified_at"]=_verified==default?null:_verified.ToUnixTimeSeconds(),["connect_switch_ms"]=_connectMs,["click_to_ready_ms"]=_readyMs,["switch_timings"]=_switchTimings?.DeepClone(),["disconnect_timings"]=_disconnectTimings?.DeepClone(),
        ["product_version"]=typeof(VpnRuntime).Assembly.GetCustomAttributes(typeof(System.Reflection.AssemblyInformationalVersionAttribute),false).OfType<System.Reflection.AssemblyInformationalVersionAttribute>().FirstOrDefault()?.InformationalVersion,
        ["direct_applications"]=new JsonArray((SessionAuthorized?_secret.DirectApplications:[]).Select(app=>(JsonNode?)new JsonObject{
            ["path"]=app.Path,["status"]=tunPermitted && _core.TunActive?(_core.UsesDirectApplication(app.Path)?"active":"unavailable"):"saved"}).ToArray()),
        ["uu_candidates"]=_uuInventory?.Candidates,["uu_rejected"]=_uuInventory?.Rejected,
        ["uu_discovery_verified"]=_uuInventory?.Paths.Length,
        ["uu_diagnostics"]=new JsonArray((_uuInventory?.Issues ?? []).Select(issue=>(JsonNode?)new JsonObject{["path"]=issue.Path,["code"]=issue.Code,["detail"]=issue.Detail}).ToArray())};
    }
    private static string Code(Exception e)=>e.Message.Length<=80 && e.Message.All(c=>c is >= 'A' and <= 'Z' or >= '0' and <= '9' or '_')?e.Message:"SERVICE_OPERATION_FAILED";
    internal void BeginStop(){_udpDiagnostics?.Cancel();_api.Cancel();_core.Cancel();}
    public void Dispose(){_refreshCancel?.Dispose();_holderCancel?.Dispose();if(_udpDiagnostics is not null){try{_udpDiagnostics.Stop().GetAwaiter().GetResult();}catch{} _udpDiagnostics.Dispose();}_core.Dispose();_api.Dispose();_gate.Dispose();_wake.Dispose();}
}
