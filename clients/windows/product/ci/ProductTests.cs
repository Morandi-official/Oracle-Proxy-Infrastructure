using System.Security.AccessControl;
// Non-shipped disposable Windows SCM/packet fixture. Never accesses production
// accounts or Oracle. Dedicated opt-in Oracle acceptance is in OracleAcceptance.cs.
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.IO.Pipes;
using System.Text;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.ServiceProcess;
using System.Text.Json.Nodes;
using Org.BouncyCastle.Math.EC.Rfc7748;
using OracleProxy.Product;

internal static class ProductTests
{
    internal const string Name="OracleProxyCandidateFixture";
    internal static string Root=>Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),Name);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl,CharSet=CharSet.Unicode)]private delegate uint Apply(string service,string core,string uu,ulong luid,uint corePid);
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]private delegate uint Clear();
    private static readonly List<string> Evidence=[];
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string,int> CoreEvents=new();
    private static void Require(bool condition,string message){if(!condition)throw new IOException(message);Evidence.Add(message+"=PASS");}
    [STAThread]internal static int Main(string[] args)
    {
        if(args.Length==3 && args[0]=="--uu-path-protection-self-test")return UuPathProtectionTests.Run(args[1],args[2]);
        if(args.SequenceEqual(new[]{"--uu-trust-signed"}))return UuTrustSigned();
        if(args.SequenceEqual(new[]{"--uu-maintenance-probe"})){
            if(!Platform.IsAdmin)return 3;
            try{using var lease=UuAclRepair.AcquireMaintenance();return 0;}
            catch(IOException error) when(error.Message=="UU_MAINTENANCE_BUSY"){return 4;}
        }
        if(args.SequenceEqual(new[]{"--lifetime-controller"}))return OracleAcceptance.LifetimeController().GetAwaiter().GetResult();
        if(args.SequenceEqual(new[]{"--live-udp-parked-snapshot"}))return OracleAcceptance.CheckParkedGui().GetAwaiter().GetResult();
        if(args.SequenceEqual(new[]{"--live-udp-timing-snapshot"}))return OracleAcceptance.PrintLiveTimings().GetAwaiter().GetResult();
        if(args.SequenceEqual(new[]{"--oracle-client"}))return OracleAcceptance.Run().GetAwaiter().GetResult();
        if(args.SequenceEqual(new[]{"--port-monitor"}))return OracleAcceptance.MonitorPorts().GetAwaiter().GetResult();
        if(args.SequenceEqual(new[]{"--udp-loss-self-test"}))return OracleAcceptance.VerifyUdpFaultSession();
        if(args.SequenceEqual(new[]{"--tun-presence-diagnostic"})){
            var value=new JsonArray(NetworkInterface.GetAllNetworkInterfaces().Where(n=>n.Name=="OracleProxy").Select(n=>(JsonNode?)new JsonObject{
                ["name"]=n.Name,["status"]=n.OperationalStatus.ToString(),["type"]=n.NetworkInterfaceType.ToString()}).ToArray());
            Console.WriteLine("DOTNET_TUN_PRESENCE="+value.ToJsonString());return 0;
        }
        if(args.Length==2 && args[0]=="--bootstrap-scm-probe"){
            if(Platform.IsAdmin || Platform.IsSystem)return 2;
            bool expected=false;
            using var deadline=new CancellationTokenSource(TimeSpan.FromSeconds(12));
            try{
                ServiceBootstrap.Ensure("new-candidate",async token=>{
                    try{return await ControlPipe.Send("Status",null,null,token);}
                    catch(IOException error){
                        Console.WriteLine("SCM_PROBE_CODE="+error.Message);
                        expected=args[1]=="absent"?error.Message=="SERVICE_ABSENT":error.Message=="SERVICE_START_REQUIRES_ELEVATION";
                        throw;
                    }
                },_=>throw new IOException("ELEVATION_BOUNDARY_REACHED"),deadline.Token).GetAwaiter().GetResult();
            }catch(IOException error)when(error.Message=="ELEVATION_BOUNDARY_REACHED"){Console.WriteLine("SCM_PROBE_BOUNDARY="+expected);return expected?0:1;}
            catch(Exception error){Console.WriteLine("SCM_PROBE_ERROR_TYPE="+error.GetType().Name+";HRESULT="+error.HResult.ToString("X8"));return 1;}
            return 1;
        }
        if(args.SequenceEqual(new[]{"--ui-self-test"}))return UiOnMessageLoop();
        if(args.SequenceEqual(new[]{"--public-account-pinned-probe"})){
            using var deadline=new CancellationTokenSource(TimeSpan.FromSeconds(26));
            AccountApi.VerifyPublicPinnedRoute(deadline.Token).GetAwaiter().GetResult();
            Console.WriteLine("PINNED_TCP_AUTHENTICATE_ROUTE_TLS_AND_ANONYMOUS_POST=PASS");return 0;
        }
        if(args.SequenceEqual(new[]{"--service-worker-self-test"}))return ServiceWorkerBudget().GetAwaiter().GetResult();
        if(args.SequenceEqual(new[]{"--probe-self-test"}))return ProbeDeadlines().GetAwaiter().GetResult();
        if(args.SequenceEqual(new[]{"--native-denial"})){
            IntPtr module=NativeLibrary.Load(Platform.Guard);return Marshal.GetDelegateForFunctionPointer<Clear>(NativeLibrary.GetExport(module,"OpGuardClear"))()==5?0:1;
        }
        if(args.SequenceEqual(new[]{"--nonowner-pipe"})){
            try{ControlPipe.Send("Status").GetAwaiter().GetResult();return 1;}
            catch(UnauthorizedAccessException){return 0;}catch{return 2;}
        }
        if(args.SequenceEqual(new[]{"--rogue-pipe"}))return RoguePipe().GetAwaiter().GetResult();
        if(args.SequenceEqual(new[]{"--malformed-pipe"}))return MalformedPipe().GetAwaiter().GetResult();
        if(args.SequenceEqual(new[]{"--owner-control"})){
            if(Platform.IsAdmin || Platform.IsSystem)return 2;
            bool cacheDenied=false;try{Directory.GetFiles(Platform.BundleCache);}catch(UnauthorizedAccessException){cacheDenied=true;}
            if(!cacheDenied)return 2;
            try{var refresh=ControlPipe.Send("RefreshUu").GetAwaiter().GetResult();var off=ControlPipe.Send("Disconnect").GetAwaiter().GetResult();return refresh["ok"]?.GetValue<bool>()==true && off["mode"]?.GetValue<string>()=="disconnected"?0:1;}catch{return 1;}
        }
        if(args.SequenceEqual(new[]{"--owner-protected"})){
            try{var state=ControlPipe.Send("Status").GetAwaiter().GetResult();return state["mode"]?.GetValue<string>()=="recovery" && state["guard"]?.GetValue<bool>()==true && state["error"]?.GetValue<string>()=="STATE_MISSING_RECOVERY_REQUIRED"?0:1;}catch{return 1;}
        }
        if(args.SequenceEqual(new[]{"--owner-status"})){
            try{var state=ControlPipe.Send("Status").GetAwaiter().GetResult();return state["mode"]?.GetValue<string>()=="disconnected"?0:1;}catch{return 1;}
        }
        if(args.SequenceEqual(new[]{"--uu-maintenance-off-check"})){
            var state=ControlPipe.Send("CheckUuMaintenance").GetAwaiter().GetResult();
            return state["ok"]?.GetValue<bool>()==true && state["intent"]?.GetValue<bool>()==false &&
                state["mode"]?.GetValue<string>()=="disconnected" && state["shutdown_after_response"] is null?0:1;
        }
        if(!Platform.IsSystem || !File.Exists(Path.Combine(Root,"authorized")))return 3;
        if(args.SequenceEqual(new[]{"--uu-route-probe"}))return Tcp().GetAwaiter().GetResult()?0:1;
        if(args.SequenceEqual(new[]{"--verify-recovered"})){
            var value=DurableState.Load();string digest=Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value.PublicKey)));
            bool valid=!value.ConnectIntent && !value.RecoveryRequired && value.Token=="" && value.PrivateKey.Length==44 && digest==File.ReadAllText(Path.Combine(Root,"public-sha256")) && !NativeGuard.Active && !NativeGuard.TunPresent;
            File.WriteAllText(Path.Combine(Root,"recovery-verified"),valid?"KEY_AND_SAFE_OFF_PRESERVED":"FAIL");return valid?0:1;
        }
        if(args.SequenceEqual(new[]{"--oracle-watchdog"})){Thread.Sleep(TimeSpan.FromMinutes(13));Rescue();return 0;}
        if(args.SequenceEqual(new[]{"--watchdog"})){
            Thread.Sleep(TimeSpan.FromMinutes(4));Rescue();return 0;
        }
        if(args.SequenceEqual(new[]{"--rescue"})){Rescue();return 0;}
        if(args.SequenceEqual(new[]{"--service"})){ServiceBase.Run(new Fixture());return 0;}
        if(args.SequenceEqual(new[]{"--uu-network-service"})){ServiceBase.Run(new Fixture(()=>Run(uuOnly:true)));return 0;}
        if(args.SequenceEqual(new[]{"--recovery-service"})){ServiceBase.Run(new Fixture(RunRecoveryOnly));return 0;}
        if(args.SequenceEqual(new[]{"--park-service"})){ServiceBase.Run(new Fixture(RunParkedOffline));return 0;}
        return 2;
    }
    private static async Task<int> ServiceWorkerBudget()
    {
        ThreadPool.GetMinThreads(out int before,out int beforeIo);ThreadPool.GetMaxThreads(out int max,out int maxIo);
        ServiceThreads.Prepare();
        ThreadPool.GetMinThreads(out int after,out int afterIo);ThreadPool.GetMaxThreads(out int afterMax,out int afterMaxIo);
        if(after<Math.Max(before,8) || afterIo!=beforeIo || max!=afterMax || maxIo!=afterMaxIo)return 1;
        using var release=new ManualResetEventSlim();using var entered=new CountdownEvent(3);
        var readers=Enumerable.Range(0,3).Select(_=>Task.Run(()=>{entered.Signal();release.Wait();})).ToArray();
        try{
            // Model two redirected synchronous pipe reads plus one blocking WFP
            // call. A fourth ordinary continuation must not wait for starvation
            // hill-climbing to notice an occupied low-core worker pool.
            if(!entered.Wait(TimeSpan.FromSeconds(3)))return 1;
            var watch=Stopwatch.StartNew();
            await Task.Run(()=>{}).WaitAsync(TimeSpan.FromSeconds(1));
            if(watch.ElapsedMilliseconds>=1000)return 1;
            Console.WriteLine("LOW_CORE_BLOCKING_READERS_AND_GUARD_RETAIN_PROMPT_CONTROL_CONTINUATIONS=PASS");
            Console.WriteLine("LOW_CORE_QUEUED_CONTINUATION_MS="+watch.ElapsedMilliseconds);
            return 0;
        }finally{release.Set();await Task.WhenAll(readers);}
    }
    private sealed class SlowTrace(bool correct) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,CancellationToken token){
            await Task.Delay(4200,token);
            return new HttpResponseMessage(HttpStatusCode.OK){Content=new StringContent(correct?"ip=152.67.156.100\n":"ip=192.0.2.1\n")};
        }
    }
    private sealed class IgnoringCancellationTrace : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,CancellationToken token){
            await Task.Delay(8000);
            return new HttpResponseMessage(HttpStatusCode.OK){Content=new StringContent("ip=152.67.156.100\n")};
        }
    }
    private sealed class StalledTrace : HttpMessageHandler
    {
        private int _requests;
        internal int Requests=>Volatile.Read(ref _requests);
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,CancellationToken token){
            if(Interlocked.Increment(ref _requests)==1)await Task.Delay(Timeout.Infinite,token);
            return new HttpResponseMessage(HttpStatusCode.OK){Content=new StringContent("ip=152.67.156.100\n")};
        }
    }
    private static async Task<int> ProbeDeadlines()
    {
        await LoginAdmissionTests.Run();
        await InitialProbeRaceTests.Run();
        if(!ColdHandshakeRetryPolicy())return 1;
        if(!await OrphanLogDrain(false) || !await OrphanLogDrain(true))return 1;
        Console.WriteLine("ORPHAN_STDERR_DRAINS_LARGE_UNKNOWN_OR_INVALID_LOGS_WITHOUT_PREFIX_MATCH_OR_EARLY_EXIT=PASS");
        foreach(string reason in new[]{"DORMANT_ROUTE_PROTOCOL_NOT_LOCAL","DORMANT_ROUTE_NEXT_HOP_UNSAFE","DORMANT_ROUTE_DESTINATION_UNSAFE",
            "PARK_BINDINGS_LOAD_FAILED","PARK_BINDINGS_RESTORE_FAILED","PARK_RESTORE_ACCESS_DENIED",
            "PARK_RESTORE_LOCK_BUSY","PARK_RESTORE_REBOOT_REQUIRED","PARK_RESTORE_OWNER",
            "PARK_RESTORE_IDENTITY","PARK_RESTORE_PNP","PARK_RESTORE_DRIFT","PARK_RESTORE_READBACK","PARK_RESTORE_JOURNAL_INVALID","PARK_RESTORE_INVALID_STATE",
            "DORMANT_DEVICE_PRESENT_STARTED","DORMANT_DEVICE_PRESENT_STOPPED","DORMANT_DEVICE_PRESENT_PROBLEM","DORMANT_DEVICE_SETUP_PRESENT","DORMANT_DEVICE_JOURNAL_MISSING","DORMANT_DEVICE_JOURNAL_INVALID","DORMANT_DEVICE_OWNER","DORMANT_DEVICE_FRESH_MISMATCH","DORMANT_DEVICE_QUERY_FAILED",
            "DORMANT_DEVICE_FRESH_COMPONENTS","DORMANT_DEVICE_FRESH_PATH_TOKENS","DORMANT_DEVICE_FRESH_FLAGS","DORMANT_DEVICE_FRESH_UNRECORDED_DISABLED","DORMANT_DEVICE_FRESH_ROLLBACK_FAILED","DORMANT_DEVICE_FRESH_READBACK","DORMANT_DEVICE_FRESH_APPLY","DORMANT_DEVICE_FRESH_IDENTITY",
            "CORE_INPUT_FAILED","CORE_IDENTITY_FAILED","CORE_ADAPTER_RECOVERY_FAILED"}){
            using var exact=new MemoryStream(Encoding.ASCII.GetBytes(reason+"\n"));
            if(await TunReceipt.ReadErrors(exact,CancellationToken.None)!="TUN_OWNER_"+reason)return 1;
            using var untrusted=new MemoryStream(Encoding.ASCII.GetBytes("prefix "+reason+"\n"+reason+" tail\n"));
            if(await TunReceipt.ReadErrors(untrusted,CancellationToken.None) is not null)return 1;
        }
        Console.WriteLine("DORMANT_ROUTE_DIAGNOSTIC_CODES_REQUIRE_EXACT_ALLOWLISTED_LINES=PASS");
        Console.WriteLine("ORPHAN_BINDING_RECOVERY_CODES_REQUIRE_EXACT_ALLOWLISTED_LINES=PASS");
        using var client=new HttpClient(new SlowTrace(true)){Timeout=Timeout.InfiniteTimeSpan};
        bool reply=false;var ready=Task.Run(async()=>{await Task.Delay(500);Volatile.Write(ref reply,true);});
        long elapsed=await EgressProbe.Verify(client,3,()=>Volatile.Read(ref reply),CancellationToken.None);await ready;
        if(elapsed<4000 || elapsed>12000)return 1;
        try{await EgressProbe.Verify(client,3,()=>false,CancellationToken.None);return 1;}catch(IOException error) when(error.Message=="ORACLE_PROBE_TIMEOUT"){}
        using var wrong=new HttpClient(new SlowTrace(false)){Timeout=Timeout.InfiniteTimeSpan};
        try{await EgressProbe.Verify(wrong,3,()=>true,CancellationToken.None);return 1;}catch(IOException error) when(error.Message=="ORACLE_EGRESS_NOT_VERIFIED"){}
        using var ignoring=new HttpClient(new IgnoringCancellationTrace()){Timeout=Timeout.InfiniteTimeSpan};
        var bound=Stopwatch.StartNew();
        try{await EgressProbe.Verify(ignoring,3,()=>false,CancellationToken.None);return 1;}catch(IOException error) when(error.Message=="ORACLE_PROBE_TIMEOUT"){}
        if(bound.Elapsed>TimeSpan.FromSeconds(4))return 1;
        using var stopping=new CancellationTokenSource(100);bound.Restart();
        try{await EgressProbe.Verify(ignoring,3,()=>true,stopping.Token);return 1;}catch(OperationCanceledException)when(stopping.IsCancellationRequested){}
        if(bound.Elapsed>TimeSpan.FromSeconds(1))return 1;
        using var stalled=new StalledTrace();
        using var recovery=new HttpClient(stalled){Timeout=Timeout.InfiniteTimeSpan};
        long recovered=await EgressProbe.Verify(recovery,3,()=>true,CancellationToken.None);
        if(stalled.Requests!=2 || recovered<6000 || recovered>=12000)return 1;
        Console.WriteLine("WG_REPLY_ALLOWS_ONE_STALLED_HTTPS_PROBE_RETRY_WITHIN_TOTAL_DEADLINE=PASS");
        Console.WriteLine("PROBE_IGNORING_HTTP_CANCELLATION_CANNOT_EXCEED_DEADLINE_OR_DELAY_STOP=PASS");
        Console.WriteLine("REAL_ASYNC_SLOW_EXIT_PROBE_RETAINED_ONLY_AFTER_WG_REPLY_AND_REJECTS_WRONG_EXIT=PASS");return 0;
    }
    private static bool ColdHandshakeRetryPolicy()
    {
        // A fresh WG initiation is sent before adapter READY. Model a two-second
        // adapter start, three-second HTTP deadlines, and maximum retry jitter:
        // init 0 / retry 5333 (both lost), next fresh retry 10666 (can recover).
        // This clock is supplied to the production decision, never wall-clock
        // sleeps or a second implementation of the fallback condition.
        var events=new NativeUdpEvidence();
        if(!events.Record("NATIVE_UDP_51820_SEND_INIT") || !events.Record("NATIVE_UDP_51820_INIT_INDEX_123"))return false;
        bool Decide(long age,bool pending,int failures=2,bool verified=false,bool reply=false)=>UdpRetryPolicy.ShouldRetry(verified,reply,events.Snapshot(),failures,age,pending);
        if(Decide(5000,false,1) || UdpRetryPolicy.SilentColdRetry(false,false,events.Snapshot()))return false;
        if(!events.Record("NATIVE_UDP_443_SEND_INIT") || !events.Record("NATIVE_UDP_443_INIT_INDEX_456") || !UdpRetryPolicy.SilentColdRetry(false,false,events.Snapshot()))return false;
        foreach(long age in new[]{7999L,8000,8333,10000,10665,11999})
            if(Decide(age,false) || Decide(age,true))return false;
        if(!events.Record("NATIVE_UDP_51820_SEND_INIT"))return false;
        var silent=events.Snapshot();
        // A silent black hole stops at 12 seconds, even during a fourth HTTP
        // request. It cannot keep opening probes through 14 or 15 seconds.
        foreach(long age in new[]{12000L,12001,13000,15000})
            if(!Decide(age,false) || !Decide(age,true))return false;
        if(Decide(12000,true,1))return false;
        if(!events.Record("NATIVE_UDP_51820_RECV_REPLY"))return false;
        // A reply on retry 2 can keep the current real HTTP/TLS probe alive;
        // HTTP verification, not the carrier READY banner, commits success.
        if(UdpRetryPolicy.SilentColdRetry(false,true,events.Snapshot()) || Decide(10666,true,2,reply:true) || Decide(12000,true,2,reply:true) || Decide(12500,false,0,verified:true,reply:true))return false;
        Console.WriteLine("COLD_WG_RETRY_AFTER_TWO_LOST_FRESH_INITIATIONS_RECOVERS_AT_10666_MS_WITHOUT_EIGHT_SECOND_RESTART=PASS");
        Console.WriteLine("SILENT_COLD_WG_BLACKHOLE_HAS_TWELVE_SECOND_LIMIT_EVEN_WITH_PENDING_PROBE=PASS");
        // Existing verified generations, missing retry evidence, socket errors,
        // and other transports retain their previous pending-probe behavior.
        bool Baseline(JsonObject? evidence,bool verified=false,bool reply=false){
            long limit=8000;
            return !UdpRetryPolicy.SilentColdRetry(verified,reply,evidence)
                && !UdpRetryPolicy.ShouldRetry(verified,reply,evidence,2,limit-1,false)
                && UdpRetryPolicy.ShouldRetry(verified,reply,evidence,2,limit,false)
                && !UdpRetryPolicy.ShouldRetry(verified,reply,evidence,1,15000,false)
                && !UdpRetryPolicy.ShouldRetry(verified,reply,evidence,2,15000,true);
        }
        if(!Baseline(silent,verified:true) || !Baseline(silent,reply:true) || !Baseline(null) || !Baseline(new JsonObject()))return false;
        var one=new NativeUdpEvidence();one.Record("NATIVE_UDP_8443_SEND_INIT");
        if(!Baseline(one.Snapshot()))return false;
        foreach(string error in new[]{"NATIVE_UDP_51820_READ_ERROR_10054","NATIVE_UDP_443_WRITE_ERROR_10040","NATIVE_UDP_8443_SOCKET_BUFFER_ERROR_10022"}){
            var socket=new NativeUdpEvidence();socket.Record("NATIVE_UDP_51820_SEND_INIT");socket.Record("NATIVE_UDP_443_SEND_INIT");
            if(!socket.Record(error) || !Baseline(socket.Snapshot()))return false;
            if(UdpRetryPolicy.ShouldRetry(false,false,socket.Snapshot(),2,10666,false,3) ||
                !UdpRetryPolicy.ShouldRetry(false,false,socket.Snapshot(),2,12000,true,3))return false;
        }
        foreach(var malformed in new JsonObject[]{
            new(){["51820"]=new JsonObject{["tx_initiations"]=2,["sender_indices"]=new JsonArray("123")}},
            new(){["51820"]=new JsonObject{["tx_initiations"]=2,["sender_indices"]=new JsonArray(-1)}},
            new(){["51820"]=new JsonObject{["tx_initiations"]=2,["sender_indices"]=new JsonArray(4294967296UL)}},
            new(){["51820"]=new JsonObject{["tx_initiations"]=2,["sender_indices"]=new JsonArray(1,1)}},
            new(){["51820"]=new JsonObject{["tx_initiations"]=2,["sender_indices"]=new JsonArray(Enumerable.Range(0,17).Select(n=>(JsonNode?)JsonValue.Create(n)).ToArray())}},
            new(){["51820"]=new JsonObject{["sender_indices"]=new JsonArray(1,2)}},
            new(){["22"]=new JsonObject{["tx_initiations"]=2}},
            new(){["51820"]=new JsonObject{["tx_initiations"]=-2}},
            new(){["51820"]=new JsonObject{["tx_initiations"]="2"}},
            new(){["51820"]=new JsonObject{["tx_initiations"]=2,["unknown"]=0}},
            new(){["51820"]=new JsonObject{["tx_initiations"]=2,["rx_responses"]=1}},
            new(){["51820"]=new JsonObject{["tx_initiations"]=2,["last_write_error"]=10040}}
        })if(!Baseline(malformed))return false;
        Console.WriteLine("COLD_RETRY_GRACE_REQUIRES_CURRENT_UNVERIFIED_SILENT_ERROR_FREE_WG_RETRY_EVIDENCE_AND_PRESERVES_OTHER_BASELINES=PASS");
        return true;
    }
    private static async Task<bool> OrphanLogDrain(bool knownReason)
    {
        // A real bounded pipe catches early-return readers: the producer would
        // fill its buffer and hit the deadline instead of silently losing logs.
        using var deadline=new CancellationTokenSource(TimeSpan.FromSeconds(5));
        string name="OracleProxy-Log-"+Guid.NewGuid().ToString("N");
        using var input=new NamedPipeServerStream(name,PipeDirection.In,1,PipeTransmissionMode.Byte,PipeOptions.Asynchronous,4096,4096);
        using var output=new NamedPipeClientStream(".",name,PipeDirection.Out,PipeOptions.Asynchronous);
        var accepted=input.WaitForConnectionAsync(deadline.Token);
        await output.ConnectAsync(3000,deadline.Token);await accepted;
        Task<string?> reader=TunReceipt.ReadErrors(input,deadline.Token);
        async Task Produce()
        {
            try{
                await output.WriteAsync("native-log-prefix ORPHAN_IDENTITY_FAILED\nORPHAN_VERIFY_FAILED trailing-data\n"u8.ToArray(),deadline.Token);
                await output.WriteAsync(new byte[]{0xff,0xfe,0xc0,0xaf},deadline.Token);
                await output.WriteAsync("ORPHAN_ROUTE_CLEANUP_FAILED\n"u8.ToArray(),deadline.Token);
                // Reuse a small block; the test never constructs a giant log.
                byte[] noise=Enumerable.Repeat((byte)'x',8192).ToArray();
                for(int i=0;i<128;i++)await output.WriteAsync(noise,deadline.Token);
                await output.WriteAsync("\n"u8.ToArray(),deadline.Token);
                if(knownReason){
                    await output.WriteAsync("ORPHAN_VERIFY_FAILED\r\n"u8.ToArray(),deadline.Token);
                    // Even a recognized reason must not stop stderr draining.
                    for(int i=0;i<128;i++)await output.WriteAsync(noise,deadline.Token);
                }
                await output.WriteAsync("\nordinary Wintun informational output\n"u8.ToArray(),deadline.Token);
            }finally{output.Dispose();}
        }
        Task producer=Produce();
        await Task.WhenAll(producer,reader).WaitAsync(deadline.Token);
        return await reader==(knownReason?"TUN_OWNER_ORPHAN_VERIFY_FAILED":null);
    }
    private static int UuTrustSigned()
    {
        if(Environment.GetEnvironmentVariable("GITHUB_ACTIONS")!="true" || Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT")!="github-hosted" || !Platform.IsAdmin)return 3;
        string root=Path.Combine(Platform.Root,"GameViewer-Trust-Fixture"),path=Path.Combine(root,"GameViewer.exe");
        if(!Directory.Exists(root)||!File.Exists(path))return 2;
        Platform.Protect(root,true);
        var acl=new System.Security.AccessControl.FileSecurity();acl.SetAccessRuleProtection(true,false);
        acl.SetOwner(new System.Security.Principal.SecurityIdentifier("S-1-5-32-544"));
        foreach(string sid in new[]{"S-1-5-18","S-1-5-32-544"})acl.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(new System.Security.Principal.SecurityIdentifier(sid),System.Security.AccessControl.FileSystemRights.FullControl,System.Security.AccessControl.AccessControlType.Allow));
        acl.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(new System.Security.Principal.SecurityIdentifier("S-1-5-32-545"),System.Security.AccessControl.FileSystemRights.ReadAndExecute,System.Security.AccessControl.AccessControlType.Allow));
        new FileInfo(path).SetAccessControl(acl);
        try{
            if(!UuDiscovery.Trusted(path))return 1;
            UuSignatureObjectCache(root,path);
            if(!UuDiscovery.Trusted(path))return 1;
            DateTime originalWrite=File.GetLastWriteTimeUtc(path);int originalByte;
            using(var file=new FileStream(path,FileMode.Open,FileAccess.ReadWrite,FileShare.Read)){file.Position=1024;originalByte=file.ReadByte();file.Position=1024;file.WriteByte((byte)(originalByte^1));file.Flush(true);}
            File.SetLastWriteTimeUtc(path,originalWrite);
            bool tamperedTrusted=UuDiscovery.Trusted(path);
            using(var file=new FileStream(path,FileMode.Open,FileAccess.ReadWrite,FileShare.Read)){file.Position=1024;file.WriteByte((byte)originalByte);file.Flush(true);}
            File.SetLastWriteTimeUtc(path,originalWrite);
            if(tamperedTrusted || !UuDiscovery.Trusted(path))return 1;
            Console.WriteLine("REAL_SIGNATURE_CACHE_REJECTS_MODIFIED_FILE_WITH_RESTORED_LENGTH_AND_WRITE_TIME=PASS");
            acl.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(new System.Security.Principal.SecurityIdentifier("S-1-1-0"),System.Security.AccessControl.FileSystemRights.WriteData,System.Security.AccessControl.AccessControlType.Allow));
            new FileInfo(path).SetAccessControl(acl);
            if(UuDiscovery.Trusted(path) || UuDiscovery.Inspect(path)?.Code!="UU_EXECUTABLE_WRITABLE")return 1;
            acl.RemoveAccessRuleSpecific(new FileSystemAccessRule(new System.Security.Principal.SecurityIdentifier("S-1-1-0"),FileSystemRights.WriteData,AccessControlType.Allow));
            new FileInfo(path).SetAccessControl(acl);
            UuAclRoundtrip(root,path);
            Console.WriteLine("REAL_NETEASE_SIGNATURE_ACCEPTED_AND_WRITABLE_EXECUTABLE_EXCEPTION_DENIED=PASS");return 0;
        }finally{File.Delete(path);Directory.Delete(root);}
    }
    private static void UuSignatureObjectCache(string root,string executable)
    {
        string alias=Path.Combine(root,"GameViewer-same-object.exe"),unsafeDirectory=Path.Combine(root,"GameViewer-unsafe-alias"),unsafeAlias=Path.Combine(unsafeDirectory,"GameViewer.exe");
        if(File.Exists(alias) || Directory.Exists(unsafeDirectory))throw new IOException("PREEXISTING_SIGNATURE_CACHE_FIXTURE_REFUSED");
        Directory.CreateDirectory(unsafeDirectory);Platform.Protect(unsafeDirectory,true);
        try{
            // Create every alias first: adding/removing a hard link legitimately
            // changes the file's ChangeTime and must invalidate older verdicts.
            if(!CreateHardLink(alias,executable,IntPtr.Zero) || !CreateHardLink(unsafeAlias,executable,IntPtr.Zero))throw new IOException("UU_SIGNATURE_HARDLINK_FIXTURE_FAILED");
            const System.Reflection.BindingFlags hidden=System.Reflection.BindingFlags.Static|System.Reflection.BindingFlags.NonPublic;
            string Identity(string path)=>(string)typeof(UuDiscovery).GetMethod("SignatureIdentity",hidden)!.Invoke(null,[path])!;
            string identity=Identity(executable);
            if(identity!=Identity(alias) || identity!=Identity(unsafeAlias))throw new IOException("UU_SIGNATURE_HARDLINK_OBJECT_IDENTITY_NOT_EQUAL");
            var cache=(Dictionary<string,long>)typeof(UuDiscovery).GetField("Signatures",hidden)!.GetValue(null)!;
            // Mutate only this fixture object's cache deadline. No production
            // configuration or clock injection can bypass the real verifier.
            lock(cache)cache.Remove(identity);
            long start=UuDiscovery.SignatureVerificationCount;
            if(!UuDiscovery.Trusted(executable) || !UuDiscovery.Trusted(alias) || UuDiscovery.SignatureVerificationCount!=start+1)throw new IOException("UU_SIGNATURE_OBJECT_CACHE_DID_NOT_SHARE_SUCCESS");
            long until;lock(cache)until=cache[identity];
            long now=Environment.TickCount64;
            if(until<=now || until-now>60_000)throw new IOException("UU_SIGNATURE_CACHE_FIXED_TTL_NOT_VERIFIED");
            Thread.Sleep(40);
            if(Environment.TickCount64<=now || !UuDiscovery.Trusted(alias) || !UuDiscovery.Trusted(executable))throw new IOException("UU_SIGNATURE_CACHE_HIT_NOT_VERIFIED");
            lock(cache)if(cache[identity]!=until)throw new IOException("UU_SIGNATURE_CACHE_HIT_EXTENDED_TTL");
            if(UuDiscovery.SignatureVerificationCount!=start+1)throw new IOException("UU_SIGNATURE_CACHE_HIT_REVERIFIED");
            Console.WriteLine("REAL_SIGNED_HARDLINK_ALIASES_SHARE_ONE_AUTHENTICODE_SUCCESS_WITHOUT_SLIDING_TTL=PASS");
            lock(cache)cache[identity]=Environment.TickCount64-1;
            if(!UuDiscovery.Trusted(alias) || !UuDiscovery.Trusted(executable) || UuDiscovery.SignatureVerificationCount!=start+2)throw new IOException("UU_SIGNATURE_CACHE_EXPIRY_DID_NOT_REVERIFY_ONCE");
            Console.WriteLine("REAL_EXPIRED_OBJECT_SIGNATURE_CACHE_REVERIFIES_ONCE_FOR_MULTIPLE_PATHS=PASS");
            var directory=new DirectoryInfo(unsafeDirectory);var acl=directory.GetAccessControl();
            acl.AddAccessRule(new FileSystemAccessRule(new System.Security.Principal.SecurityIdentifier("S-1-5-32-545"),FileSystemRights.Modify,AccessControlType.Allow));directory.SetAccessControl(acl);
            long beforeUnsafe=UuDiscovery.SignatureVerificationCount;
            if(UuDiscovery.Trusted(unsafeAlias) || UuDiscovery.Inspect(unsafeAlias)?.Code!="UU_DIRECTORY_WRITABLE" || !UuDiscovery.Trusted(alias) || UuDiscovery.SignatureVerificationCount!=beforeUnsafe)throw new IOException("UU_SIGNATURE_OBJECT_CACHE_BYPASSED_ALIAS_PARENT_PERMISSIONS");
            Console.WriteLine("REAL_SHARED_SIGNATURE_CACHE_STILL_REJECTS_WRITABLE_PARENT_OF_ANOTHER_HARDLINK_PATH=PASS");
        }finally{
            if(File.Exists(unsafeAlias))File.Delete(unsafeAlias);
            if(File.Exists(alias))File.Delete(alias);
            Directory.Delete(unsafeDirectory);
        }
    }
    private static void UuAclRoundtrip(string root,string executable)
    {
        int Probe(){using var process=Process.Start(new ProcessStartInfo(Environment.ProcessPath!){UseShellExecute=false,ArgumentList={"--uu-maintenance-probe"}})!;process.WaitForExit();return process.ExitCode;}
        using(UuAclRepair.AcquireMaintenance())if(Probe()!=4)throw new IOException("UU_MAINTENANCE_CROSS_PROCESS_NOT_EXCLUSIVE");
        if(Probe()!=0)throw new IOException("UU_MAINTENANCE_NOT_RELEASED");
        Console.WriteLine("REAL_UU_MAINTENANCE_EXCLUSIVE_ACROSS_PROCESSES_AND_RELEASED=PASS");
        string keyPath=@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\OracleProxy.GameViewerAclFixture";
        using(var existing=Microsoft.Win32.Registry.LocalMachine.OpenSubKey(keyPath))if(existing is not null)throw new IOException("PREEXISTING_FIXTURE_REFUSED");
        string backup=Path.Combine(Platform.StateRoot,"uu-permissions-backup.json");
        if(File.Exists(backup))throw new IOException("PREEXISTING_BACKUP_REFUSED");
        string child=Path.Combine(root,"mutable.txt"),saved=child+".saved",link=Path.Combine(root,"link"),outside=Path.Combine(Platform.Root,"fixture-outside.txt");
        if(File.Exists(outside))throw new IOException("PREEXISTING_FIXTURE_REFUSED");
        File.WriteAllText(child,"synthetic configuration; no passwords");
        string content=Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(executable)));
        using(var key=Microsoft.Win32.Registry.LocalMachine.CreateSubKey(keyPath)){
            key.SetValue("DisplayName","GameViewer ACL fixture");key.SetValue("InstallLocation",root+Path.DirectorySeparatorChar);
        }
        string Descriptor(string name,bool directory)=>(directory?(System.Security.AccessControl.FileSystemSecurity)new DirectoryInfo(name).GetAccessControl():new FileInfo(name).GetAccessControl()).GetSecurityDescriptorSddlForm(AccessControlSections.Access);
        try{
            var directory=new DirectoryInfo(root);var original=directory.GetAccessControl();
            foreach(string sid in new[]{"S-1-5-11","S-1-5-32-545"})original.AddAccessRule(new FileSystemAccessRule(new System.Security.Principal.SecurityIdentifier(sid),FileSystemRights.Modify,InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit,PropagationFlags.None,AccessControlType.Allow));
            directory.SetAccessControl(original);string before=Descriptor(root,true),protectedBefore=Descriptor(executable,false),childBefore=Descriptor(child,false);
            if(UuDiscovery.Inspect(executable)?.Code!="UU_DIRECTORY_WRITABLE" || !UuAclRepair.EligibleRoots().Contains(root,StringComparer.OrdinalIgnoreCase))throw new IOException("UU_ACL_REPRODUCTION_FAILED");
            UuAclRepair.Apply([root]);string after=Descriptor(root,true);
            if(!UuDiscovery.Trusted(executable) || protectedBefore!=Descriptor(executable,false))throw new IOException("UU_ACL_REPAIR_FAILED");
            // Another administrator/updater's object replacement must not receive
            // permissions from an old backup, even at exactly the same path.
            File.Move(child,saved);File.WriteAllText(child,"replacement");
            bool denied=false;try{UuAclRepair.Restore();}catch(IOException error) when(error.Message=="UU_REPAIR_OBJECT_CHANGED"){denied=true;}
            if(!denied||Descriptor(root,true)!=after)throw new IOException("UU_ACL_REPLACEMENT_NOT_DENIED");
            File.Delete(child);File.Move(saved,child);
            var changed=new FileInfo(child).GetAccessControl();changed.AddAccessRule(new FileSystemAccessRule(new System.Security.Principal.SecurityIdentifier("S-1-5-19"),FileSystemRights.ReadAttributes,AccessControlType.Allow));new FileInfo(child).SetAccessControl(changed);
            denied=false;try{UuAclRepair.Restore();}catch(IOException error) when(error.Message=="UU_REPAIR_ACL_CHANGED"){denied=true;}
            if(!denied||Descriptor(root,true)!=after)throw new IOException("UU_ACL_CONCURRENT_CHANGE_NOT_DENIED");
            changed.RemoveAccessRuleSpecific(new FileSystemAccessRule(new System.Security.Principal.SecurityIdentifier("S-1-5-19"),FileSystemRights.ReadAttributes,AccessControlType.Allow));new FileInfo(child).SetAccessControl(changed);
            UuAclRepair.Restore();
            if(Descriptor(root,true)!=before || Descriptor(child,false)!=childBefore || Descriptor(executable,false)!=protectedBefore || content!=Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(executable))))throw new IOException("UU_ACL_ROUNDTRIP_FAILED");
            Console.WriteLine("REAL_UU_MODIFY_DIRECTORY_REPRODUCED_FIXED_AND_EXACT_ACL_ROLLBACK=PASS");
            Console.WriteLine("REAL_UU_ROLLBACK_REJECTS_REPLACED_OBJECT_AND_CONCURRENT_ACL_CHANGE=PASS");
            // Refuse broader unexpected grants without changing the directory.
            var unsafeAcl=directory.GetAccessControl();unsafeAcl.AddAccessRule(new FileSystemAccessRule(new System.Security.Principal.SecurityIdentifier("S-1-1-0"),FileSystemRights.FullControl,AccessControlType.Allow));directory.SetAccessControl(unsafeAcl);
            string unexpected=Descriptor(root,true);denied=false;
            try{UuAclRepair.Restricted(directory.GetAccessControl());}catch(IOException error) when(error.Message=="UU_REPAIR_PERMISSIONS_REFUSED"){denied=true;}
            if(!denied||Descriptor(root,true)!=unexpected)throw new IOException("UU_ACL_UNEXPECTED_GRANT_NOT_DENIED");
            unsafeAcl.RemoveAccessRuleSpecific(new FileSystemAccessRule(new System.Security.Principal.SecurityIdentifier("S-1-1-0"),FileSystemRights.FullControl,AccessControlType.Allow));directory.SetAccessControl(unsafeAcl);
            System.IO.Directory.CreateSymbolicLink(link,Platform.Root);denied=false;
            try{UuAclRepair.Apply([root]);}catch(IOException error) when(error.Message=="REPARSE_POINT_REJECTED" || error.Message=="UU_REPAIR_LINK_REFUSED"){denied=true;}
            System.IO.Directory.Delete(link);
            if(!denied||Descriptor(root,true)!=before)throw new IOException("UU_ACL_REPARSE_NOT_DENIED");
            File.WriteAllText(outside,"synthetic outside target");string outsideBefore=Descriptor(outside,false);
            if(!CreateHardLink(Path.Combine(root,"hardlink.txt"),outside,IntPtr.Zero))throw new IOException("UU_ACL_HARDLINK_FIXTURE_FAILED");
            denied=false;try{UuAclRepair.Apply([root]);}catch(IOException error) when(error.Message=="UU_REPAIR_LINK_REFUSED"){denied=true;}
            File.Delete(Path.Combine(root,"hardlink.txt"));
            if(!denied||Descriptor(outside,false)!=outsideBefore||Descriptor(root,true)!=before)throw new IOException("UU_ACL_HARDLINK_NOT_DENIED");
            Console.WriteLine("REAL_UU_REPAIR_REJECTS_UNEXPECTED_GRANTS_REPARSE_AND_HARDLINKS=PASS");

            // An ordinary installer-created executable inherits Modify from the
            // installation root. Exercise this with the same signed image.
            var file=new FileInfo(executable);
            var inherited=file.GetAccessControl();
            inherited.SetAccessRuleProtection(false,false);file.SetAccessControl(inherited);
            directory.SetAccessControl(original);
            string writableMain=Descriptor(executable,false);
            if(UuDiscovery.Inspect(executable)?.Code!="UU_EXECUTABLE_WRITABLE" ||
                !UuAclRepair.EligibleRoots().Contains(root,StringComparer.OrdinalIgnoreCase))throw new IOException("UU_INHERITED_EXECUTABLE_REPAIR_NOT_OFFERED");
            UuAclRepair.Apply([root]);
            if(!UuDiscovery.Trusted(executable))throw new IOException("UU_INHERITED_EXECUTABLE_REPAIR_UNVERIFIED");
            UuAclRepair.Restore();
            if(UuDiscovery.Inspect(executable)?.Code!="UU_EXECUTABLE_WRITABLE" ||
                Descriptor(executable,false)!=writableMain || Descriptor(root,true)!=before)
                throw new IOException("UU_INHERITED_EXECUTABLE_RESTORE_NOT_EXACT");
            Console.WriteLine("REAL_UU_EXECUTABLE_WITH_INHERITED_MODIFY_REPAIR_AND_RESTORE=PASS");

            string customRoot=Path.Combine(Platform.Root,"Application-Fixture");
            string customMain=Path.Combine(customRoot,"GameViewer.exe");
            if(Directory.Exists(customRoot))throw new IOException("PREEXISTING_FIXTURE_REFUSED");
            Directory.CreateDirectory(customRoot);Platform.Protect(customRoot,true);
            try{
                File.Copy(executable,customMain);
                var customFile=new FileInfo(customMain);
                var customAcl=customFile.GetAccessControl();
                customAcl.SetOwner(new System.Security.Principal.SecurityIdentifier("S-1-5-32-544"));
                customFile.SetAccessControl(customAcl);
                using var key=Microsoft.Win32.Registry.LocalMachine.OpenSubKey(keyPath,true)!;
                key.SetValue("InstallLocation",customRoot);
                if(!UuDiscovery.Discover().Paths.Contains(customMain,StringComparer.OrdinalIgnoreCase))
                    throw new IOException("UU_REGISTERED_CUSTOM_FOLDER_WITH_SIGNED_MAIN_NOT_DISCOVERED");
            }finally{Directory.Delete(customRoot,true);}
        }finally{
            if(System.IO.Directory.Exists(link))System.IO.Directory.Delete(link);
            foreach(string name in new[]{child,saved,outside,Path.Combine(root,"hardlink.txt"),backup})if(File.Exists(name))File.Delete(name);
            Microsoft.Win32.Registry.LocalMachine.DeleteSubKeyTree(keyPath,false);
        }
    }
    [DllImport("kernel32.dll",EntryPoint="CreateHardLinkW",CharSet=CharSet.Unicode,SetLastError=true)]private static extern bool CreateHardLink(string path,string existing,IntPtr security);
    [DllImport("user32.dll",CharSet=CharSet.Unicode)]private static extern bool EnumDisplaySettings(string? device,int mode,byte[] value);
    [DllImport("user32.dll",CharSet=CharSet.Unicode)]private static extern int ChangeDisplaySettings(byte[] value,uint flags);
    private static byte[]? ReviewDesktop()
    {
        // A 1024x768 hosted desktop silently caps Win32 max tracking size while
        // WinForms can retain a larger cached ClientSize. Test a real supported
        // desktop mode so screenshots and clipping assertions describe pixels.
        if(Environment.GetEnvironmentVariable("GITHUB_ACTIONS")!="true" || Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT")!="github-hosted")return null;
        var original=new byte[220];BitConverter.GetBytes((ushort)220).CopyTo(original,68);
        UiAssert(EnumDisplaySettings(null,-1,original),"REVIEW_DESKTOP_QUERY_FAILED");
        if(BitConverter.ToInt32(original,172)>=1280 && BitConverter.ToInt32(original,176)>=900)return null;
        foreach(var size in new[]{new Size(1600,1000),new Size(1920,1080),new Size(1600,900),new Size(1280,1024)}){
            var mode=(byte[])original.Clone();BitConverter.GetBytes(0x180000).CopyTo(mode,72);BitConverter.GetBytes(size.Width).CopyTo(mode,172);BitConverter.GetBytes(size.Height).CopyTo(mode,176);
            if(ChangeDisplaySettings(mode,2)==0 && ChangeDisplaySettings(mode,0)==0){Console.WriteLine($"REAL_UI_REVIEW_DESKTOP={size.Width}x{size.Height}");return original;}
        }
        throw new IOException("REVIEW_DESKTOP_SIZE_UNAVAILABLE");
    }
    private static int UiOnMessageLoop()
    {
        // Closing forms outside Application.Run can tear down the thread's
        // WinForms marshaling context between cases. Keep a real application
        // lifetime while exercising async deadlines and deliberate closes.
        var previousDesktop=ReviewDesktop();
        Application.SetHighDpiMode(HighDpiMode.PerMonitorV2);
        Application.EnableVisualStyles();Application.SetCompatibleTextRenderingDefault(false);
        using var host=new Form{Text="Oracle Proxy UI fixture host",ShowInTaskbar=false,Opacity=0,Size=new Size(1,1)};
        int result=1;
        host.Shown+=(_,_)=>host.BeginInvoke((Action)(()=>{
            try{result=Ui();}
            catch(Exception error){
                string code=error.Message.Length<=160 && error.Message.All(c=>c is >= 'A' and <= 'Z' or >= '0' and <= '9' or '_')?error.Message:error.GetType().Name;
                Console.WriteLine("UI_FIXTURE_FAILURE="+code);Console.WriteLine(error.StackTrace);
            }finally{host.Close();}
        }));
        try{Application.Run(host);return result;}finally{if(previousDesktop is not null)ChangeDisplaySettings(previousDesktop,0);}
    }
    private sealed class AccountRouteHandler(
        Func<HttpRequestMessage,CancellationToken,Task<HttpResponseMessage>> send) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,CancellationToken cancel)=>send(request,cancel);
    }

    private static void AccountRouteRegression()
    {
        static HttpResponseMessage AnonymousPost()=>new(HttpStatusCode.BadRequest){
            Content=new StringContent("""{"error":"INVALID_REQUEST"}""")};
        static HttpClient Client(Func<HttpRequestMessage,CancellationToken,Task<HttpResponseMessage>> send)=>
            new(new AccountRouteHandler((request,cancel)=>{
                UiAssert(request.Method==HttpMethod.Post && request.RequestUri==new Uri(AccountApi.Base,"api/client/authenticate") &&
                    request.Headers.Authorization is null && request.Content?.ReadAsStringAsync(cancel).GetAwaiter().GetResult()=="{}",
                    "ACCOUNT_ROUTE_PROBE_IS_ANONYMOUS_AND_USES_THE_PASSWORD_ENDPOINT");
                return send(request,cancel);
            })){BaseAddress=AccountApi.Base};
        static HttpClient Select(params HttpClient[] clients)=>AccountApi.SelectVerifiedRoute(
            clients,AccountApi.VerifyAccountRoute,CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(3)).GetAwaiter().GetResult();

        int physicalCalls=0;
        using var physical=Client((_,_)=>{physicalCalls++;return Task.FromResult(AnonymousPost());});
        using var direct=Client((_,_)=>Task.FromResult(AnonymousPost()));
        UiAssert(ReferenceEquals(Select(direct,physical),direct) && physicalCalls==0,
            "VERIFIED_ORDINARY_ACCOUNT_ROUTE_KEEPS_ITS_HEAD_START");

        using var failedTls=Client((_,_)=>Task.FromException<HttpResponseMessage>(
            new HttpRequestException(HttpRequestError.SecureConnectionError,"TEST_TLS_FAILURE")));
        UiAssert(ReferenceEquals(Select(failedTls,physical),physical),
            "ACCOUNT_PHYSICAL_ROUTE_SURVIVES_TLS_FAILURE_ON_ORDINARY_ROUTE");

        var cancelled=new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var stalled=Client(async (_,cancel)=>{
            try{await Task.Delay(Timeout.Infinite,cancel).ConfigureAwait(false);}
            finally{cancelled.TrySetResult();}
            return AnonymousPost();
        });
        UiAssert(ReferenceEquals(Select(stalled,physical),physical),"ACCOUNT_HTTPS_FALLBACK_SURVIVES_ORDINARY_HTTP_STALL");
        cancelled.Task.WaitAsync(TimeSpan.FromSeconds(3)).GetAwaiter().GetResult();

        using var redirected=Client((_,_)=>Task.FromResult(new HttpResponseMessage(HttpStatusCode.Redirect)));
        UiAssert(ReferenceEquals(Select(redirected,physical),physical),"ACCOUNT_ROUTE_PROBE_REJECTS_A_REDIRECT");
        using var wrongBody=Client((_,_)=>Task.FromResult(new HttpResponseMessage(HttpStatusCode.BadRequest){
            Content=new StringContent("""{"error":"SOMETHING_ELSE"}""")}));
        using var failedTcp=Client((_,_)=>Task.FromException<HttpResponseMessage>(
            new HttpRequestException(HttpRequestError.ConnectionError,"TEST_CONNECT_FAILURE",
                new SocketException((int)SocketError.NetworkUnreachable))));
        using var lastAlternate=Client((_,_)=>Task.FromResult(AnonymousPost()));
        UiAssert(ReferenceEquals(Select(failedTcp,failedTls,lastAlternate),lastAlternate),
            "ACCOUNT_VERIFIES_ALTERNATE_AFTER_BOTH_OLD_TCP_ROUTES_FAIL");
        bool refused=false;
        try{Select(failedTcp,wrongBody);}
        catch(AccountTransportException error){
            var report=ConnectionFailure.Capture("ACCOUNT_AUTHENTICATE",error,"");
            refused=report["account_phase"]?.GetValue<string>()=="ROUTE_PROBE" &&
                report["socket_error"]?.GetValue<string>()=="NetworkUnreachable";
        }
        UiAssert(refused,"ACCOUNT_ROUTE_REQUIRES_THE_ACTUAL_API_RESPONSE");
        Console.WriteLine("ACCOUNT_API_VERIFIED_TLS_AND_HTTP_ROUTE_FALLBACK=PASS");
    }

    private static void UdpDiagnosticRegression()
    {
        AccountRouteRegression();
        var stale = new[]{"152.67.154.225","150.230.113.158"};
        UiAssert(AccountApi.ConnectionCandidates(stale).SequenceEqual(new[]{"152.67.156.100","152.67.154.225","150.230.113.158"}) &&
            AccountApi.ConnectionCandidates(new[]{"152.67.156.100"}).SequenceEqual(new[]{"152.67.156.100"}),
            "STALE_API_CACHE_CANNOT_HIDE_THE_CURRENT_BOOTSTRAP_ADDRESS");
        var catalog=JsonNode.Parse("""{"network_endpoints":{"schema":1,"revision":5,"primary":"143.47.230.196","backup":"150.230.115.65","egress_ipv4":["143.47.230.196"],"private_ipv4":{"143.47.230.196":"10.0.0.6"}},"tunnel":{}}""")!.AsObject();
        EndpointCatalog.Normalize(catalog);
        UiAssert(TransportPolicy.IngressAddress(catalog)=="143.47.230.196" && TransportPolicy.IngressAddress(EndpointCatalog.ForIngress(catalog,true))=="150.230.115.65" && EndpointCatalog.Egress(catalog).SequenceEqual(new[]{"143.47.230.196"}) && UdpDiagnosticTarget.ForState(catalog).Length==6,"ENDPOINT_CATALOG_REFRESHES_INGRESS_BACKUP_EGRESS_AND_DIAGNOSTICS_WITHOUT_BUILD");
        foreach(string invalid in new[]{"127.0.0.1","10.0.0.6","100.64.0.1","192.0.2.1","203.0.113.1","::1","152.67.154.225:443"}){
            bool rejected=false;try{EndpointCatalog.Public(invalid);}catch(IOException){rejected=true;}UiAssert(rejected,"CATALOG_REJECTS_NONPUBLIC_OR_NONCANONICAL_ADDRESS");
        }
        UiAssert(UdpDiagnosticTarget.All.Select(t=>t.Port).SequenceEqual(new[]{443,8443,51820}),"UDP_DEFAULT_TARGET_PORTS");
        UiAssert(UdpDiagnosticTarget.All.All(t=>t.Address==AccountApi.BootstrapAddress),"UDP_DEFAULT_TARGET_IS_CURRENT_INGRESS");
        foreach(var target in UdpDiagnosticTarget.All){
            var config=new JsonObject{["outbounds"]=new JsonArray(new JsonObject{["type"]="oracle-native-udp",["address"]="141.147.78.44",["ports"]=new JsonArray(443,8443)})};
            target.Apply(config);
            UiAssert(config["outbounds"]![0]!["address"]!.GetValue<string>()==target.Address && config["outbounds"]![0]!["ports"]!.AsArray().Count==1 && config["outbounds"]![0]!["ports"]![0]!.GetValue<int>()==target.Port,"UDP_TARGET_FIXED_WITHOUT_FALLBACK");

        }
        foreach(var (address,port) in new[]{("127.0.0.1",443),("152.67.156.100",22),("141.147.78.44",0)}){
            bool refused=false;try{_ = new UdpDiagnosticTarget(address,port);}catch(IOException){refused=true;}
            UiAssert(refused,"UDP_TARGET_ALLOWLIST");
        }
        var evidence=new NativeUdpEvidence();
        for(uint i=0;i<32;i++)UiAssert(evidence.Record($"NATIVE_UDP_443_INIT_INDEX_{i}"),"UDP_PUBLIC_INDEX_ACCEPTED");
        UiAssert(evidence.Snapshot()["443"]!["sender_indices"]!.AsArray().Count==16,"UDP_INDEX_BOUNDED");
        UiAssert(!evidence.Record("NATIVE_UDP_443_INIT_INDEX_4294967296") && !evidence.Record("NATIVE_UDP_443_INIT_INDEX_12 SYNTHETIC_SECRET") && !evidence.Record("NATIVE_UDP_22_INIT_INDEX_12"),"UDP_INDEX_STRICT_NUMERIC_ONLY");
        using var runner=new UdpDiagnosticRunner();runner.Cancel();runner.Dispose();runner.Dispose();
        Console.WriteLine("UDP_TARGETS_NO_FALLBACK_BOUNDED_PUBLIC_INDICES_AND_IDLE_CANCEL=PASS");
    }
    private static void BundleLeaseRegression()
    {
        string root=Path.Combine(Path.GetTempPath(),"ProxyBundleLease-"+Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        var paths=new[]{Path.Combine(root,"core.bin"),Path.Combine(root,"guard.bin")};
        var content=new[]{Encoding.UTF8.GetBytes("owned-core"),Encoding.UTF8.GetBytes("owned-guard")};
        var hashes=content.Select(bytes=>Convert.ToHexString(SHA256.HashData(bytes))).ToArray();
        try{
            for(int i=0;i<2;i++)File.WriteAllBytes(paths[i],content[i]);
            using(var lease=BundleLease.Open(paths,hashes)){
                UiAssert(lease.Current(),"BUNDLE_LEASE_DID_NOT_VERIFY_CURRENT_FILE_IDENTITIES");
                for(int i=0;i<2;i++){
                    UiAssert(File.ReadAllBytes(paths[i]).SequenceEqual(content[i]),"BUNDLE_LEASE_BLOCKED_READERS");
                    bool writeDenied=false,deleteDenied=false;
                    try{using var writer=new FileStream(paths[i],FileMode.Open,FileAccess.Write,FileShare.ReadWrite|FileShare.Delete);}
                    catch(IOException){writeDenied=true;}
                    try{File.Delete(paths[i]);}catch(IOException){deleteDenied=true;}
                    UiAssert(writeDenied && deleteDenied,"BUNDLE_LEASE_DID_NOT_BLOCK_WRITES_AND_DELETION");
                }
            }
            File.WriteAllText(paths[0],"replacement-core");
            bool badDigest=false;
            try{using var rejected=BundleLease.Open(paths,hashes);}catch(IOException error)when(error.Message=="BUNDLE_INTEGRITY_FAILED"){badDigest=true;}
            UiAssert(badDigest,"BUNDLE_LEASE_ACCEPTED_REPLACEMENT_WITH_OLD_DIGEST");
            File.WriteAllBytes(paths[0],content[0]);
            using(var restored=BundleLease.Open(paths,hashes))UiAssert(restored.Current(),"BUNDLE_LEASE_FAILED_FRESH_REVALIDATION");
            File.Delete(paths[1]);
            UiAssert(!File.Exists(paths[1]),"BUNDLE_LEASE_DISPOSAL_RETAINED_A_FILE_LOCK");
        }finally{Directory.Delete(root,true);}
        Console.WriteLine("BUNDLE_LEASE_FULL_HASH_CURRENT_IDENTITIES_WRITE_DELETE_DENIAL_AND_DISPOSAL=PASS");
    }
    private static int Ui()
    {
        IngressAcceptanceRegression();
        BundleLeaseRegression();
        BootstrapPolicyRegression();
        LoginAndCleanupPolicyRegression();
        UdpDiagnosticRegression();
        OracleAcceptance.VerifyDeviceBudgetFixture();
        var nativeEvents=new NativeUdpEvidence();
        if(!nativeEvents.Record("NATIVE_UDP_443_SEND_INIT") || !nativeEvents.Record("NATIVE_UDP_443_READ_ERROR_10054") || nativeEvents.Record("NATIVE_UDP_443_READ_ERROR_9999999999") || nativeEvents.Record("NATIVE_UDP_443_RECV_REPLY SYNTHETIC_SECRET") || nativeEvents.Record("NATIVE_UDP_22_SEND_INIT") || nativeEvents.Record("NATIVE_UDP_443_SEND_INIT\n"))return 1;
        if(!nativeEvents.Record("NATIVE_UDP_8443_RECV_REPLY") || !nativeEvents.Record("NATIVE_UDP_8443_SNDBUF_AFTER_7340032") || nativeEvents.Record("NATIVE_UDP_8443_RCVBUF_AFTER_999999999") || nativeEvents.Record("NATIVE_UDP_8443_RCVBUF_AFTER_7340032 SYNTHETIC_SECRET"))return 1;
        var savedNative=nativeEvents.Snapshot();nativeEvents.Clear();
        if(savedNative["8443"]?["sndbuf_after"]?.GetValue<uint>()!=7340032 || savedNative["8443"]?["rx_responses"]?.GetValue<int>()!=1 || savedNative["443"]?["tx_initiations"]?.GetValue<int>()!=1 || savedNative["443"]?["last_read_error"]?.GetValue<uint>()!=10054 || nativeEvents.Snapshot().Count!=0)return 1;
        Console.WriteLine("NATIVE_UDP_PORT_COUNTERS_STRICT_NUMERIC_VOCABULARY_AND_IMMUTABLE_SNAPSHOT=PASS");
        var network=new CarrierMemory();
        if(!network.Observe("synthetic-network-a") || network.Observe("synthetic-network-a") || !network.Observe("synthetic-network-b"))return 1;
        Console.WriteLine("NETWORK_CHANGE_RESTORES_NATIVE_UDP_PREFERENCE=PASS");
        Application.EnableVisualStyles();
        var cycleStart=new DateTimeOffset(2026,10,12,12,0,0,TimeSpan.Zero);
        var cycleEnd=cycleStart.AddDays(30);
        var account=new JsonObject{["username"]="synthetic-user",["used_bytes"]=2147483648L,["limit_bytes"]=5368709120L,["remaining_bytes"]=3000000000L,
            ["expires_at"]=1893456000L,["device_count"]=1,["device_limit"]=3,["status"]="active",
            ["cycle"]=new JsonObject{["start_at"]=cycleStart.ToUnixTimeSeconds(),["end_at"]=cycleEnd.ToUnixTimeSeconds(),["duration_days"]=30,["usage_estimated"]=false}};
        var snapshot=new JsonObject{["login_authenticated"]=true,["mode"]="protected",["guard"]=true,["error"]="",["account"]=account,["received_at"]=DateTimeOffset.UtcNow.ToUnixTimeSeconds(),["observed_at"]=DateTimeOffset.UtcNow.ToUnixTimeSeconds(),["period"]="2026-10",["uu_verified_programs"]=0};
        snapshot["device_registered"]=true;
        snapshot["registration"]=new JsonObject{["status"]="registered",["device_id"]="aabbccddeeff",["device_name"]="Known test PC",["confirmed_at"]=DateTimeOffset.UtcNow.ToUnixTimeSeconds(),["requires_slot"]=false};
        snapshot["devices"]=new JsonArray(new JsonObject{["id"]="aabbccddeeff",["name"]="Known test PC",["current"] = true,["revoked"] = false});
        snapshot["uu_candidates"]=1;snapshot["uu_rejected"]=1;
        snapshot["uu_diagnostics"]=new JsonArray(new JsonObject{["path"]=@"E:\Apps\GameViewer",["code"]="UU_DIRECTORY_WRITABLE",["detail"]=""});
        snapshot["password"]="SYNTHETIC_PASSWORD_DO_NOT_COPY";snapshot["token"]="SYNTHETIC_TOKEN_DO_NOT_COPY";
        snapshot["native_udp_attempt"]=new JsonObject{["endpoint_port"]=51820,["probe_result"]="egress_probe_timeout",["password"]="SYNTHETIC_NATIVE_SECRET_DO_NOT_COPY"};
        snapshot["failure"]=ConnectionFailure.Capture("ORACLE_EGRESS_PROBE",new HttpRequestException(HttpRequestError.ProxyTunnelError,"SYNTHETIC_SECRET_URL_PASSWORD",new SocketException((int)SocketError.ConnectionRefused)),"READY");
        if(snapshot["failure"]!["socket_error"]?.GetValue<string>()!="ConnectionRefused" || snapshot["failure"]!.ToJsonString().Contains("SYNTHETIC_SECRET_URL_PASSWORD"))return 1;
        using var form=new MainForm((_,_,_)=>Task.FromResult((JsonObject)snapshot.DeepClone()));
        form.Display(snapshot);if(form.UsageProgress!=400||!form.UsageFresh)return 1;
        var usage=Descendants(form).OfType<Label>().Single(c=>c.Name=="cycle-usage");
        var interval=Descendants(form).OfType<Label>().Single(c=>c.Name=="cycle-interval");
        var usageUpdated=Descendants(form).OfType<Label>().Single(c=>c.Name=="usage-updated");
        string LocalDate(DateTimeOffset date)=>date.ToLocalTime().ToString("yyyy-MM-dd HH:mm");
        UiAssert(usage.Text.Contains($"本周期已用 {2.147483648:0.00} GB / {5.368709120:0.00} GB",StringComparison.Ordinal) &&
            usage.Text.Contains($"剩余 {3d:0.00} GB",StringComparison.Ordinal) &&
            interval.Text==$"周期（本地时间）  {LocalDate(cycleStart)} 至 {LocalDate(cycleEnd)}" && usageUpdated.Text.Contains("服务器统计",StringComparison.Ordinal),
            "USAGE_LABELS_SHOW_SERVER_TOTAL_REMAINING_AND_ACCOUNT_CYCLE");
        account["cycle"]!["usage_estimated"]=true;form.Display(snapshot);
        UiAssert(usageUpdated.Text.Contains("服务器估算",StringComparison.Ordinal),"USAGE_ESTIMATE_NOT_IDENTIFIED");
        account["cycle"]!["usage_estimated"]=false;form.Display(snapshot);
        if(!form.ConnectionReport.Contains("native_udp.endpoint_port: 51820") || !form.ConnectionReport.Contains("egress_probe_timeout") || form.ConnectionReport.Contains("SYNTHETIC_NATIVE_SECRET_DO_NOT_COPY") || !form.ConnectionReport.Contains("EGRESS_PROBE") || !form.ConnectionReport.Contains("ConnectionRefused") || form.ConnectionReport.Contains("synthetic-user") || form.ConnectionReport.Contains("SYNTHETIC_PASSWORD_DO_NOT_COPY") || form.ConnectionReport.Contains("SYNTHETIC_TOKEN_DO_NOT_COPY") || form.ConnectionReport.Contains("SYNTHETIC_SECRET_URL_PASSWORD"))return 1;
        Console.WriteLine("CONNECTION_FAILURE_STAGE_AND_ENUMS_EXPORTED_WITHOUT_MESSAGES_OR_CREDENTIALS=PASS");
        if(!form.UuReport.Contains("UU_DIRECTORY_WRITABLE") || !form.UuReport.Contains(@"E:\Apps\GameViewer") ||
           form.UuReport.Contains("synthetic-user") || form.UuReport.Contains("SYNTHETIC_PASSWORD_DO_NOT_COPY") || form.UuReport.Contains("SYNTHETIC_TOKEN_DO_NOT_COPY"))return 1;
        if(!form.UuReport.Contains("未自动验证的 UU 程序默认走 VPN",StringComparison.Ordinal) || !form.UuReport.Contains("应用直连",StringComparison.Ordinal))return 1;
        Console.WriteLine("UU_DIAGNOSTIC_ACTIONABLE_WITHOUT_ACCOUNT_OR_CREDENTIALS=PASS");
        snapshot["udp_diagnostics_available"]=true;
        snapshot["udp_diagnostic"]=new JsonObject{["phase"]="complete",["running"]=false,["server_capture_closed"]=true,["token"]="SYNTHETIC_UDP_SECRET",["trials"]=new JsonArray(UdpDiagnosticTarget.All.Select(t=>(JsonNode?)new JsonObject{["address"]=t.Address,["port"]=t.Port,["phase"]="passed",["verdict"]="PASSED",["client"]=new JsonObject{["egress_verified"]=true,["private_key"]="SYNTHETIC_UDP_SECRET",["counters"]=new JsonObject{["tx_initiations"]=1,["rx_responses"]=1}}}).ToArray())};
        form.Display(snapshot);
        var udpReport=(string)typeof(MainForm).GetField("_udpReport",System.Reflection.BindingFlags.Instance|System.Reflection.BindingFlags.NonPublic)!.GetValue(form)!;
        var udpTable=Descendants(form).OfType<DataGridView>().Single(c=>c.Name=="udp-six-results");
        UiAssert(udpTable.Rows.Count==3 && udpReport.Contains(AccountApi.BootstrapAddress+":51820") &&
            !udpReport.Contains("SYNTHETIC_UDP_SECRET"),"UDP_CURRENT_RESULTS_AND_COPY_ALLOWLIST");
        snapshot["udp_diagnostic"]!["trials"]!.AsArray().RemoveAt(2);form.Display(snapshot);
        UiAssert(udpTable.Rows.Count==2,"UDP_DIAGNOSTIC_REMOVES_ROWS_MISSING_FROM_CURRENT_RESULT");
        UiAssert(!Descendants(form).Single(c=>c.Name=="udp-six-start").Enabled,"UDP_DIAGNOSTIC_BLOCKED_WHILE_PROTECTED");
        snapshot.Remove("udp_diagnostic");form.Display(snapshot);
        UiAssert(!Descendants(form).Single(c=>c.Name=="udp-six-copy").Enabled,"UDP_REPORT_CLEARED_ON_SESSION_RESET");
        snapshot["mode"]="connected";snapshot["transport"]="wireguard-udp";snapshot["verified_exit_ip"]="152.67.156.100";snapshot["latency_ms"]=186L;snapshot["core_pid"]=123U;
        snapshot["traffic"]=new JsonObject{["sample_ms"]=1000L,["rx_bytes"]=10000L,["tx_bytes"]=20000L};form.Display(snapshot);
        snapshot["traffic"]=new JsonObject{["sample_ms"]=2000L,["rx_bytes"]=12048L,["tx_bytes"]=21024L};form.Display(snapshot);
        var downloadRate=Descendants(form).OfType<Label>().Single(c=>c.Name=="download-rate");
        var uploadRate=Descendants(form).OfType<Label>().Single(c=>c.Name=="upload-rate");
        UiAssert(downloadRate.Text=="0.002 MB/s" && uploadRate.Text=="0.001 MB/s","LOW_TRANSFER_RATES_KEEP_DECIMAL_MB_PER_SECOND");
        snapshot["traffic"]=new JsonObject{["sample_ms"]=2500L,["rx_bytes"]=762048L,["tx_bytes"]=271024L};form.Display(snapshot);
        UiAssert(downloadRate.Text=="1.500 MB/s" && uploadRate.Text=="0.500 MB/s","RATE_MATH_USES_ELAPSED_TIME_AND_DECIMAL_MEGABYTES");
        snapshot["traffic"]=new JsonObject{["sample_ms"]=3000L,["rx_bytes"]=0L,["tx_bytes"]=0L};form.Display(snapshot);
        if(form.DownloadRate!="采样中…" || form.UploadRate!="采样中…")return 1;
        snapshot["mode"]="protected";form.Display(snapshot);if(form.DownloadRate!="—" || form.UploadRate!="—")return 1;
        Console.WriteLine("LOCAL_TUN_RATES_USE_MONOTONIC_DELTAS_RESET_ON_COUNTER_RESTART_AND_NEVER_USE_BILLING_TOTALS=PASS");
        foreach(var size in new[]{new Size(1080,820),new Size(900,600)}){
            form.Size=size;form.Show();Application.DoEvents();StopUiPolling(form);form.PerformLayout();
            using var image=new Bitmap(form.Width,form.Height);form.DrawToBitmap(image,new Rectangle(Point.Empty,form.Size));
            var viewport=Descendants(form).Single(c=>c.Name=="viewport");
            var sections=Descendants(form).OfType<GroupBox>().Where(c=>c.Name.EndsWith("Section",StringComparison.Ordinal) || c.Name=="device-management-section").OrderBy(c=>c.Top).ToArray();
            var bounds=sections.Select(c=>c.RectangleToScreen(c.ClientRectangle)).ToArray();
            if(sections.Length!=4 || !viewport.Visible || sections.Any(c=>!c.Visible || c.Width>viewport.ClientSize.Width) || bounds.SelectMany((a,i)=>bounds.Skip(i+1).Select(b=>a.IntersectsWith(b))).Any(overlap=>overlap))return 1;
            if(viewport is ScrollableControl scroller && scroller.HorizontalScroll.Visible)return 1;
            Directory.CreateDirectory("dist/review");image.Save($"dist/review/windows-client-{size.Width}x{size.Height}-synthetic.png");
        }
        Console.WriteLine("DASHBOARD_AND_DEVICE_SECTIONS_FIT_WIDTH_WITHOUT_HORIZONTAL_SCROLL=PASS");
        UiStartupAndCompactRegression(snapshot);
        UiHigTextAndContrastRegression(snapshot);
        UiLoginAndLayoutRegression(snapshot);
        UiLayoutRegression(snapshot);
        UiDirectApplicationSettings(snapshot);
        UiSmoothAndScrollRegression(snapshot);
        var toolsViewport=(ScrollableControl)Descendants(form).Single(c=>c.Name=="viewport");
        toolsViewport.ScrollControlIntoView(Descendants(form).Single(c=>c.Name=="toolsSection"));Application.DoEvents();
        using(var toolImage=new Bitmap(form.Width,form.Height)){form.DrawToBitmap(toolImage,new Rectangle(Point.Empty,form.Size));toolImage.Save("dist/review/windows-client-tools-synthetic.png");}
        form.Hide();
        snapshot["observed_at"]=DateTimeOffset.UtcNow.ToUnixTimeSeconds()-60;form.Display(snapshot);
        UiAssert(!form.UsageFresh && usageUpdated.Text.Contains("等待刷新",StringComparison.Ordinal) && usage.Text.Contains($"剩余 {3d:0.00} GB",StringComparison.Ordinal),
            "STALE_SERVER_USAGE_REMAINS_VISIBLE_AND_IDENTIFIED");
        snapshot["mode"]="disconnected";snapshot["guard"]=false;snapshot["preparing"]=true;snapshot["quick_ready"]=true;
        snapshot["error"]="";snapshot["transport"]="wireguard-udp";
        var pollCalls=new List<string>();
        using var idle=new MainForm((command,_,_)=>{pollCalls.Add(command);return Task.FromResult((JsonObject)snapshot.DeepClone());});
        idle.Display(snapshot);idle.CreateControl();idle.PerformLayout();
        IEnumerable<Control> Descendants(Control parent){foreach(Control control in parent.Controls){yield return control;foreach(var child in Descendants(control))yield return child;}}
        if(Descendants(idle).Any(c=>c.Name=="transport-choice") ||
           !Descendants(idle).OfType<ComboBox>().Any(c=>c.Name=="udp-port-choice"))return 1;
        Console.WriteLine("WIREGUARD_UDP_IS_FIXED_AND_PORT_SELECTOR_REMAINS=PASS");
        int textChanges=0,buttonChanges=0,layouts=0;
        foreach(var control in Descendants(idle)){
            control.TextChanged+=(_,_)=>textChanges++;
            control.Layout+=(_,_)=>layouts++;
            if(control is Button)control.EnabledChanged+=(_,_)=>buttonChanges++;
        }
        for(int i=0;i<20;i++)idle.Act("Status").GetAwaiter().GetResult();
        if(textChanges!=0 || buttonChanges!=0 || layouts!=0 || idle.PollInterval!=3000){Console.WriteLine($"IDLE_POLL_MUTATION text={textChanges} buttons={buttonChanges} layouts={layouts} interval={idle.PollInterval}");return 1;}
        snapshot["quick_ready"]=false;idle.Display(snapshot);if(idle.PollInterval!=250)return 1;
        int preparingChanges=textChanges;
        for(int i=0;i<20;i++)idle.Act("Status").GetAwaiter().GetResult();
        if(textChanges!=preparingChanges || buttonChanges!=0){Console.WriteLine($"PREPARING_POLL_MUTATION text={textChanges} before={preparingChanges} buttons={buttonChanges}");return 1;}
        if(pollCalls.Count!=40 || pollCalls.Any(command=>command!="Status"))return 1;
        snapshot["mode"]="protected";idle.Display(snapshot);if(idle.PollInterval!=100)return 1;
        snapshot["mode"]="disconnected";
        Console.WriteLine("IDLE_AND_PREPARING_POLLS_DO_NOT_REWRITE_TEXT_OR_TOGGLE_BUTTONS=PASS");
        Console.WriteLine("PASSIVE_STATUS_POLL_IS_READ_ONLY_AND_NEVER_REPEATS_PREPARE=PASS");
        var pendingRead=new TaskCompletionSource<JsonObject>(TaskCreationOptions.RunContinuationsAsynchronously);
        var calls=new List<string>();
        using var queued=new MainForm((command,_,_)=>{calls.Add(command);return command=="Status"?pendingRead.Task:Task.FromResult((JsonObject)snapshot.DeepClone());});
        Task read=queued.Act("Status"),click=queued.Act("Connect");
        if(calls.Count!=1 || click.IsCompleted)return 1;
        pendingRead.SetResult((JsonObject)snapshot.DeepClone());
        var deadline=Stopwatch.StartNew();
        while((!read.IsCompleted || !click.IsCompleted) && deadline.Elapsed<TimeSpan.FromSeconds(5)){Application.DoEvents();Thread.Sleep(5);}
        if(!read.IsCompletedSuccessfully || !click.IsCompletedSuccessfully || !calls.SequenceEqual(new[]{"Status","Connect"}))return 1;
        Console.WriteLine("CONNECT_CLICK_DURING_PASSIVE_READ_IS_QUEUED_AND_EXECUTED=PASS");
        var preferenceState=(JsonObject)snapshot.DeepClone();preferenceState["native_udp_8443_available"]=true;preferenceState["native_udp_ports"]=new JsonArray(443,8443,51820);
        var preferenceCalls=new List<string>();
        using var reselect=new MainForm((command,_,_)=>{preferenceCalls.Add(command);return Task.FromResult((JsonObject)preferenceState.DeepClone());});
        reselect.Display(preferenceState);
        var portChoice=Descendants(reselect).OfType<ComboBox>().Single(c=>c.Name=="udp-port-choice");
        portChoice.SelectedIndex=portChoice.FindStringExact("8443");
        typeof(ComboBox).GetMethod("OnSelectionChangeCommitted",System.Reflection.BindingFlags.Instance|System.Reflection.BindingFlags.NonPublic)!.Invoke(portChoice,[EventArgs.Empty]);
        if(!preferenceCalls.SequenceEqual(new[]{"PreferUdp8443"}))return 1;
        preferenceState["intent"]=true;reselect.Display(preferenceState);
        if(portChoice.Enabled)return 1;
        Console.WriteLine("NATIVE_UDP8443_SELECTED_FROM_MAIN_PORT_PICKER=PASS");
        var defaults=(JsonObject)snapshot.DeepClone();defaults["intent"]=false;defaults["native_udp_8443_available"]=true;defaults["native_udp_port_preference"]=0;defaults["ok"]=true;
        var selectionCalls=new List<string>();
        using(var normal=new MainForm((command,_,_)=>{selectionCalls.Add(command);return Task.FromResult((JsonObject)defaults.DeepClone());})){
            normal.Display(defaults);normal.Act("Connect").GetAwaiter().GetResult();
            if(!selectionCalls.SequenceEqual(new[]{"Connect"}))return 1;
        }
        var denied=(JsonObject)preferenceState.DeepClone();denied["intent"]=false;denied["native_udp_port_preference"]=0;denied["ok"]=false;
        var deniedCalls=new List<string>();using(var rejected=new MainForm((command,_,_)=>{deniedCalls.Add(command);return Task.FromResult((JsonObject)denied.DeepClone());})){
            rejected.Display(denied);rejected.Act("PreferUdp").GetAwaiter().GetResult();
            if(!deniedCalls.SequenceEqual(new[]{"PreferUdp"}))return 1;
        }
        Console.WriteLine("CONNECT_PRESERVE_ADAPTIVE_PORT_SELECTION=PASS");
        var pending=(JsonObject)snapshot.DeepClone();pending["observed_at"]=DateTimeOffset.UtcNow.ToUnixTimeSeconds();pending["received_at"]=DateTimeOffset.UtcNow.ToUnixTimeSeconds();pending["device_registered"]=false;pending["intent"]=false;pending["mode"]="disconnected";pending["guard"]=false;pending["ok"]=true;
        pending["registration"]=new JsonObject{["status"]="pending",["device_id"]="112233aabbcc",["device_name"]="DESKTOP-NEW",["requires_slot"]=true};pending["devices"]=new JsonArray();
        bool enrolled=false;
        using(var registrationForm=new MainForm((command,name,consent)=>{
            if(command=="ConfirmDevice"){
                UiAssert(name=="QA desktop" && consent=="confirmed","DEVICE_ADMISSION_DROPPED_TYPED_NAME_OR_CONSENT");
                enrolled=true;pending["device_registered"]=true;pending["registration"]!["status"]="registered";
                pending["registration"]!["device_name"]=name;
            }
            return Task.FromResult((JsonObject)pending.DeepClone());
        })){
            UiShow(registrationForm);registrationForm.Display(pending);Application.DoEvents();
            var shell=Descendants(registrationForm).Single(c=>c.Name=="dashboard");
            var gate=Descendants(registrationForm).Single(c=>c.Name=="login-gate");
            UiAssert(!shell.Visible && gate.Visible,"PENDING_DEVICE_BYPASSED_ADMISSION");
            var confirm=Descendants(gate).OfType<CheckBox>().Single(c=>c.Name=="device-confirm");
            var name=Descendants(gate).OfType<TextBox>().Single(c=>c.Name=="device-name");
            var register=UiButton(gate,"register-device");
            UiAssert(confirm.Visible && name.Visible && register.Visible && !register.Enabled,"PENDING_ADMISSION_CONTROLS_MISSING_OR_UNCONFIRMED_BUTTON_ENABLED");
            name.Text="QA desktop";confirm.Checked=true;
            UiAssert(register.Enabled,"DEVICE_CONFIRMATION_DID_NOT_ENABLE_ADMISSION");
            register.PerformClick();
            UiPumpUntil(()=>enrolled && shell.Visible && !gate.Visible,"CONFIRMED_DEVICE_DID_NOT_REVEAL_DASHBOARD");
        }
        var unconfirmed=new JsonObject{["account"]=new JsonObject{["status"]="active"},["registration"]=new JsonObject{["status"]="pending"},["device"]=new JsonObject{["registered"]=false},["tunnel"]=null};
        if(DeviceRegistration.Confirmed(unconfirmed) || DeviceRegistration.ReportMode("connected",false,false)!="pending")return 1;
        unconfirmed["registration"]!["status"]="registered";unconfirmed["device"]!["registered"]=true;
        if(DeviceRegistration.Confirmed(unconfirmed))return 1;
        unconfirmed["tunnel"]=new JsonObject();if(!DeviceRegistration.Confirmed(unconfirmed))return 1;
        Console.WriteLine("DEVICE_CONFIRMATION_UI_BLOCKS_CONNECT_REQUIRES_EXPLICIT_CONSENT_PRESERVES_TYPED_NAME_AND_ENFORCES_SLOTS=PASS");
        var quitState=new JsonObject{["ok"]=true,["intent"]=false,["core_pid"]=0U,["mode"]="disconnected"};
        var exitCalls=new List<string>();
        using var exitForm=new MainForm((command,_,_)=>{exitCalls.Add(command);return Task.FromResult((JsonObject)quitState.DeepClone());});
        if(!exitForm.QuitClient().GetAwaiter().GetResult() || !exitForm.IsDisposed || !exitCalls.SequenceEqual(new[]{"Quit"}))return 1;
        using var refusedExit=new MainForm((_,_,_)=>Task.FromResult(new JsonObject{["ok"]=false,["intent"]=true,["core_pid"]=123U,["mode"]="protected"}));
        if(refusedExit.QuitClient().GetAwaiter().GetResult() || refusedExit.IsDisposed)return 1;
        var parked=(JsonObject)quitState.DeepClone();parked["adapter_parked"]=true;
        using var parkedExit=new MainForm((_,_,_)=>Task.FromResult(parked));
        UiAssert(!parkedExit.QuitClient().GetAwaiter().GetResult() && !parkedExit.IsDisposed,"QUIT_ACCEPTED_A_PARKED_ADAPTER");
        var shared=(JsonObject)parked.DeepClone();shared["window_detached"]=true;
        using var secondaryWindow=new MainForm((_,_,_)=>Task.FromResult(shared));
        UiAssert(secondaryWindow.QuitClient().GetAwaiter().GetResult() && secondaryWindow.IsDisposed,"DETACHED_WINDOW_WAITED_FOR_OTHER_OWNER");
        shared["ok"]=false;
        using var unconfirmedDetach=new MainForm((_,_,_)=>Task.FromResult(shared));
        UiAssert(!unconfirmedDetach.QuitClient().GetAwaiter().GetResult() && !unconfirmedDetach.IsDisposed,"UNCONFIRMED_SHARED_WINDOW_DETACH_ALLOWED_EXIT");
        Console.WriteLine("EXPLICIT_UI_QUIT_REQUESTS_FIXED_SERVICE_OPERATION_AND_REFUSES_UNVERIFIED_DISCONNECT=PASS");
        foreach(uint closeMessage in new[]{0x0010u,0x0112u}){
            var closeCalls=new List<string>();
            using var closedWindow=new MainForm((command,_,_)=>{closeCalls.Add(command);return Task.FromResult((JsonObject)quitState.DeepClone());});
            UiShow(closedWindow);closeCalls.Clear();
            SendWindowMessage(closedWindow.Handle,closeMessage,closeMessage==0x0112u?new IntPtr(0xF060):IntPtr.Zero,IntPtr.Zero);
            UiPumpUntil(()=>closedWindow.IsDisposed,"WINDOW_CLOSE_DID_NOT_FINISH_SAFE_QUIT");
            if(closeCalls.Count(c=>c=="Quit")!=1)throw new IOException("WINDOW_CLOSE_BYPASSED_SAFE_QUIT");
        }
        Console.WriteLine("REAL_WM_CLOSE_AND_CLOSE_BUTTON_BOTH_REQUIRE_SERVICE_SAFE_OFF=PASS");

        UiRequestDeadlineRegression(snapshot);
        RuntimeQueuedCancellationRegression();
        ControlPipeCancellationRegression();
        return 0;
    }
    [DllImport("user32.dll",EntryPoint="SendMessageW")]
    private static extern IntPtr SendWindowMessage(IntPtr window,uint message,IntPtr wParam,IntPtr lParam);
    private static IEnumerable<Control> UiDescendants(Control root)
    {
        foreach(Control child in root.Controls){yield return child;foreach(var nested in UiDescendants(child))yield return nested;}
    }
    private static void StopUiPolling(MainForm form)
    {
        // The fixture drives polling explicitly; a real WinForms message pump
        // remains active, without unrelated timer ticks polluting command order.
        var timer=(System.Windows.Forms.Timer)typeof(MainForm).GetField("_timer",System.Reflection.BindingFlags.NonPublic|System.Reflection.BindingFlags.Instance)!.GetValue(form)!;
        timer.Stop();
    }
    private static void UiPumpUntil(Func<bool> completed,string failure,int milliseconds=2500)
    {
        var deadline=Stopwatch.StartNew();
        while(!completed() && deadline.ElapsedMilliseconds<milliseconds){Application.DoEvents();Thread.Sleep(5);}
        if(!completed())throw new IOException(failure);
        Application.DoEvents();
    }
    private static void UiPumpFor(int milliseconds)
    {
        var elapsed=Stopwatch.StartNew();while(elapsed.ElapsedMilliseconds<milliseconds){Application.DoEvents();Thread.Sleep(5);}
    }
    private static void UiAssert(bool condition,string failure){if(!condition)throw new IOException(failure);}
    private static Button UiButton(Control root,string name)=>UiDescendants(root).OfType<Button>().Single(button=>button.Name==name);
    private static void BootstrapPolicyRegression()
    {
        const string version="0.3.0-rc31+synthetic-exact-revision";
        JsonObject current=new(){["schema"]=1,["ok"]=true,["product_version"]=version,["login_authenticated"]=false};
        var rejectedConnect=(JsonObject)current.DeepClone();
        rejectedConnect["ok"]=false;
        rejectedConnect["error"]="UU_TRUST_NOT_VERIFIED";
        UiAssert(ServiceBootstrap.MatchesService(rejectedConnect,version) &&
            !ServiceBootstrap.Current(rejectedConnect,version) &&
            !ServiceBootstrap.MatchesService(rejectedConnect,version+"-other"),
            "CONNECT_FAILURE_IS_A_VALID_CURRENT_SERVICE_REPLY_WITHOUT_SATISFYING_BOOTSTRAP");
        int reads=0,installs=0;
        Task<JsonObject> Read(CancellationToken cancel){cancel.ThrowIfCancellationRequested();reads++;return Task.FromResult((JsonObject)current.DeepClone());}
        Task<int> Install(CancellationToken cancel){cancel.ThrowIfCancellationRequested();installs++;current["product_version"]=version;return Task.FromResult(0);}
        ServiceBootstrap.Ensure(version,Read,Install,CancellationToken.None).GetAwaiter().GetResult();
        UiAssert(reads==1 && installs==0,"MATCHING_SERVICE_REPEATED_ELEVATION_BEFORE_LOGIN");
        current["product_version"]="0.3.0-rc27+old-source";reads=installs=0;
        var ready=ServiceBootstrap.Ensure(version,Read,Install,CancellationToken.None).GetAwaiter().GetResult();
        UiAssert(installs==1 && reads==2 && ServiceBootstrap.Current(ready,version),"SERVICE_UPGRADE_DID_NOT_VERIFY_NEW_RUNNING_VERSION");
        current["product_version"]=version+"-other";reads=installs=0;bool cancelled=false;
        try{ServiceBootstrap.Ensure(version,Read,_=>{installs++;return Task.FromResult(4);},CancellationToken.None).GetAwaiter().GetResult();}
        catch(IOException error)when(error.Message=="SERVICE_SETUP_CANCELLED"){cancelled=true;}
        UiAssert(cancelled && installs==1 && reads==1,"CANCELLED_UAC_WAS_REPEATED_OR_ACCEPTED_AS_READY");
        bool failed=false;installs=0;
        try{ServiceBootstrap.Ensure(version,Read,_=>{installs++;return Task.FromResult(5);},CancellationToken.None).GetAwaiter().GetResult();}
        catch(IOException error)when(error.Message=="SERVICE_SETUP_FAILED"){failed=true;}
        UiAssert(failed && installs==1,"FAILED_SETUP_ENABLED_LOGIN_OR_REPEATED_INSTALL");
        reads=installs=0;
        var fresh=ServiceBootstrap.Ensure(version,token=>{token.ThrowIfCancellationRequested();if(++reads==1)throw new IOException("SERVICE_ABSENT");return Task.FromResult((JsonObject)current.DeepClone());},Install,CancellationToken.None).GetAwaiter().GetResult();
        UiAssert(installs==1 && reads==2 && ServiceBootstrap.Current(fresh,version),"MISSING_SERVICE_WAS_NOT_INITIALIZED_BEFORE_LOGIN");
        foreach(var sample in new[]{(1060,"SERVICE_ABSENT"),(5,"SERVICE_START_REQUIRES_ELEVATION"),(1058,"SERVICE_DISABLED")}){
            var native=new InvalidOperationException("outer",new System.ComponentModel.Win32Exception(sample.Item1));
            UiAssert(ControlPipe.ServiceAccessFailure(native).Message==sample.Item2,"SCM_NATIVE_ERROR_NOT_NORMALIZED_FOR_BOOTSTRAP");
        }
        string missing=Path.Combine(Path.GetTempPath(),"ProxyMissing-"+Guid.NewGuid().ToString("N"));Directory.CreateDirectory(missing);
        try{
            bool incomplete=false;try{Platform.VerifySourceBundle(missing);}catch(IOException error)when(error.Message=="CLIENT_PACKAGE_INCOMPLETE"){incomplete=true;}
            UiAssert(incomplete,"MISSING_SOURCE_PACKAGE_WAS_NOT_EXPLAINED");
        }finally{Directory.Delete(missing);}
        Console.WriteLine("STARTUP_SERVICE_MATCH_SKIPS_UAC_OLD_OR_MISSING_INSTALLS_ONCE_CANCEL_OR_FAILURE_NEVER_ENABLES_LOGIN=PASS");
    }

    private static void LoginAndCleanupPolicyRegression()
    {
        const long now=1793766000;
        var secret=new DurableState{Token="synthetic-session",PrivateKey="synthetic-private",PublicKey="synthetic-public"};
        LoginPolicy.Start(secret,now+LoginPolicy.MaximumAge+600,false,"synthetic-user",now);
        UiAssert(LoginPolicy.Authorized(secret,true,now+1) && !LoginPolicy.Authorized(secret,false,now+1),"NON_REMEMBERED_SESSION_SURVIVED_SERVICE_RESTART");
        UiAssert(!LoginPolicy.Authorized(secret,true,now+LoginPolicy.MaximumAge),"INTERACTIVE_SESSION_EXCEEDED_THIRTY_DAYS");
        LoginPolicy.Start(secret,now+900,true,"synthetic-user",now);
        UiAssert(LoginPolicy.Authorized(secret,false,now+1) && !LoginPolicy.Authorized(secret,false,now+900),"REMEMBERED_SESSION_IGNORED_SERVER_EXPIRY");
        LoginPolicy.Enrolled(secret,now+100);
        UiAssert(LoginPolicy.Authorized(secret,false,now+1000) && !LoginPolicy.Authorized(secret,false,now-1) && !LoginPolicy.Authorized(secret,false,now+LoginPolicy.MaximumAge),"ENROLLMENT_EXTENDED_REMEMBERING_BEYOND_ORIGINAL_THIRTY_DAY_BOUND");
        LoginPolicy.Forget(secret);
        UiAssert(secret.Token.Length==0 && secret.RememberedUsername.Length==0 && secret.RememberLoginUntil==0 && secret.PrivateKey=="synthetic-private" && secret.PublicKey=="synthetic-public","FORGET_LOGIN_DID_NOT_CLEAR_AUTH_OR_REPLACED_DEVICE_KEYS");
        using(var runtime=new VpnRuntime()){
            typeof(VpnRuntime).GetField("_secret",System.Reflection.BindingFlags.NonPublic|System.Reflection.BindingFlags.Instance)!.SetValue(runtime,new DurableState{Token="legacy-without-interactive-login"});
            var denied=runtime.Command(new JsonObject{["version"]=1,["command"]="Connect"}).GetAwaiter().GetResult();
            UiAssert(denied["ok"]?.GetValue<bool>()==false && denied["error"]?.GetValue<string>()=="LOGIN_REQUIRED" && denied["intent"]?.GetValue<bool>()==false && denied["login_authenticated"]?.GetValue<bool>()==false,"SERVICE_CONNECT_BYPASSED_LOGIN_GATE_WITH_LEGACY_TOKEN");
        }
        int audits=0,recoveries=0;
        VpnRuntime.AuditStoppedTunnel(()=>{if(++audits==1)throw new IOException("OWNED_TUNNEL_REMOVAL_NOT_VERIFIED");return Task.CompletedTask;},()=>{recoveries++;return Task.CompletedTask;}).GetAwaiter().GetResult();
        UiAssert(audits==2 && recoveries==1,"STOPPED_TUNNEL_DID_NOT_RECOVER_AND_REAUDIT");
        bool refused=false;audits=recoveries=0;
        try{VpnRuntime.AuditStoppedTunnel(()=>throw new IOException("OWNED_TUNNEL_REMOVAL_NOT_VERIFIED"),()=>throw new IOException("TUN_OWNER_IDENTITY_MISMATCH")).GetAwaiter().GetResult();}
        catch(IOException error)when(error.Message=="TUN_OWNER_IDENTITY_MISMATCH"){refused=true;}
        UiAssert(refused,"FAILED_RECEIPT_PROOF_WAS_ACCEPTED_AS_SAFE_OFF");
        refused=false;
        try{VpnRuntime.AuditStoppedTunnel(()=>throw new IOException("OWNED_TUNNEL_REMOVAL_NOT_VERIFIED"),()=>Task.CompletedTask).GetAwaiter().GetResult();}
        catch(IOException error)when(error.Message=="OWNED_TUNNEL_REMOVAL_NOT_VERIFIED"){refused=true;}
        UiAssert(refused,"RECOVERY_RESULT_SKIPPED_FINAL_ABSENCE_AUDIT");
        Console.WriteLine("LOGIN_GATE_THIRTY_DAY_BOUND_SERVER_EXPIRY_LOGOUT_KEY_PRESERVATION_AND_RECEIPT_RECOVERY_REAUDIT=PASS");
    }
    private static void UiStartupAndCompactRegression(JsonObject source)
    {
        var initial=new TaskCompletionSource<JsonObject>();var ready=UiReady(source);
        ready["mode"]="connected";ready["guard"]=true;ready["intent"]=true;ready["transport"]="wireguard-udp";
        ready["verified_exit_ip"]="152.67.156.100";ready["verified_exit_ipv6"]="2603:c020:c015:8100::10";
        bool waiting=true;
        var current=ready;
        using var form=new MainForm((_,_,_)=>waiting?initial.Task:Task.FromResult((JsonObject)current.DeepClone()));
        UiShow(form);
        var startup=UiDescendants(form).Single(c=>c.Name=="startup-gate");var login=UiDescendants(form).Single(c=>c.Name=="login-gate");var shell=UiDescendants(form).Single(c=>c.Name=="dashboard");
        UiAssert(startup.Visible && !login.Visible && !shell.Visible,"REMEMBERED_STARTUP_EXPOSED_LOGIN_OR_PARTIAL_DASHBOARD");
        int loginFrames=0;login.VisibleChanged+=(_,_)=>{if(login.Visible)loginFrames++;};
        var restoring=(JsonObject)ready.DeepClone();restoring["account"]=null;restoring["login_authenticated"]=true;
        initial.SetResult(restoring);UiPumpUntil(()=>form.PollInterval==100,"COLD_SERVICE_RESTORATION_DID_NOT_SET_FAST_BOUNDED_POLL");
        for(int attempt=0;attempt<4;attempt++){
            form.Display((JsonObject)restoring.DeepClone());Application.DoEvents();
            UiAssert(startup.Visible && !login.Visible && !shell.Visible && loginFrames==0 && form.AcceptButton is null,"REMEMBERED_PROOF_WITH_PENDING_ACCOUNT_FLASHED_LOGIN");
        }
        waiting=false;var refreshed=form.Act("Status");UiPumpUntil(()=>refreshed.IsCompleted && shell.Visible,"REMEMBERED_STARTUP_DID_NOT_REVEAL_DASHBOARD");
        UiAssert(!startup.Visible && !login.Visible && loginFrames==0,"REMEMBERED_STARTUP_FLASHED_LOGIN_PAGE");
        var unavailable=(JsonObject)restoring.DeepClone();
        unavailable["error"]="ACCOUNT_API_UNREACHABLE";
        current=unavailable;
        form.Display(unavailable);
        Application.DoEvents();
        UiAssert(login.Visible && UiDescendants(login).OfType<Button>().Single(c=>c.Text=="登录").Enabled,
            "REMEMBERED_ACCOUNT_OUTAGE_DISABLED_MANUAL_LOGIN");
        UiAssert(form.PollInterval==1000,"REMEMBERED_ACCOUNT_OUTAGE_DID_NOT_BACK_OFF_POLLING");
        current=ready;
        form.Display((JsonObject)ready.DeepClone());
        Application.DoEvents();
        UiAssert(shell.Visible && !login.Visible,"BACKGROUND_ACCOUNT_RETRY_DID_NOT_RESTORE_DASHBOARD");
        form.ClientSize=new Size(1220,820);form.PerformLayout();Application.DoEvents();
        var viewport=UiDescendants(form).Single(c=>c.Name=="viewport");var area=viewport.RectangleToScreen(viewport.ClientRectangle);
        foreach(var card in UiDescendants(form).Where(c=>c.Name is "connectionSection" or "accountSection"))
            UiAssert(area.Contains(card.RectangleToScreen(card.ClientRectangle)),"DEFAULT_WINDOW_REQUIRES_SCROLL_FOR_"+card.Name);
        UiAssert(Screen.FromControl(form).WorkingArea.Contains(form.RectangleToScreen(form.ClientRectangle)),"COMPACT_REVIEW_WINDOW_EXCEEDS_REAL_DESKTOP");
        var metrics=UiDescendants(form).Single(c=>c.Name=="connectionMetrics");
        foreach(var value in UiDescendants(metrics).OfType<Label>().Where(c=>c.Text.Contains("2603:"))){
            var measured=TextRenderer.MeasureText(value.Text,value.Font,new Size(value.Width,0),TextFormatFlags.WordBreak);
            UiAssert(measured.Height<=value.Height,"DUALSTACK_EXIT_TEXT_CLIPPED");
        }
        Directory.CreateDirectory("dist/review");using(var image=new Bitmap(form.Width,form.Height)){form.DrawToBitmap(image,new Rectangle(Point.Empty,form.Size));image.Save("dist/review/proxy-compact-rc31.png");}
        Console.WriteLine("COLD_AND_WARM_REMEMBERED_STARTUP_PENDING_ACCOUNT_NEVER_SHOWS_LOGIN_AND_PRIMARY_CARDS_VISIBLE=PASS");
    }

    private static double UiContrast(Color foreground,Color background)
    {
        static double Channel(byte value){double channel=value/255d;return channel<=0.04045?channel/12.92:Math.Pow((channel+0.055)/1.055,2.4);}
        static double Luminance(Color value)=>0.2126*Channel(value.R)+0.7152*Channel(value.G)+0.0722*Channel(value.B);
        double first=Luminance(foreground),second=Luminance(background);return (Math.Max(first,second)+0.05)/(Math.Min(first,second)+0.05);
    }
    private static void UiHigTextAndContrastRegression(JsonObject original)
    {
        var state=UiReady(original);state["transport"]="wireguard-udp";state["native_udp_selected_port"]=8443;
        state["transport_address"]="152.67.154.225";state["transport_private_address"]="10.0.0.246";state["transport_port"]=8443;
        state["verified_exit_ip"]="152.67.156.100";state["verified_exit_ipv6"]="2603:c020:c015:8100::10";
        using var form=new MainForm((_,_,_)=>Task.FromResult((JsonObject)state.DeepClone()));UiShow(form);
        UiAssert(form.Font.FontFamily.Name==(SystemFonts.MessageBoxFont?.FontFamily??FontFamily.GenericSansSerif).Name,"CLIENT_DID_NOT_USE_NATIVE_WINDOWS_FONT_FAMILY");
        foreach(var pair in new[]{(ClientAppearance.Ink,ClientAppearance.Surface),(ClientAppearance.SecondaryText,ClientAppearance.Canvas),(ClientAppearance.AccentText,ClientAppearance.Accent),(ClientAppearance.Destructive,ClientAppearance.Surface)})
            UiAssert(UiContrast(pair.Item1,pair.Item2)>=4.5,"CLIENT_SEMANTIC_TEXT_CONTRAST_BELOW_AA");
        UiAssert(UiContrast(ClientAppearance.ControlBorder,ClientAppearance.Surface)>=3,"CLIENT_INPUT_BOUNDARY_CONTRAST_BELOW_AA");
        var unprepared=(JsonObject)state.DeepClone();unprepared["quick_ready"]=false;unprepared["preparing"]=false;form.Display(unprepared);
        var detail=UiDescendants(form).Single(c=>c.Name=="connection-detail");
        UiAssert(detail.Text.Contains("当前为直连",StringComparison.Ordinal) && !detail.Text.Contains("先登录",StringComparison.Ordinal),"AUTHENTICATED_DISCONNECTED_COPY_INCORRECTLY_REQUESTS_LOGIN");
        string longSetupCode=new('A',80);
        string failure=(string)typeof(MainForm).GetMethod("StartupFailure",System.Reflection.BindingFlags.Instance|System.Reflection.BindingFlags.NonPublic)!.Invoke(form,[new IOException(longSetupCode)])!;
        string startupReport=(string)typeof(MainForm).GetField("_startupReport",System.Reflection.BindingFlags.Instance|System.Reflection.BindingFlags.NonPublic)!.GetValue(form)!;
        UiAssert(!failure.Contains(longSetupCode,StringComparison.Ordinal) && startupReport.Contains(longSetupCode,StringComparison.Ordinal),"CONCISE_SETUP_MESSAGE_LOST_COPYABLE_FULL_DIAGNOSTIC_CODE");
        foreach(var size in new[]{new Size(760,600),new Size(1100,820),new Size(1220,820)}){
            form.ClientSize=size;form.PerformLayout();Application.DoEvents();
            foreach(string mode in new[]{"disconnected","connected","protected","recovery"}){
                state["mode"]=mode;state["guard"]=mode!="disconnected";state["intent"]=mode!="disconnected";state["error"]=mode=="recovery"?"RECOVERY_REQUIRED":"";
                form.Display(state);Application.DoEvents();
                var content=UiDescendants(form).Single(c=>c.Name=="connectionContent");
                var labels=UiDescendants(content).OfType<Label>().Where(label=>label.Visible && !string.IsNullOrWhiteSpace(label.Text));
                foreach(var label in labels){
                    var measured=TextRenderer.MeasureText(label.Text,label.Font,new Size(Math.Max(1,label.ClientSize.Width-label.Padding.Horizontal),0),TextFormatFlags.WordBreak);
                    UiAssert(measured.Height<=label.ClientSize.Height-label.Padding.Vertical,"CLIENT_STATUS_OR_METRIC_TEXT_CLIPPED_"+label.Name+"_"+size.Width+"_"+mode);
                }
                var button=UiDescendants(content).OfType<Button>().Single(item=>item.Name is "connect" or "disconnect");
                UiAssert(button.Name==(mode=="disconnected"?"connect":"disconnect"),"CLIENT_ACTION_DISAGREES_WITH_CONNECTION_STATE");
                var actionSize=TextRenderer.MeasureText(button.Text,button.Font);
                UiAssert(actionSize.Width<=button.Width-16*form.DeviceDpi/96 && actionSize.Height<=button.Height-6*form.DeviceDpi/96,"CLIENT_PRIMARY_ACTION_TEXT_CLIPPED_"+button.Name);
                UiRecoveryReachable(form,"HIG_TEXT_"+size.Width+"_"+mode);
            }
            Directory.CreateDirectory("dist/review");using var image=new Bitmap(form.Width,form.Height);form.DrawToBitmap(image,new Rectangle(Point.Empty,form.Size));image.Save($"dist/review/proxy-hig-client-{size.Width}x{size.Height}-dpi-{form.DeviceDpi}.png");
        }
        form.Hide();Console.WriteLine("NATIVE_WINDOWS_TYPE_SEMANTIC_CONTRAST_AND_CJK_STATUS_METRICS_ACTIONS_FIT_MINIMUM_INTERMEDIATE_NORMAL_LAYOUTS=PASS");
    }

    private static void IngressAcceptanceRegression()
    {
        var expected=new JsonObject{
            ["primary"]=new JsonObject{["public_ipv4"]="152.67.154.225",["private_ipv4"]="10.0.0.6"},
            ["backup"]=new JsonObject{["public_ipv4"]="150.230.113.158",["private_ipv4"]="10.0.0.246"}
        };
        foreach(var (access,preferred) in new[]{("primary","primary"),("backup","backup"),("both","primary"),("both","backup")}){
            string[] roles=access=="both"?[preferred,preferred=="primary"?"backup":"primary"]:[access];
            string Public(string role)=>role=="primary"?"152.67.154.225":"150.230.113.158";
            var catalog=new JsonObject{["schema"]=roles.Length==2?1:2,["primary"]=Public(roles[0]),["backup"]=roles.Length==2?Public(roles[1]):null,
                ["private_ipv4"]=new JsonObject(),["egress_ipv4"]=new JsonArray(roles.Select(role=>(JsonNode?)JsonValue.Create(Public(role))).ToArray())};
            foreach(string role in roles)catalog["private_ipv4"]![Public(role)]=role=="primary"?"10.0.0.6":"10.0.0.246";
            var login=new JsonObject{["account"]=new JsonObject{["ingress"]=new JsonObject{["access"]=access,["preferred"]=preferred}},["network_endpoints"]=catalog};
            UiAssert(OracleAcceptance.IngressCatalogMatchesPolicy(login,expected),"ACCEPTANCE_REJECTS_VALID_ACCOUNT_INGRESS_PREFERENCE");
            var wrong=(JsonObject)login.DeepClone();wrong["network_endpoints"]!["primary"]="152.67.156.100";UiAssert(!OracleAcceptance.IngressCatalogMatchesPolicy(wrong,expected),"ACCEPTANCE_ALLOWS_OLD_OR_UNAUTHORIZED_ENTRY");
            wrong=(JsonObject)login.DeepClone();wrong["network_endpoints"]!["egress_ipv4"]=new JsonArray("152.67.156.100");UiAssert(!OracleAcceptance.IngressCatalogMatchesPolicy(wrong,expected),"ACCEPTANCE_ALLOWS_WRONG_PUBLIC_EXIT");
            wrong=(JsonObject)login.DeepClone();wrong["network_endpoints"]!["private_ipv4"]![Public(roles[0])]="10.0.0.220";UiAssert(!OracleAcceptance.IngressCatalogMatchesPolicy(wrong,expected),"ACCEPTANCE_ALLOWS_WRONG_PRIVATE_BINDING");
            wrong=(JsonObject)login.DeepClone();wrong["network_endpoints"]!["private_ipv4"]!["79.72.85.11"]="10.0.0.157";UiAssert(!OracleAcceptance.IngressCatalogMatchesPolicy(wrong,expected),"ACCEPTANCE_ALLOWS_EXTRA_UNAUTHORIZED_INGRESS");
            if(roles.Length==1){wrong=(JsonObject)login.DeepClone();wrong["network_endpoints"]!["backup"]=Public(roles[0]=="primary"?"backup":"primary");UiAssert(!OracleAcceptance.IngressCatalogMatchesPolicy(wrong,expected),"ACCEPTANCE_ALLOWS_UNAUTHORIZED_BACKUP");}
        }
        Console.WriteLine("ACCEPTANCE_EXACT_AUTHORIZED_INGRESS_PRIVATE_AND_PAIRED_EXIT_MATCH_ALL_ACCOUNT_PREFERENCES=PASS");
    }

    private static void UiSmoothAndScrollRegression(JsonObject source)
    {
        var ready=UiReady(source);ready["transport"]="wireguard-udp";
        foreach(var size in new[]{new Size(900,600),new Size(1220,820)}){
            TaskCompletionSource<JsonObject>? response=null;bool armed=false;
            var requests=new List<string>();
            Control? status=null;string? statusAtSend=null;
            using var form=new MainForm((command,_,_)=>{
                if(armed && command is "Connect" or "Disconnect"){requests.Add(command);statusAtSend=status!.Text;return response!.Task;}
                return Task.FromResult((JsonObject)ready.DeepClone());
            });
            UiShow(form);form.Size=size;form.PerformLayout();Application.DoEvents();
            var viewport=(StableViewport)UiDescendants(form).Single(c=>c.Name=="viewport");
            var toggle=UiButton(form,"connect");
            status=UiDescendants(form).Single(c=>c.Name=="connection-status");
            foreach(string command in new[]{"Connect","Disconnect"}){
                viewport.AutoScrollPosition=Point.Empty;Application.DoEvents();
                var button=UiButton(form,command=="Connect"?"connect":"disconnect");
                UiAssert(ReferenceEquals(button,toggle),"CONNECTION_TOGGLE_CONTROL_REPLACED");
                button.Focus();Application.DoEvents();
                var before=viewport.AutoScrollPosition;response=new(TaskCreationOptions.RunContinuationsAsynchronously);armed=true;
                var priorStatus=status.Text;
                button.PerformClick();Application.DoEvents();
                UiAssert(statusAtSend==priorStatus && status.Text==(command=="Connect"?"正在连接…":"正在断开…"),
                    "TOGGLE_MUST_SEND_BEFORE_LAYOUT_AND_SHOW_ONLY_PENDING_UNTIL_RESPONSE");
                UiAssert(!button.Enabled && viewport.AutoScrollPosition==before,"CONNECT_OR_DISCONNECT_FOCUS_SCROLLED_VIEWPORT");
                // User wheel/scrollbar movement remains available while pending.
                viewport.AutoScrollPosition=new Point(0,Math.Abs(before.Y)+45);Application.DoEvents();var userPosition=viewport.AutoScrollPosition;
                var state=(JsonObject)ready.DeepClone();state["mode"]=command=="Connect"?"connected":"disconnected";state["intent"]=command=="Connect";state["guard"]=command=="Connect";state["tun_permitted"]=command=="Connect";state["core_pid"]=command=="Connect"?123U:0U;
                state["adapter_parked"]=command=="Disconnect";
                response.SetResult(state);UiPumpUntil(()=>toggle.Enabled && toggle.Name==(command=="Connect"?"disconnect":"connect"),"TOGGLE_PENDING_UI_NEVER_COMPLETED");armed=false;
                UiAssert(viewport.AutoScrollPosition==userPosition,"TOGGLE_COMPLETION_OVERWROTE_USER_SCROLL_POSITION");
            }
            UiAssert(requests.SequenceEqual(new[]{"Connect","Disconnect"}),"CONNECTION_TOGGLE_DISPATCHED_WRONG_ACTION");
            UiAssert(UiDescendants(form).Single(c=>c.Name=="connection-status").Text.Contains("当前直连"),"PARKED_ADAPTER_DISPLAYED_AS_CONNECTED");
            viewport.AutoScrollPosition=Point.Empty;Application.DoEvents();
            var nav=UiDescendants(form).OfType<Button>().Single(b=>b.Text=="诊断与测试");nav.PerformClick();Application.DoEvents();
            UiAssert(viewport.AutoScrollPosition.Y<0,"EXPLICIT_SECTION_NAVIGATION_NO_LONGER_SCROLLS");
            viewport.AutoScrollPosition=Point.Empty;
            UiAssert(UiDescendants(form).OfType<Button>().All(b=>b is SmoothButton),"SQUARE_BUTTON_STILL_PRESENT");
            UiAssert(UiDescendants(form).OfType<TextBox>().Where(t=>!t.Multiline).All(t=>t.BorderStyle==BorderStyle.None && t.Parent is SmoothInputFrame),"NATIVE_INPUT_LOST_ROUNDED_FRAME");
            foreach(var choice in UiDescendants(form).OfType<ComboBox>()){
                UiAssert(choice is SmoothComboBox && choice.DropDownStyle==ComboBoxStyle.DropDownList,"NATIVE_COMBOBOX_BEHAVIOR_LOST");
                if(choice.Enabled){choice.Focus();choice.DroppedDown=true;Application.DoEvents();choice.DroppedDown=false;}
            }
            using(var image=new Bitmap(form.Width,form.Height)){form.DrawToBitmap(image,new Rectangle(Point.Empty,form.Size));image.Save($"dist/review/proxy-smooth-controls-{size.Width}x{size.Height}.png");}
        }
        using(var cache=new SmoothOutline()){
            var first=cache.Get(new Size(160,44),144);for(int i=0;i<500;i++)UiAssert(ReferenceEquals(first,cache.Get(new Size(160,44),144)),"STATIC_SHAPE_REBUILT_ON_EACH_PAINT");
            UiAssert(!ReferenceEquals(first,cache.Get(new Size(180,44),144)),"SHAPE_NOT_REBUILT_AFTER_RESIZE");
        }
        using(var control=new SmoothButton{Size=new Size(160,44),Text="连接",BackColor=Color.FromArgb(86,116,145),ForeColor=Color.White})
        using(var image=new Bitmap(160,44)){
            control.CreateControl();control.DrawToBitmap(image,new Rectangle(0,0,160,44));
            using var process=Process.GetCurrentProcess();int before=GetGuiResources(process.Handle,0);
            for(int i=0;i<300;i++)control.DrawToBitmap(image,new Rectangle(0,0,160,44));
            UiAssert(GetGuiResources(process.Handle,0)-before<8,"STATIC_ROUNDED_PAINT_LEAKS_GDI_HANDLES");
        }
        Console.WriteLine("REAL_FOCUSED_ASYNC_CONNECT_DISCONNECT_KEEP_VIEWPORT_USER_SCROLL_AND_EXPLICIT_NAVIGATION=PASS");
        Console.WriteLine("NATIVE_INPUT_COMBO_KEYBOARD_ROUNDED_CONTROLS_CACHED_GEOMETRY_NO_GDI_GROWTH=PASS");
    }
    [DllImport("user32.dll")]private static extern int GetGuiResources(IntPtr process,int flags);

    private static void UiLoginAndLayoutRegression(JsonObject source)
    {
        var ready=UiReady(source);ready["product_version"]="0.3.0-rc31+synthetic";
        var signedOut=(JsonObject)ready.DeepClone();signedOut["login_authenticated"]=false;signedOut["account"]=null;
        JsonObject current=(JsonObject)signedOut.DeepClone();var commands=new List<string>();
        using var form=new MainForm((command,username,password)=>{
            commands.Add(command);
            if(command=="LoginRemembered"){
                UiAssert(username=="synthetic-user" && password=="synthetic-password","LOGIN_PAGE_DID_NOT_SUBMIT_ENTERED_CREDENTIALS");
                current=(JsonObject)ready.DeepClone();
            }else if(command=="Logout")current=(JsonObject)signedOut.DeepClone();
            return Task.FromResult((JsonObject)current.DeepClone());
        });
        UiShow(form);
        var shell=UiDescendants(form).Single(c=>c.Name=="dashboard");var gate=UiDescendants(form).Single(c=>c.Name=="login-gate");
        UiAssert(gate.Visible && !shell.Visible && commands.SequenceEqual(new[]{"Status"}),"INITIAL_LOGIN_PAGE_WAS_BYPASSED_OR_PREPARED_A_TUNNEL");
        UiRecoveryReachable(form,"LOGIN_PAGE");
        var usernameBox=UiDescendants(form).OfType<TextBox>().Single(c=>c.AccessibleName=="登录账号");var passwordBox=UiDescendants(form).OfType<TextBox>().Single(c=>c.AccessibleName=="密码");
        UiAssert(usernameBox.Visible && passwordBox.Visible && passwordBox.UseSystemPasswordChar,"LOGIN_FIELDS_HIDDEN_OR_PASSWORD_UNMASKED");
        Directory.CreateDirectory("dist/review");
        using(var image=new Bitmap(form.Width,form.Height)){form.DrawToBitmap(image,new Rectangle(Point.Empty,form.Size));image.Save("dist/review/proxy-login-rc28.png");}
        usernameBox.Text="synthetic-user";passwordBox.Text="synthetic-password";
        UiDescendants(form).OfType<Button>().Single(c=>c.Text=="登录").PerformClick();
        UiPumpUntil(()=>shell.Visible && !gate.Visible,"SUCCESSFUL_LOGIN_DID_NOT_OPEN_DASHBOARD");
        UiPumpUntil(()=>commands.Contains("Prepare"),"REGISTERED_LOGIN_DID_NOT_PREPARE_WINDOW");
        UiAssert(commands.SequenceEqual(new[]{"Status","LoginRemembered","Prepare"}) && passwordBox.Text.Length==0,"LOGIN_WAS_REPEATED_OR_PASSWORD_RETAINED_IN_UI");
        var version=UiDescendants(form).Single(c=>c.Name=="app-version");
        UiAssert(UiContrast(version.ForeColor,version.BackColor)>=4.5 && form.Text=="Proxy","PUBLIC_BRANDING_OR_VERSION_CONTRAST_INCORRECT");
        var tools=UiDescendants(form).Single(c=>c.Name=="toolsContent");UiAssert(!tools.Visible,"DIAGNOSTICS_NOT_COLLAPSED_BY_DEFAULT");
        UiButton(form,"diagnostics-toggle").PerformClick();Application.DoEvents();
        var actions=UiDescendants(form).Single(c=>c.Name=="diagnostic-actions").Controls.Cast<Control>().ToArray();
        Console.WriteLine("UI_DIAGNOSTIC_COLUMNS="+string.Join(";",actions.Select(c=>c.Text+":"+c.Bounds)));
        using(var image=new Bitmap(form.Width,form.Height)){form.DrawToBitmap(image,new Rectangle(Point.Empty,form.Size));image.Save("dist/review/proxy-diagnostics-rc28.png");}
        UiAssert(tools.Visible && actions.Length==5 && actions.Max(c=>c.Width)-actions.Min(c=>c.Width)<=1,"DIAGNOSTIC_BUTTON_COLUMNS_NOT_ALIGNED");
        var metrics=UiDescendants(form).Single(c=>c.Name=="connectionMetrics");int metricHeight=metrics.Height;
        var card=UiDescendants(form).Single(c=>c.Name=="connectionSection");int cardHeight=card.Height;
        foreach(string mode in Enumerable.Range(0,12).SelectMany(_=>new[]{"connected","protected","recovery","disconnected"})){
            var state=(JsonObject)ready.DeepClone();state["mode"]=mode;state["transport"]="wireguard-udp";state["verified_exit_ip"]="152.67.156.100";state["verified_exit_ipv6"]="2603:c020:c015:8100::10";
            state["guard"]=mode!="disconnected";state["intent"]=mode!="disconnected";state["error"]=mode=="recovery"?"RECOVERY_REQUIRED":"";
            form.Display(state);Application.DoEvents();
            UiAssert(metrics.Height==metricHeight && Math.Abs(card.Height-cardHeight)<=2,"CONNECTION_STATE_REFRESH_CREATED_EMPTY_LAYOUT_SPACE");
            UiAssert(metrics.Controls.Cast<Control>().All(c=>metrics.ClientRectangle.Contains(c.Bounds)),"METRIC_CELL_CLIPPED_AFTER_STATE_TRANSITION");
        }
        UiAssert(!UiDescendants(form).Any(c=>c.Visible && c.Text.Contains("Oracle",StringComparison.OrdinalIgnoreCase)) && !form.ConnectionReport.Contains("oracle",StringComparison.OrdinalIgnoreCase),"PUBLIC_UI_STILL_EXPOSES_PROVIDER_BRANDING");
        using(var image=new Bitmap(form.Width,form.Height)){form.DrawToBitmap(image,new Rectangle(Point.Empty,form.Size));image.Save("dist/review/proxy-dashboard-rc28.png");}
        Task logout=form.Act("Logout");UiPumpUntil(()=>logout.IsCompleted,"LOGOUT_PAGE_TRANSITION_STALLED");
        UiAssert(gate.Visible && !shell.Visible && usernameBox.Text.Length==0 && passwordBox.Text.Length==0,"LOGOUT_DID_NOT_RETURN_TO_EMPTY_LOGIN_PAGE");
        Console.WriteLine("REAL_LOGIN_FIRST_FORM_REMEMBERED_LOGIN_LOGOUT_INTEGRATED_LAYOUT_EQUAL_BUTTONS_STABLE_METRICS_AND_PROVIDER_NEUTRAL_BRANDING=PASS");
    }

    private static JsonObject UiReady(JsonObject original)
    {
        var value=(JsonObject)original.DeepClone();value["ok"]=true;value["login_authenticated"]=true;value["intent"]=false;value["guard"]=false;value["tun_permitted"]=false;
        value["mode"]="disconnected";value["error"]="";value["core_pid"]=0U;value["quick_ready"]=true;value["preparing"]=false;
        value["native_udp_8443_available"]=true;value["native_udp_port_preference"]=8443;value["transport_preference"]="udp";
        long now=DateTimeOffset.UtcNow.ToUnixTimeSeconds();value["received_at"]=now;value["observed_at"]=now;return value;
    }
    private static void UiShow(MainForm form)
    {
        form.Show();Application.DoEvents();StopUiPolling(form);form.PerformLayout();Application.DoEvents();
    }
    private static void UiDirectApplicationSettings(JsonObject original)
    {
        const string selectedPath=@"E:\Program Files (x86)\Netease\GameViewer\GameViewer.exe";
        var state=UiReady(original);
        state["direct_applications"]=new JsonArray(new JsonObject{["path"]=selectedPath,["status"]="saved"});
        string? removed=null;
        using var form=new MainForm((command,argument,_)=>{
            if(command=="RemoveDirectApplication"){removed=argument;state["direct_applications"]=new JsonArray();}
            return Task.FromResult((JsonObject)state.DeepClone());
        });
        UiShow(form);form.Display(state);Application.DoEvents();
        var open=UiButton(form,"direct-applications");
        UiAssert(open.Visible && open.Enabled,"DIRECT_APPLICATIONS_AVAILABLE_FROM_CONNECTION_PAGE");
        Exception? failure=null;
        form.BeginInvoke((Action)(()=>{
            using var stop=new System.Windows.Forms.Timer{Interval=3000};
            var dialog=Application.OpenForms.Cast<Form>().Single(f=>f.Name=="direct-application-settings");
            stop.Tick+=(_,_)=>dialog.Close();stop.Start();
            try{
                var paths=(ListBox)UiDescendants(dialog).Single(c=>c.Name=="direct-app-paths");
                UiAssert(paths.Items.Count==1 && (paths.Items[0]?.ToString()?.Contains(selectedPath)??false),"DIRECT_APPLICATIONS_SHOW_FULL_EXECUTABLE_PATH");
                var add=UiButton(dialog,"add-direct-app");var remove=UiButton(dialog,"remove-direct-app");
                state["intent"]=true;state["mode"]="connected";state["guard"]=true;state["tun_permitted"]=true;
                state["direct_applications"]![0]!["status"]="active";form.Display(state);Application.DoEvents();
                paths.SelectedIndex=0;
                UiAssert(!add.Enabled && !remove.Enabled && paths.Items[0]!.ToString()!.Contains("直连已启用"),"LIVE_DIRECT_APPLICATION_LIST_IS_READ_ONLY");
                state["intent"]=false;state["mode"]="disconnected";state["guard"]=false;state["tun_permitted"]=false;
                form.Display(state);Application.DoEvents();
                UiAssert(add.Enabled && remove.Enabled,"DISCONNECTED_DIRECT_APPLICATION_LIST_IS_EDITABLE");
                remove.PerformClick();
                UiPumpUntil(()=>removed==selectedPath && paths.Items.Count==0,"DIRECT_APPLICATION_REMOVAL_SENDS_EXACT_PATH_AND_REFRESHES_LIST");
            }catch(Exception error){failure=error;}
            finally{dialog.Close();}
        }));
        open.PerformClick();
        if(failure is not null)throw failure;
        UiAssert(removed==selectedPath,"DIRECT_APPLICATION_DIALOG_DID_NOT_REMOVE_APPLICATION");
        Console.WriteLine("DIRECT_APPLICATION_UI_FULL_PATH_AND_DISCONNECTED_EDITING=PASS");
    }
    private static void UiRecoveryReachable(MainForm form,string evidence)
    {
        var recovery=UiButton(form,"emergency-recovery");
        UiAssert(form.Enabled && recovery.Visible && recovery.Enabled && recovery.CanSelect,evidence+"_RECOVERY_DISABLED");
        Rectangle button=recovery.RectangleToScreen(recovery.ClientRectangle);
        UiAssert(button.Width>0 && button.Height>0,evidence+"_RECOVERY_EMPTY");
        for(Control? ancestor=recovery.Parent;ancestor is not null;ancestor=ancestor.Parent)
            UiAssert(ancestor.RectangleToScreen(ancestor.ClientRectangle).Contains(button),evidence+"_RECOVERY_CLIPPED_BY_"+ancestor.Name);
        var center=new Point(button.Left+button.Width/2,button.Top+button.Height/2);
        UiAssert(recovery.Parent!.GetChildAtPoint(recovery.Parent.PointToClient(center),GetChildAtPointSkip.Invisible|GetChildAtPointSkip.Disabled)==recovery,evidence+"_RECOVERY_HIT_TEST_BLOCKED");
    }
    private static void UiLayoutRegression(JsonObject source)
    {
        var state=UiReady(source);
        state["devices"]!.AsArray().Add(new JsonObject{["id"]="bbccddeeff00",["name"]="Remote fixture",["current"]=false,["revoked"]=false});
        state["devices"]!.AsArray().Add(new JsonObject{["id"]="bbccddeeff11",["name"]="Revoked fixture",["current"]=false,["revoked"]=true});
        using var form=new MainForm((_,_,_)=>Task.FromResult((JsonObject)state.DeepClone()));
        UiShow(form);
        var viewport=(ScrollableControl)UiDescendants(form).Single(control=>control.Name=="viewport");
        var maintenance=UiDescendants(form).Single(control=>control.Name=="system-maintenance");
        var devicesCard=UiDescendants(form).Single(control=>control.Name=="device-management-section");
        var devices=UiDescendants(devicesCard).OfType<ListBox>().Single(control=>control.Name=="my-devices");
        var delete=UiButton(devicesCard,"delete-device");
        var navigateDevices=UiButton(form,"navigate-devices");
        UiAssert(!UiDescendants(form).Any(c=>c.Name=="device-details-toggle"),"DEVICE_LIST_STILL_BEHIND_A_DUPLICATE_DISCLOSURE");
        UiButton(form,"diagnostics-toggle").PerformClick();Application.DoEvents();
        var maintenanceToggle=UiButton(form,"maintenance-toggle");
        Directory.CreateDirectory("dist/review");
        foreach(var size in new[]{new Size(900,600),new Size(1080,820)}){
            form.Size=size;
            foreach(bool pending in new[]{false,true}){
                state["device_registered"]=!pending;state["registration"]!["status"]=pending?"pending":"registered";
                form.Display(state);Application.DoEvents();
                if(pending){
                    UiAssert(UiDescendants(form).Single(c=>c.Name=="login-gate").Visible && !UiDescendants(form).Single(c=>c.Name=="dashboard").Visible,"UNREGISTERED_DEVICE_REVEALED_CONNECTION_PAGE");
                    UiRecoveryReachable(form,"PENDING_ADMISSION");continue;
                }
                navigateDevices.PerformClick();Application.DoEvents();
                UiAssert(devicesCard.Visible && devices.Visible && delete.Visible &&
                    viewport.RectangleToScreen(viewport.ClientRectangle).IntersectsWith(devices.RectangleToScreen(devices.ClientRectangle)),"DEVICE_NAVIGATION_DID_NOT_REVEAL_LIST");
                var visibleDevices=devices.Items.Cast<object>().Select(devices.GetItemText).ToArray();
                UiAssert(visibleDevices.Length==2 && visibleDevices.Any(label=>label?.Contains("Known test PC")==true && label.Contains("本机")) &&
                    visibleDevices.Any(label=>label?.Contains("Remote fixture")==true),"DEVICE_LIST_MISSED_ACTIVE_DEVICE_OR_INCLUDED_REVOKED_DEVICE");
                devices.ClearSelected();UiAssert(!delete.Enabled,"DELETE_ALLOWED_WITHOUT_SELECTED_DEVICE");
                devices.SelectedIndex=Array.FindIndex(visibleDevices,label=>label?.Contains("Remote fixture")==true);
                UiAssert(delete.Enabled,"SELECTING_ACTIVE_REMOTE_DEVICE_DID_NOT_ENABLE_DELETE");
                viewport.ScrollControlIntoView(delete);Application.DoEvents();
                UiAssert(viewport.RectangleToScreen(viewport.ClientRectangle).Contains(delete.RectangleToScreen(delete.ClientRectangle)),"DEVICE_DELETE_ACTION_UNREACHABLE");
                foreach(bool expandedMaintenance in new[]{false,true}){
                    if(maintenance.Visible!=expandedMaintenance){viewport.ScrollControlIntoView(maintenanceToggle);maintenanceToggle.PerformClick();Application.DoEvents();}
                    form.PerformLayout();Application.DoEvents();
                    UiAssert(maintenance.Visible==expandedMaintenance,"MAINTENANCE_DISCLOSURE_DID_NOT_CHANGE");
                    UiAssert(!UiDescendants(form).OfType<ScrollableControl>().Any(control=>control.AutoScroll && control.HorizontalScroll.Visible),"EXPANDED_UI_HAS_HORIZONTAL_SCROLL");
                    if(expandedMaintenance){
                        var actions=UiDescendants(maintenance).OfType<Button>().ToArray();
                        UiAssert(actions.Length>=4,"MAINTENANCE_ACTIONS_MISSING");
                        foreach(var action in actions){
                            UiAssert(action.Visible && action.Enabled && action.Parent!.ClientRectangle.Contains(action.Bounds),"MAINTENANCE_CHILD_CLIPPED_"+action.Text);
                            viewport.ScrollControlIntoView(action);Application.DoEvents();
                            var visible=action.RectangleToScreen(action.ClientRectangle);
                            for(Control? ancestor=action.Parent;ancestor is not null;ancestor=ancestor.Parent)
                                UiAssert(ancestor.RectangleToScreen(ancestor.ClientRectangle).Contains(visible),"MAINTENANCE_ACTION_UNREACHABLE_"+action.Text);
                        }
                    }
                    viewport.ScrollControlIntoView(maintenanceToggle);Application.DoEvents();
                    UiRecoveryReachable(form,"LAYOUT");
                    var recovery=UiButton(form,"emergency-recovery");
                    Console.WriteLine($"UI_LAYOUT_RECT dpi={form.DeviceDpi} size={form.Width}x{form.Height} maintenance={expandedMaintenance} panel={maintenance.Width}x{maintenance.Height} recovery={recovery.Bounds}");
                    if(expandedMaintenance){using var image=new Bitmap(form.Width,form.Height);form.DrawToBitmap(image,new Rectangle(Point.Empty,form.Size));image.Save($"dist/review/windows-maintenance-{size.Width}x{size.Height}-dpi-{form.DeviceDpi}.png");}
                }
            }
        }
        form.Hide();Console.WriteLine("MINIMUM_AND_NORMAL_WINDOWS_KEEP_DEVICE_MANAGEMENT_AND_MAINTENANCE_REACHABLE_WITHOUT_HORIZONTAL_SCROLL=PASS");
    }
    private static void UiRequestDeadlineRegression(JsonObject source)
    {
        var ready=UiReady(source);var connected=(JsonObject)ready.DeepClone();connected["mode"]="connected";connected["intent"]=true;connected["guard"]=true;connected["tun_permitted"]=true;connected["core_pid"]=234U;connected["transport"]="wireguard-udp";connected["product_version"]="fixture-current-response";
        // Keep timeouts short versus the message-pump bound while allowing
        // synchronous font/layout work on a contended Windows runner.
        var budget=TimeSpan.FromMilliseconds(350);
        UiAssert(CompatibilityDiagnostics.LoopbackPorts("http=127.0.0.1:7890;https=http://user:secret@localhost:10809/private?token=hidden;socks=[::1]:10808;remote.example:1234").SequenceEqual(new[]{7890,10808,10809}),"COMPATIBILITY_PROXY_PARSE_MUST_ONLY_RETURN_SORTED_LOOPBACK_PORTS");
        UiAssert(CompatibilityDiagnostics.LoopbackPorts("https://secret.example/path?token=hidden").Length==0,"COMPATIBILITY_PROXY_PARSE_EXPORTED_REMOTE_ENDPOINT");
        foreach(int recoveryResult in new[]{0,3,4}){
            var helper=new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);var recoveryCalls=new List<string>();
            var recoveryStatus=new TaskCompletionSource<JsonObject>(TaskCreationOptions.RunContinuationsAsynchronously);
            bool checkingResult=false;
            using var recoveringForm=new MainForm((command,_,_)=>{recoveryCalls.Add(command);return checkingResult && command=="Status"?recoveryStatus.Task:Task.FromResult((JsonObject)ready.DeepClone());},budget,budget,_=>helper.Task);
            UiShow(recoveringForm);recoveryCalls.Clear();Task recovery=recoveringForm.RecoverDirect();UiPumpFor(20);
            int heartbeat=0;recoveringForm.BeginInvoke((Action)(()=>heartbeat++));UiPumpUntil(()=>heartbeat==1,"RECOVERY_BLOCKED_UI_HEARTBEAT");
            UiAssert(!UiButton(recoveringForm,"emergency-recovery").Enabled,"RECOVERY_ALLOWED_DUPLICATE_UAC");
            Task<bool> pendingClose=recoveringForm.QuitClient();UiPumpUntil(()=>pendingClose.IsCompleted,"RECOVERY_CLOSE_DID_NOT_RETURN");
            UiAssert(!pendingClose.Result && !recoveringForm.IsDisposed && !recoveryCalls.Contains("Quit"),"RECOVERY_CLOSE_RACED_SERVICE_RESTART");
            checkingResult=true;helper.SetResult(recoveryResult);UiPumpUntil(()=>recoveryCalls.Contains("Status"),"RECOVERY_RESULT_SKIPPED_STATUS");
            Task<bool> verifyingClose=recoveringForm.QuitClient();UiPumpUntil(()=>verifyingClose.IsCompleted,"RECOVERY_VERIFICATION_CLOSE_STUCK");
            UiAssert(!verifyingClose.Result && !recoveringForm.IsDisposed && !recoveryCalls.Contains("Quit"),"RECOVERY_CLOSE_RACED_FINAL_STATUS");
            recoveryStatus.SetResult((JsonObject)ready.DeepClone());UiPumpUntil(()=>recovery.IsCompleted,"RECOVERY_RESULT_DID_NOT_RECONCILE");
            UiAssert(recovery.IsCompletedSuccessfully && recoveryCalls.Contains("Status"),"RECOVERY_RESULT_SKIPPED_FRESH_STATUS");
            UiAssert(UiButton(recoveringForm,"connect").Enabled,"RECOVERY_LEFT_ACTIONS_DISABLED");
            Task<bool> closed=recoveringForm.QuitClient();UiPumpUntil(()=>closed.IsCompleted,"POST_RECOVERY_QUIT_STUCK");
            UiAssert(closed.Result && recoveringForm.IsDisposed,"POST_RECOVERY_SAFE_QUIT_DID_NOT_CLOSE");
        }
        Console.WriteLine("RECOVERY_SUCCESS_FAILURE_AND_UAC_CANCEL_RECONCILE_SERVICE_REENABLE_ACTIONS_AND_ALLOW_SAFE_CLOSE=PASS");
        var oldRead=new TaskCompletionSource<JsonObject>(TaskCreationOptions.RunContinuationsAsynchronously);bool armed=false;var calls=new List<string>();
        using(var form=new MainForm((command,_,_)=>{calls.Add(command);if(armed && command=="Status")return oldRead.Task;return Task.FromResult((JsonObject)(command=="Connect"?connected:ready).DeepClone());},budget,budget)){
            UiShow(form);UiAssert(calls.SequenceEqual(new[]{"Status","Prepare"}),"STARTUP_DID_NOT_PREPARE_EXACTLY_ONCE");calls.Clear();armed=true;
            Task poll=form.Act("Status");int heartbeat=0;form.BeginInvoke((Action)(()=>heartbeat++));
            UiPumpUntil(()=>poll.IsCompleted && heartbeat==1,"PASSIVE_STATUS_TIMEOUT_BLOCKED_UI");
            UiAssert(poll.IsCompletedSuccessfully && calls.SequenceEqual(new[]{"Status"}),"PASSIVE_STATUS_TIMEOUT_REPEATED_PREPARE");UiRecoveryReachable(form,"PASSIVE_TIMEOUT");
            Task click=form.Act("Connect");UiPumpUntil(()=>click.IsCompleted,"CONNECT_AFTER_STATUS_TIMEOUT_WAS_LOST");
            UiAssert(click.IsCompletedSuccessfully && calls.SequenceEqual(new[]{"Status","Connect"}),"CONNECT_AFTER_STATUS_TIMEOUT_NOT_SENT");
            var stale=(JsonObject)ready.DeepClone();stale["product_version"]="fixture-stale-response";oldRead.SetResult(stale);UiPumpFor(100);
            UiAssert(form.ConnectionReport.Contains("fixture-current-response") && !form.ConnectionReport.Contains("fixture-stale-response"),"LATE_STATUS_OVERWROTE_NEW_CONNECT_STATE");
        }
        Console.WriteLine("STATUS_HAS_BOUNDED_WAIT_UI_HEARTBEAT_AND_LATE_STATUS_CANNOT_OVERWRITE_CONNECT=PASS");
        var oldConnect=new TaskCompletionSource<JsonObject>(TaskCreationOptions.RunContinuationsAsynchronously);armed=false;
        using(var form=new MainForm((command,_,_)=>armed && command=="Connect"?oldConnect.Task:Task.FromResult((JsonObject)ready.DeepClone()),budget,budget)){
            UiShow(form);armed=true;Task click=form.Act("Connect");UiPumpFor(20);UiRecoveryReachable(form,"ACTIVE_PENDING");
            int heartbeat=0;form.BeginInvoke((Action)(()=>heartbeat++));UiPumpUntil(()=>click.IsCompleted && heartbeat==1,"ACTIVE_CONNECT_TIMEOUT_BLOCKED_UI");
            UiAssert(click.IsCompletedSuccessfully && form.Enabled,"ACTIVE_CONNECT_TIMEOUT_LEFT_UI_BUSY");
            UiAssert(!UiDescendants(form).OfType<Button>().Single(button=>button.Text=="连接").Enabled,"UNCERTAIN_CONNECT_ALLOWED_ANOTHER_MUTATION_BEFORE_STATUS");UiRecoveryReachable(form,"ACTIVE_TIMEOUT");
            Task status=form.Act("Status");UiPumpUntil(()=>status.IsCompleted,"POST_TIMEOUT_STATUS_DID_NOT_COMPLETE");
            UiAssert(UiDescendants(form).OfType<Button>().Single(button=>button.Text=="连接").Enabled,"FRESH_STATUS_DID_NOT_RESTORE_NORMAL_ACTIONS");
            string authoritative=form.ConnectionReport;oldConnect.SetResult((JsonObject)connected.DeepClone());UiPumpFor(100);
            UiAssert(form.ConnectionReport==authoritative,"LATE_CONNECT_OVERWROTE_NEW_STATUS");
        }
        Console.WriteLine("CONNECT_HAS_BOUNDED_WAIT_EMERGENCY_RECOVERY_STAYS_REACHABLE_AND_LATE_RESPONSE_IS_IGNORED=PASS");
        var delayedQuit=new TaskCompletionSource<JsonObject>(TaskCreationOptions.RunContinuationsAsynchronously);armed=false;bool acknowledge=false;
        using(var form=new MainForm((command,_,_)=>command=="Quit" && armed && !acknowledge?delayedQuit.Task:Task.FromResult((JsonObject)ready.DeepClone()),budget,budget)){
            UiShow(form);armed=true;Task<bool> quit=form.QuitClient();UiPumpFor(20);UiRecoveryReachable(form,"QUIT_PENDING");
            UiPumpUntil(()=>quit.IsCompleted,"QUIT_TIMEOUT_BLOCKED_UI");UiAssert(!quit.Result && !form.IsDisposed,"QUIT_TIMEOUT_CLOSED_WITHOUT_SAFE_ACK");UiRecoveryReachable(form,"QUIT_TIMEOUT");
            delayedQuit.SetResult((JsonObject)ready.DeepClone());UiPumpFor(100);UiAssert(!form.IsDisposed,"LATE_QUIT_ACK_CLOSED_WINDOW_WITHOUT_RETRY");
            acknowledge=true;Task<bool> retry=form.QuitClient();UiPumpUntil(()=>retry.IsCompleted,"QUIT_RETRY_DID_NOT_FINISH");UiAssert(retry.Result && form.IsDisposed,"FRESH_SAFE_ACK_DID_NOT_ALLOW_EXPLICIT_EXIT");
        }
        Console.WriteLine("QUIT_TIMEOUT_KEEPS_WINDOW_AND_RECOVERY_OPEN_LATE_ACK_IGNORED_FRESH_SAFE_ACK_REQUIRED=PASS");
        var closeAck=new TaskCompletionSource<JsonObject>(TaskCreationOptions.RunContinuationsAsynchronously);int closeRequests=0;armed=false;
        using(var form=new MainForm((command,_,_)=>{if(armed && command=="Quit"){closeRequests++;return closeAck.Task;}return Task.FromResult((JsonObject)ready.DeepClone());},budget,budget)){
            UiShow(form);armed=true;form.Close();
            UiAssert(closeRequests==1 && !form.IsDisposed,"WINDOW_CLOSE_DID_NOT_WAIT_FOR_SERVICE_ACK");UiRecoveryReachable(form,"WINDOW_CLOSE_PENDING");
            closeAck.SetResult((JsonObject)ready.DeepClone());UiPumpUntil(()=>form.IsDisposed,"WINDOW_CLOSE_DID_NOT_FINISH_AFTER_SAFE_ACK");
            UiAssert(closeRequests==1,"WINDOW_CLOSE_RECURSIVELY_SENT_MULTIPLE_QUIT_COMMANDS");
        }
        Console.WriteLine("REAL_FORM_CLOSING_EVENT_DEFERS_DISPOSAL_UNTIL_SAFE_SERVICE_ACK=PASS");
        var pendingMutation=new TaskCompletionSource<JsonObject>(TaskCreationOptions.RunContinuationsAsynchronously);var barrier=new TaskCompletionSource<JsonObject>(TaskCreationOptions.RunContinuationsAsynchronously);armed=false;calls.Clear();
        using(var form=new MainForm((command,_,_)=>{calls.Add(command);if(armed && command=="Connect")return pendingMutation.Task;if(armed && command=="Status")return barrier.Task;return Task.FromResult((JsonObject)ready.DeepClone());},budget,budget)){
            UiShow(form);calls.Clear();armed=true;Task click=form.Act("Connect");UiPumpFor(20);Task<bool> quit=form.QuitClient();
            UiPumpUntil(()=>click.IsCompleted && quit.IsCompleted,"CLOSE_DURING_CONNECT_TIMEOUT_BLOCKED_UI");
            UiAssert(!quit.Result && !form.IsDisposed && calls.Contains("Connect") && calls.Contains("Status") && !calls.Contains("Quit"),"UNCONFIRMED_MUTATION_SKIPPED_STATUS_BARRIER_ON_EXIT");UiRecoveryReachable(form,"QUIT_BARRIER_TIMEOUT");
            pendingMutation.SetResult((JsonObject)connected.DeepClone());barrier.SetResult((JsonObject)ready.DeepClone());UiPumpFor(100);
            UiAssert(!form.IsDisposed && !calls.Contains("Quit"),"LATE_BARRIER_TRIGGERED_UNREQUESTED_QUIT");
        }
        Console.WriteLine("CLOSE_DURING_CONNECT_REQUIRES_A_FRESH_SERIAL_SERVICE_BARRIER_AND_NEVER_ASSUMES_SAFE_OFF=PASS");
    }
    private static void RuntimeQueuedCancellationRegression()
    {
        using var runtime=new VpnRuntime();
        bool identityRequired=false;
        try{runtime.Command(new JsonObject{["version"]=1,["command"]="AttachConnect",["expected_version"]=DeviceRegistration.Version}).GetAwaiter().GetResult();}
        catch(IOException error)when(error.Message=="CLIENT_IDENTITY_REQUIRED"){identityRequired=true;}
        UiAssert(identityRequired,"FUSED_CONNECT_MUST_CAPTURE_ACTUAL_PIPE_CLIENT_IDENTITY");
        bool versionRequired=false;
        try{runtime.Command(new JsonObject{["version"]=1,["command"]="AttachConnect",["expected_version"]="unmatched-candidate"}).GetAwaiter().GetResult();}
        catch(IOException error)when(error.Message=="SERVICE_VERSION_NOT_VERIFIED"){versionRequired=true;}
        UiAssert(versionRequired,"FUSED_CONNECT_MUST_VERIFY_VERSION_BEFORE_ADMITTING_MUTATION");
        Console.WriteLine("FUSED_CONNECT_WITHOUT_PIPE_CLIENT_IDENTITY_CANNOT_ENTER_RUNTIME=PASS");
        var gate=(SemaphoreSlim)typeof(VpnRuntime).GetField("_gate",System.Reflection.BindingFlags.NonPublic|System.Reflection.BindingFlags.Instance)!.GetValue(runtime)!;
        static JsonObject Status()=>new(){["version"]=1,["command"]="Status"};
        gate.Wait();using(var cancel=new CancellationTokenSource()){
            Task<JsonObject> pending=runtime.Command(Status(),cancel.Token);UiAssert(!pending.IsCompleted,"RUNTIME_GATE_FIXTURE_DID_NOT_QUEUE");cancel.Cancel();
            UiPumpUntil(()=>pending.IsCompleted,"CANCELLED_RUNTIME_COMMAND_REMAINED_QUEUED");
            UiAssert(pending.IsCanceled && gate.CurrentCount==0,"QUEUED_RUNTIME_CANCELLATION_EXECUTED_OR_RELEASED_AN_UNOWNED_GATE");
        }
        gate.Release();using(var cancelled=new CancellationTokenSource()){
            cancelled.Cancel();Task<JsonObject> pending=runtime.Command(Status(),cancelled.Token);UiPumpUntil(()=>pending.IsCompleted,"PRE_CANCELLED_RUNTIME_COMMAND_DID_NOT_CANCEL");
            UiAssert(pending.IsCanceled && gate.CurrentCount==1,"PRE_CANCELLED_RUNTIME_COMMAND_EXECUTED_OR_CORRUPTED_GATE");
        }
        Console.WriteLine("REAL_RUNTIME_GATE_REJECTS_QUEUED_AND_PRE_CANCELLED_COMMANDS_WITHOUT_EXECUTING_STATUS_OR_RELEASING_UNOWNED_GATE=PASS");
        void Set(string name,object value)=>typeof(VpnRuntime).GetField(name,System.Reflection.BindingFlags.NonPublic|System.Reflection.BindingFlags.Instance)!.SetValue(runtime,value);
        bool Preparing()=>(bool)typeof(VpnRuntime).GetProperty("Preparing",System.Reflection.BindingFlags.NonPublic|System.Reflection.BindingFlags.Instance)!.GetValue(runtime)!;
        bool CanCreate()=>(bool)typeof(VpnRuntime).GetProperty("CanCreateCore",System.Reflection.BindingFlags.NonPublic|System.Reflection.BindingFlags.Instance)!.GetValue(runtime)!;
        var preparedSecret=new DurableState{Token="synthetic-in-memory-only",ConnectIntent=false};
        LoginPolicy.Start(preparedSecret,DateTimeOffset.UtcNow.AddDays(1).ToUnixTimeSeconds(),true,"synthetic-user",DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        Set("_secret",preparedSecret);
        Set("_state",new JsonObject{["registration"]=new JsonObject{["status"]="registered"},["device"]=new JsonObject{["registered"]=true},["tunnel"]=new JsonObject()});
        Set("_prepareUntil",DateTimeOffset.UtcNow.AddMinutes(5));Set("_prepareMayStartCore",true);Set("_prepareRetryAfter",DateTimeOffset.UtcNow.AddMinutes(1));
        UiAssert(!Preparing() && !CanCreate(),"FAILED_PREPARE_IGNORED_RETRY_BACKOFF");
        Set("_prepareRetryAfter",DateTimeOffset.UtcNow.AddSeconds(-1));UiAssert(Preparing() && CanCreate(),"EXPLICIT_PREPARE_NEVER_RESUMES_AFTER_BACKOFF");
        Set("_prepareMayStartCore",false);UiAssert(!Preparing() && !CanCreate(),"EXPLICIT_OFF_DEAD_CORE_WAS_RECREATED_BY_PASSIVE_PREPARING_STATE");
        Set("_secret",new DurableState{Token="synthetic-in-memory-only",ConnectIntent=true});
        UiAssert(CanCreate(),"ACTIVE_CONNECTION_RECOVERY_WAS_BLOCKED_BY_COLD_PREPARE_PERMISSION");
        Console.WriteLine("REAL_RUNTIME_PREPARE_BACKOFF_AND_EXPLICIT_OFF_DO_NOT_RESTART_A_DEAD_STANDBY_CORE=PASS");
    }
    private static void ControlPipeCancellationRegression()
    {
        foreach(string ending in new[]{"eof","extra-byte","observer-stop"}){
            string name="OracleProxyUiFixture-"+Guid.NewGuid().ToString("N");
            using var server=new NamedPipeServerStream(name,PipeDirection.InOut,1,PipeTransmissionMode.Byte,PipeOptions.Asynchronous|PipeOptions.CurrentUserOnly,4096,4096);
            using var client=new NamedPipeClientStream(".",name,PipeDirection.InOut,PipeOptions.Asynchronous);
            using var connection=new CancellationTokenSource(TimeSpan.FromSeconds(2));
            Task accept=server.WaitForConnectionAsync(connection.Token),connect=client.ConnectAsync(connection.Token);
            UiPumpUntil(()=>accept.IsCompleted && connect.IsCompleted,"FIXTURE_PIPE_CONNECT_TIMEOUT");
            UiAssert(accept.IsCompletedSuccessfully && connect.IsCompletedSuccessfully,"FIXTURE_PIPE_CONNECT_FAILED");
            using var frameDeadline=new CancellationTokenSource(TimeSpan.FromSeconds(2));
            Task<string> read=ControlPipe.ReadFrame(server,32,frameDeadline.Token);
            Task write=ControlPipe.WriteFrame(client,"fixture-frame",32,frameDeadline.Token);
            UiPumpUntil(()=>read.IsCompleted && write.IsCompleted,"REAL_PIPE_FRAME_DID_NOT_FINISH");
            UiAssert(write.IsCompletedSuccessfully && read.IsCompletedSuccessfully && read.Result=="fixture-frame","REAL_PIPE_FRAME_BOUNDARY_INVALID");
            Task oversized=ControlPipe.WriteFrame(client,new string('x',33),32,CancellationToken.None);
            UiPumpUntil(()=>oversized.IsCompleted,"OVERSIZED_PIPE_WRITE_DID_NOT_REFUSE");
            UiAssert(oversized.Exception?.GetBaseException() is IOException {Message:"FRAME_TOO_LARGE"},"OVERSIZED_PIPE_WRITE_WAS_NOT_REFUSED");
            using var withdrawn=new CancellationTokenSource();withdrawn.Cancel();
            Task cancelledWrite=ControlPipe.WriteFrame(client,"must-not-write",32,withdrawn.Token);
            UiPumpUntil(()=>cancelledWrite.IsCompleted,"PRE_CANCELLED_PIPE_WRITE_DID_NOT_STOP");
            UiAssert(cancelledWrite.IsCanceled,"PRE_CANCELLED_PIPE_WRITE_IGNORED_CANCELLATION");
            using var admission=new CancellationTokenSource();using var stop=new CancellationTokenSource();
            Task observer=ControlPipe.ObserveClientEnd(server,admission,stop.Token);
            if(ending=="eof")client.Dispose();
            else if(ending=="extra-byte"){
                Task extra=client.WriteAsync(new byte[]{65},frameDeadline.Token).AsTask();
                UiPumpUntil(()=>extra.IsCompleted,"FIXTURE_EXTRA_PIPE_BYTE_DID_NOT_WRITE");UiAssert(extra.IsCompletedSuccessfully,"FIXTURE_EXTRA_PIPE_BYTE_FAILED");
            }else stop.Cancel();
            UiPumpUntil(()=>observer.IsCompleted,"REAL_PIPE_CLIENT_END_OBSERVER_DID_NOT_FINISH");
            UiAssert(observer.IsCompletedSuccessfully && admission.IsCancellationRequested==(ending!="observer-stop"),"CLIENT_END_ADMISSION_CANCELLATION_INVALID_"+ending);
            Console.WriteLine("REAL_DISPOSABLE_PIPE_FRAME_AND_ADMISSION_"+ending.ToUpperInvariant().Replace('-','_')+"=PASS");
        }
    }
    private static async Task<int> RoguePipe()
    {
        using var server=new NamedPipeServerStream(Platform.Pipe,PipeDirection.InOut,1,PipeTransmissionMode.Byte,PipeOptions.Asynchronous|PipeOptions.CurrentUserOnly);
        var client=Task.Run(async()=>{try{await ControlPipe.Send("Login","SYNTHETIC_ACCOUNT","SYNTHETIC_PASSWORD");return false;}catch(IOException e){return e.Message=="SERVICE_IDENTITY_NOT_VERIFIED";}catch{return false;}});
        await server.WaitForConnectionAsync().WaitAsync(TimeSpan.FromSeconds(5));
        byte[] bytes=new byte[1];int count=await server.ReadAsync(bytes).AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        return await client && count==0?0:1;
    }
    private static async Task<int> MalformedPipe()
    {
        foreach(string frame in new[]{"{\"version\":1,\"command\":\"Status\",\"path\":\"C:\\\\Windows\"}","{\"version\":1,\"command\":\"Status\",\"command\":\"Run\"}",new string('x',9000)}){
            using var pipe=new NamedPipeClientStream(".",Platform.Pipe,PipeDirection.InOut,PipeOptions.Asynchronous,System.Security.Principal.TokenImpersonationLevel.Impersonation);
            await pipe.ConnectAsync(3000);byte[] data=Encoding.UTF8.GetBytes(frame+"\n");
            try{await pipe.WriteAsync(data);byte[] response=new byte[1];int n=await pipe.ReadAsync(response).AsTask().WaitAsync(TimeSpan.FromSeconds(5));if(n!=0)return 1;}catch(IOException){}
        }
        return 0;
    }
    private static void Rescue()
    {
        try{using var service=new ServiceController(Platform.Service);if(service.Status!=ServiceControllerStatus.Stopped){service.Stop();service.WaitForStatus(ServiceControllerStatus.Stopped,TimeSpan.FromSeconds(15));}}catch{}
        try{foreach(var p in Process.GetProcessesByName("Proxy.Core"))using(p){if(p.MainModule?.FileName==Platform.Core)p.Kill(true);}}catch{}
        try{IntPtr module=NativeLibrary.Load(Platform.Guard);uint result=Marshal.GetDelegateForFunctionPointer<Clear>(NativeLibrary.GetExport(module,"OpGuardClear"))();if(result==0)File.WriteAllText(Path.Combine(Root,"rescued"),"OWNED_FILTERS_CLEARED");}catch{}
    }
    private sealed class Fixture:ServiceBase
    {
        private readonly Func<Task> _run;
        internal Fixture(Func<Task>? run=null){_run=run??(()=>ProductTests.Run());ServiceName=Name;AutoLog=false;}
        protected override void OnStart(string[] args)=>Task.Run(async()=>{
            bool success=false;string result;
            try{await _run();success=true;result=string.Join('\n',Evidence)+"\nRESULT=PASS\n";}
            catch(Exception e){result=string.Join('\n',Evidence)+"\nRESULT=FAIL\nCATEGORY="+e.GetType().Name+"\nSTAGE="+e.Message.Replace('\n',' ')+"\n";}
            finally{if(!success)Rescue();}
            File.WriteAllText(Path.Combine(Root,"result.txt"),result);Stop();
        });
    }
    private static async Task<bool> Tcp()
    {
        using var client=new TcpClient();try{await client.ConnectAsync("1.1.1.1",443).WaitAsync(TimeSpan.FromSeconds(3));return true;}catch{return false;}
    }
    private static async Task<bool> Dns()
    {
        using var client=new UdpClient();client.Client.ReceiveTimeout=2500;
        // A cached answer after peer loss is legitimate and says nothing about
        // leakage. Use a fresh question for every actual packet-path assertion.
        byte[] id=RandomNumberGenerator.GetBytes(2);
        byte[] query=id.Concat(Convert.FromHexString("01000001000000000000")).Concat(new byte[]{32}).Concat(Encoding.ASCII.GetBytes(Guid.NewGuid().ToString("N"))).Concat(Convert.FromHexString("076578616d706c6503636f6d0000010001")).ToArray();
        try{await client.SendAsync(query,new IPEndPoint(IPAddress.Parse("1.1.1.1"),53));var r=await client.ReceiveAsync().WaitAsync(TimeSpan.FromSeconds(3));return r.Buffer.Length>12&&r.Buffer[0]==id[0]&&r.Buffer[1]==id[1];}catch{return false;}
    }
    private static (string Private,string Public) KeyPair(){byte[] k=RandomNumberGenerator.GetBytes(32),p=new byte[32];k[0]&=248;k[31]&=127;k[31]|=64;try{X25519.GeneratePublicKey(k,0,p,0);return(Convert.ToBase64String(k),Convert.ToBase64String(p));}finally{CryptographicOperations.ZeroMemory(k);CryptographicOperations.ZeroMemory(p);}}
    private static async Task<Process> Launch(JsonObject config,bool standby=false)
    {
        bool createsTun=standby || config["inbounds"] is JsonArray inbounds && inbounds.Any(item=>item?["type"]?.GetValue<string>()=="tun" && item?["interface_name"]?.GetValue<string>()=="OracleProxy");
        if(createsTun)Require(!NativeGuard.TunPresent,"FRESH_FIXTURE_TUN_LAUNCH_REQUIRES_NATIVE_ABSENCE");
        var start=new ProcessStartInfo(Platform.Core){UseShellExecute=false,CreateNoWindow=true,RedirectStandardInput=true,RedirectStandardOutput=true,RedirectStandardError=true,WorkingDirectory=Platform.Root};
        if(standby)start.ArgumentList.Add("--standby");
        config["log"]=new JsonObject{["level"]="debug",["timestamp"]=false};
        var p=Process.Start(start)!;p.ErrorDataReceived+=(_,line)=>{
            string value=(line.Data ?? "").ToLowerInvariant();
            foreach(string category in new[]{"handshake","completed","timeout","no route","unreachable","denied","refused","bind","listen","loopback","invalid","error","outbound connection","inbound connection"})
                if(value.Contains(category))CoreEvents.AddOrUpdate(category,1,(_,count)=>count+1);
        };p.BeginErrorReadLine();
        await p.StandardInput.WriteLineAsync(config.ToJsonString());await p.StandardInput.FlushAsync();
        try{
            if(await p.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(20))!="READY")throw new IOException("SYNTHETIC_CORE_START_FAILED");
            if(createsTun){
                if(standby)TunReceipt.RecordPrepared(p);else TunReceipt.Record(p);
                Require(File.Exists(TunReceipt.ReceiptPath),"FRESH_SYSTEM_TUN_CREATOR_RECEIPT_RECORDED");
            }
            return p;
        }catch{await Stop(p);throw;}
    }
    private static async Task Stop(Process? p)
    {
        if(p is null)return;
        if(!p.HasExited){p.StandardInput.Close();try{await p.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(8));}catch{p.Kill(true);await p.WaitForExitAsync();}}p.Dispose();
    }
    private static async Task RejectOrphanReceipt(JsonObject modified,ulong expectedLuid,string evidence)
    {
        byte[] original=File.ReadAllBytes(TunReceipt.ReceiptPath);bool dormant=NativeGuard.TunDormant;
        try{
            Platform.WriteAtomic(TunReceipt.ReceiptPath,Encoding.UTF8.GetBytes(modified.ToJsonString()));
            bool denied=false;
            try{await TunReceipt.RecoverOrphan();}
            catch(IOException error)when(error.Message=="TUN_OWNER_RECEIPT_INVALID"){denied=true;}
            Require(denied && NativeGuard.Active && NativeGuard.TunPresent && NativeGuard.TunLuid()==expectedLuid && NativeGuard.TunDormant==dormant,evidence);
        }finally{Platform.WriteAtomic(TunReceipt.ReceiptPath,original);}
    }
    private static async Task FixtureDormantAddress(bool remove)
    {
        var start=new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,"netsh.exe")){UseShellExecute=false,CreateNoWindow=true,RedirectStandardOutput=true,RedirectStandardError=true};
        var args=remove?new[]{"interface","ipv4","delete","address","name=OracleProxy","address=198.18.0.2","store=active"}:
            new[]{"interface","ipv4","add","address","name=OracleProxy","address=198.18.0.2","mask=255.255.255.255","store=active"};
        foreach(string arg in args)start.ArgumentList.Add(arg);
        using var process=Process.Start(start)!;
        await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(10));
        Require(process.ExitCode==0,remove?"OFF_DORMANT_FIXTURE_EXACT_IPV4_REMOVED":"OFF_DORMANT_FIXTURE_EXACT_IPV4_ADDED");
    }
    private static string FixtureTunAddresses()=>string.Join('|',NetworkInterface.GetAllNetworkInterfaces().Where(n=>n.Name=="OracleProxy")
        .SelectMany(n=>n.GetIPProperties().UnicastAddresses).Select(a=>a.Address.ToString()).Order(StringComparer.Ordinal));
    private static bool OffUnchanged(byte[] cipher)
    {
        var state=DurableState.Load();
        return !state.ConnectIntent && !state.RecoveryRequired && !NativeGuard.Active && !NativeGuard.TunPermitted &&
            File.ReadAllBytes(Path.Combine(Platform.StateRoot,"state.dpapi")).AsSpan().SequenceEqual(cipher);
    }
    private static async Task RejectDirtyDormantNativeHelper(ulong luid)
    {
        // CI-only defense-in-depth test: deliberately bypass the C# creator
        // gate and require the existing pinned Go helper to reject real dirty
        // native configuration independently. No new production API is added.
        if(!Platform.IsSystem)throw new UnauthorizedAccessException();
        Platform.VerifyProtected(Platform.Root);Platform.VerifyProtected(Platform.StateRoot);Platform.VerifyBundle(Platform.Root);
        var start=new ProcessStartInfo(Platform.Core){UseShellExecute=false,CreateNoWindow=true,WorkingDirectory=Platform.Root,
            RedirectStandardInput=true,RedirectStandardOutput=true,RedirectStandardError=true};
        start.ArgumentList.Add("--recover-dormant-adapter");
        using var child=Process.Start(start)!;
        using var deadline=new CancellationTokenSource(TimeSpan.FromSeconds(20));
        Task<string?> errors=TunReceipt.ReadErrors(child.StandardError.BaseStream,deadline.Token);
        Task<int> output=child.StandardOutput.BaseStream.ReadAsync(new byte[1],deadline.Token).AsTask();
        try{
            var input=new JsonObject{["guid"]=TunReceipt.AdapterGuid,["luid"]=luid};
            await child.StandardInput.WriteLineAsync(input.ToJsonString()).WaitAsync(deadline.Token);child.StandardInput.Close();
            await child.WaitForExitAsync(deadline.Token);
            Require(child.ExitCode==3 && await output==0 && await errors=="TUN_OWNER_DORMANT_IP_NOT_EMPTY",
                "REAL_OFF_DIRTY_NATIVE_HELPER_INDEPENDENTLY_REJECTS_IP_WITH_EXACT_REASON_AND_NO_STDOUT");
        }finally{
            if(!child.HasExited){child.Kill();try{await child.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(2));}catch{}}
            deadline.Cancel();try{await errors;}catch{}try{await output;}catch{}
        }
    }
    private static async Task OffDormantRecovery(JsonObject config,string[] uuPaths)
    {
        string statePath=Path.Combine(Platform.StateRoot,"state.dpapi");byte[] original=File.ReadAllBytes(statePath);
        Process? creator=null;
        try{
            NativeGuard.Clear();var off=DurableState.Load();off.Token="";off.ConnectIntent=false;off.RecoveryRequired=false;off.Save();
            byte[] offCipher=File.ReadAllBytes(statePath);
            Require(!NativeGuard.TunPresent && OffUnchanged(offCipher) && await Tcp() && await Dns(),"REAL_OFF_DORMANT_BASELINE_HAS_DURABLE_OFF_NO_GUARD_AND_DIRECT_TCP_DNS");
            creator=await Launch(config,standby:true);
            Require(NativeGuard.TunPresent && NativeGuard.TunDormant && VpnRuntime.TunnelInactive() && OffUnchanged(offCipher),"REAL_OFF_PREPARED_ADAPTER_IS_UNCONFIGURED_WITH_FRESH_CREATOR_RECEIPT");
            creator.Kill(true);await creator.WaitForExitAsync();creator.Dispose();creator=null;
            Require(NativeGuard.TunPresent && NativeGuard.TunDormant && OffUnchanged(offCipher),"REAL_OFF_HARD_KILL_LEAVES_PRESENT_UNCONFIGURED_ORPHAN_WITHOUT_INSTALLING_GUARD");
            ulong emptyLuid=NativeGuard.TunLuid();byte[] emptyReceipt=File.ReadAllBytes(TunReceipt.ReceiptPath);
            bool guardedDenied=false;
            try{await TunReceipt.RecoverOrphan();}
            catch(IOException error)when(error.Message=="TUN_OWNER_GUARD_REQUIRED"){guardedDenied=true;}
            Require(guardedDenied && NativeGuard.TunPresent && NativeGuard.TunLuid()==emptyLuid && OffUnchanged(offCipher) &&
                File.ReadAllBytes(TunReceipt.ReceiptPath).AsSpan().SequenceEqual(emptyReceipt) && await Tcp() && await Dns(),"REAL_GUARDED_ORPHAN_RECOVERY_STILL_REFUSES_PERSISTENT_OFF_WITHOUT_GUARD");
            Task<bool> duringTcp=Tcp(),duringDns=Dns();
            // Reproduce service restart after an Off/prepared core was killed:
            // initialization must use the same receipt-bound recovery as UAC.
            using(var restarting=new VpnRuntime())await restarting.Initialize();
            Require(await duringTcp && await duringDns && !NativeGuard.TunPresent && OffUnchanged(offCipher) && await Tcp() && await Dns(),
                "REAL_EMPTY_DORMANT_ORPHAN_RECOVERY_REMOVES_NATIVE_ROW_PRESERVES_OFF_AND_DIRECT_TCP_DNS_BEFORE_DURING_AFTER");

            creator=await Launch(config,standby:true);
            ulong dirtyLuid=NativeGuard.TunLuid();byte[] dirtyReceipt=File.ReadAllBytes(TunReceipt.ReceiptPath);
            await FixtureDormantAddress(false);
            string dirtyAddresses=FixtureTunAddresses();bool dirtyDormant=NativeGuard.TunDormant;
            Require(NativeGuard.TunPresent && NativeGuard.TunLuid()==dirtyLuid && dirtyAddresses.Split('|').Contains("198.18.0.2") &&
                OffUnchanged(offCipher) && File.ReadAllBytes(TunReceipt.ReceiptPath).AsSpan().SequenceEqual(dirtyReceipt),
                "REAL_OFF_DIRTY_IPV4_IS_PRESENT_ON_FRESH_PREPARED_CREATOR_NATIVE_IDENTITY");
            bool liveDirtyDenied=false;duringTcp=Tcp();duringDns=Dns();
            try{await VpnRuntime.RecoverStoppedTunnel(CancellationToken.None);}
            catch(IOException error)when(error.Message=="TUN_OWNER_CREATOR_STILL_RUNNING"){liveDirtyDenied=true;}
            Require(liveDirtyDenied && NativeGuard.TunPresent && NativeGuard.TunLuid()==dirtyLuid && NativeGuard.TunDormant==dirtyDormant &&
                FixtureTunAddresses()==dirtyAddresses && File.ReadAllBytes(TunReceipt.ReceiptPath).AsSpan().SequenceEqual(dirtyReceipt) &&
                OffUnchanged(offCipher) && await duringTcp && await duringDns && await Tcp() && await Dns(),
                "REAL_OFF_DIRTY_PARENT_REJECTS_LIVE_CREATOR_WITH_DEVICE_RECEIPT_POLICY_AND_DIRECT_NETWORK_PRESERVED");
            duringTcp=Tcp();duringDns=Dns();await RejectDirtyDormantNativeHelper(dirtyLuid);
            Require(NativeGuard.TunPresent && NativeGuard.TunLuid()==dirtyLuid && NativeGuard.TunDormant==dirtyDormant &&
                FixtureTunAddresses()==dirtyAddresses && File.ReadAllBytes(TunReceipt.ReceiptPath).AsSpan().SequenceEqual(dirtyReceipt) &&
                OffUnchanged(offCipher) && await duringTcp && await duringDns && await Tcp() && await Dns(),
                "REAL_OFF_DIRTY_NATIVE_REFUSAL_PRESERVES_CONFIGURATION_IDENTITY_RECEIPT_POLICY_AND_DIRECT_NETWORK");

            creator.Kill(true);await creator.WaitForExitAsync();creator.Dispose();creator=null;
            Require(NativeGuard.TunPresent && NativeGuard.TunLuid()==dirtyLuid && OffUnchanged(offCipher) &&
                File.ReadAllBytes(TunReceipt.ReceiptPath).AsSpan().SequenceEqual(dirtyReceipt),"REAL_OFF_ORPHAN_AFTER_DIRTY_CREATOR_EXIT_RETAINS_RECORDED_NATIVE_IDENTITY");
            string orphanAddresses=FixtureTunAddresses();bool orphanDormant=NativeGuard.TunDormant,orphanInactive=VpnRuntime.TunnelInactive();
            bool nativeDirtyDenied=false;duringTcp=Tcp();duringDns=Dns();
            try{await VpnRuntime.RecoverStoppedTunnel(CancellationToken.None);}
            catch(IOException error)when(error.Message=="TUN_OWNER_DORMANT_IP_NOT_EMPTY"){nativeDirtyDenied=true;}
            if(nativeDirtyDenied){
                Require(NativeGuard.TunPresent && NativeGuard.TunLuid()==dirtyLuid && NativeGuard.TunDormant==orphanDormant &&
                    FixtureTunAddresses()==orphanAddresses && File.ReadAllBytes(TunReceipt.ReceiptPath).AsSpan().SequenceEqual(dirtyReceipt) &&
                    OffUnchanged(offCipher) && await duringTcp && await duringDns && await Tcp() && await Dns(),
                    "REAL_OFF_ORPHAN_NATIVE_DIRTY_PARENT_REFUSAL_PRESERVES_CONFIGURATION_IDENTITY_RECEIPT_POLICY_AND_DIRECT_NETWORK");
                // Only remove the exact address this fixture added. Unknown
                // native errors/configuration never authorize broader cleanup.
                await FixtureDormantAddress(true);await VpnRuntime.RecoverStoppedTunnel(CancellationToken.None);
            }else{
                // A managed empty list alone is not evidence. The strict Go
                // native IP/route/DNS audit and final absence proof must pass.
                Require(orphanDormant && orphanInactive && !NativeGuard.TunPresent && OffUnchanged(offCipher) &&
                    await duringTcp && await duringDns && await Tcp() && await Dns(),
                    "OS_REMOVES_FAULT_ON_CREATOR_EXIT_CONFIRMED_BY_STRICT_NATIVE_EMPTY_AUDIT_AND_RECOVERY");
            }
            Require(!NativeGuard.TunPresent && OffUnchanged(offCipher) && await Tcp() && await Dns(),"REAL_OFF_DORMANT_FIXTURE_TEARDOWN_LEAVES_NO_NATIVE_INTERFACE_AND_DIRECT_NETWORK");
        }finally{
            await Stop(creator);
            Platform.WriteAtomic(statePath,original);NativeGuard.Apply(uuPaths);
        }
    }
    // Runs as the same disposable SYSTEM service used for recovery acceptance.
    // No account, WireGuard peer, network request or packet session is created.
    private static async Task RunParkedOffline()
    {
        Require(!NativeGuard.TunPresent && NativeGuard.ConfirmedAbsent,"REAL_SYSTEM_HOLDER_TEST_STARTS_WITH_NO_ADAPTER_OR_WFP_FILTER");
        var off=DurableState.Load();
        Require(!off.ConnectIntent && !off.RecoveryRequired && string.IsNullOrEmpty(off.Token),"REAL_SYSTEM_HOLDER_STARTS_SIGNED_OUT_AND_OFF");
        string offPath=Path.Combine(Platform.StateRoot,"state.dpapi");
        if(!File.Exists(offPath))off.Save();
        byte[] originalState=File.ReadAllBytes(offPath);
        await ExerciseNeverParkedCreator(originalState);
        await ExerciseOfflineHolder(crash:true);
        // Reopen the same fixed adapter identity from scratch; leaked disabled
        // bindings or an unrecovered device must not become the next baseline.
        await ExerciseOfflineHolder(crash:false);
        Require(File.ReadAllBytes(offPath).AsSpan().SequenceEqual(originalState),"REAL_SYSTEM_HOLDER_CRASH_PRESERVED_DURABLE_OFF_STATE");
    }

    private static async Task ExerciseNeverParkedCreator(byte[] offState)
    {
        // A fresh standby can die after publishing READY, before its first
        // activation or park. Its configuration has no peer or socket listener.
        var config=new JsonObject{["inbounds"]=new JsonArray(new JsonObject{
            ["type"]="tun",["tag"]="device",["interface_name"]="OracleProxy"
        })};
        Process? creator=null;
        try{
            creator=await Launch(config,standby:true);
            ulong luid=NativeGuard.TunLuid();
            using var serviceKey=Microsoft.Win32.Registry.LocalMachine.OpenSubKey(
                @"SYSTEM\CurrentControlSet\Services\OracleProxyService");
            Require(luid!=0 && NativeGuard.TunDormant && VpnRuntime.TunnelInactive() &&
                serviceKey is not null && serviceKey.GetValue("OracleProxyOriginalWintunBindings") is null &&
                OffUnchanged(offState),"REAL_OFF_NEVER_PARKED_CREATOR_HAS_NO_BINDING_TRANSACTION");
            creator.Kill(true);
            await creator.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(8));
            Require(NativeGuard.TunLuid()==luid && NativeGuard.TunDormant &&
                File.Exists(TunReceipt.ReceiptPath),"REAL_OFF_NEVER_PARKED_CRASH_HAS_EXACT_CREATOR_RECEIPT");
            await VpnRuntime.RecoverStoppedTunnel(CancellationToken.None);
            Require(!NativeGuard.TunPresent && serviceKey?.GetValue("OracleProxyOriginalWintunBindings") is null && OffUnchanged(offState),
                "REAL_OFF_NEVER_PARKED_CRASH_RECOVERS_WITHOUT_CHANGING_BINDINGS");
        }finally{await Stop(creator);}
    }

    private static async Task ExerciseOfflineHolder(bool crash)
    {
        using var core=new CoreProcess();
        using var deadline=new CancellationTokenSource(TimeSpan.FromSeconds(25));
        Process? observed=null;
        try{
            await core.PrepareHolder(deadline.Token);
            observed=Process.GetProcessById(checked((int)core.Pid));
            ulong luid=TunReceipt.VerifyRetained(observed);
            Require(luid!=0 && luid==NativeGuard.TunLuid() && core.StrictParked && NativeGuard.TunParked(luid) &&
                !core.TunActive && !core.HandshakeReplyReceived && core.NativePort is null && NativeGuard.ConfirmedAbsent,
                "REAL_SYSTEM_HOLDER_STRICT_EMPTY_WITH_EXACT_PROCESS_AND_RECEIPT");
            // Check that delayed Windows IP/route/DNS auto-configuration did not
            // invalidate a transient post-PnP empty observation.
            await Task.Delay(750,deadline.Token);
            Require(core.StrictParked && !observed.HasExited && TunReceipt.VerifyRetained(observed)==luid,
                "REAL_SYSTEM_HOLDER_REMAINS_STRICTLY_EMPTY");
            if(crash){
                // Let the independent runner inspect the actual parked adapter
                // while it exists; these files contain only a public test LUID.
                string ready=Path.Combine(Root,"park-ready");
                File.WriteAllText(ready+".pending",luid.ToString(System.Globalization.CultureInfo.InvariantCulture));
                File.Move(ready+".pending",ready);
                while(!File.Exists(Path.Combine(Root,"park-observed")))await Task.Delay(40,deadline.Token);
                observed.Kill(true);
                await observed.WaitForExitAsync(deadline.Token);
            }
        }catch{
            Evidence.Add("ACTUAL_OFFLINE_HOLDER_STAGE="+core.SafeStage);
            foreach(string counts in core.ParkCounts)Evidence.Add("ACTUAL_OFFLINE_HOLDER_COUNTS="+counts);
            throw;
        }finally{
            await core.Stop();
            try{
                if(crash){
                    await VpnRuntime.AuditStoppedTunnel(VpnRuntime.EnsureTunnelRemoved,
                        ()=>VpnRuntime.RecoverStoppedTunnel(CancellationToken.None));
                }else{
                    await VpnRuntime.EnsureTunnelRemoved();
                }
                bool exited=observed is null || observed.HasExited;
                Require(!core.Running && exited && !NativeGuard.TunPresent && NativeGuard.ConfirmedAbsent,
                    crash?"REAL_SYSTEM_CRASHED_PARKED_HOLDER_REMOVED_BY_ORDINARY_RECOVERY":"REAL_SYSTEM_PARKED_HOLDER_EXITED_AND_ADAPTER_REMOVED");
            }finally{observed?.Dispose();}
        }
    }
    private static async Task RunRecoveryOnly()
    {
        Require(!NativeGuard.TunPresent && !NativeGuard.Active,"RECOVERY_GATE_REFUSES_PREEXISTING_ADAPTER_OR_POLICY");
        var key=KeyPair();new DurableState{PrivateKey=key.Private,PublicKey=key.Public}.Save();
        var peer=KeyPair();
        var state=new JsonObject{["tunnel"]=new JsonObject{["endpoint"]="152.67.156.100:59999",["server_public_key"]=peer.Public,["addresses"]=new JsonArray("10.200.0.2/32"),["ipv6_policy"]="block"}};
        var config=CoreConfig.Build(state,DurableState.Load(),"synthetic-probe-only");
        config["endpoints"]![0]!["peers"]![0]!["address"]="127.0.0.1";config["outbounds"]![1]!.AsObject().Remove("address");
        await OffDormantRecovery(config,[]);
        NativeGuard.Clear();
        var creator=await Launch(config,standby:true);
        try{creator.Kill(true);await creator.WaitForExitAsync();}finally{creator.Dispose();}
        Require(NativeGuard.TunPresent && NativeGuard.TunDormant && !NativeGuard.Active,"RECOVERY_GATE_HAS_REAL_OFF_PREPARED_ORPHAN");
        // Exercise the real product recovery worker. The fixture executable
        // is deliberately not a product payload and must never be staged as
        // the installed service when recovery compares the running host hash.
        string product=Path.GetFullPath(Path.Combine(AppContext.BaseDirectory,"..","product","Proxy.exe"));
        Require(File.Exists(product) && SHA256.HashData(File.ReadAllBytes(product)).AsSpan().SequenceEqual(SHA256.HashData(File.ReadAllBytes(Platform.Exe))),"RECOVERY_GATE_USES_EXACT_INSTALLED_PRODUCT_SOURCE");
        var start=new ProcessStartInfo(product){UseShellExecute=false,CreateNoWindow=true};start.ArgumentList.Add("--recover");
        using(var recovery=Process.Start(start)??throw new IOException("RECOVERY_WORKER_NOT_STARTED")){
            await recovery.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(90));
            Require(recovery.ExitCode==0,"REAL_PRODUCT_RECOVERY_WORKER_COMPLETED");
        }
        var status=await ControlPipe.Send("Status");
        Require(!NativeGuard.TunPresent && !NativeGuard.Active && status["mode"]?.GetValue<string>()=="disconnected" && status["intent"]?.GetValue<bool>()==false,
            "REAL_UAC_RECOVERY_TRANSACTION_REMOVES_DORMANT_ORPHAN_AND_RESTARTS_AUTHENTICATED_CONTROL_SERVICE");
        Require(await Tcp() && await Dns(),"RECOVERY_GATE_FINISHES_WITH_DIRECT_TCP_AND_DNS");
    }
    private static async Task Run(bool uuOnly=false)
    {
        Require(!NetworkInterface.GetAllNetworkInterfaces().Any(n=>n.Name=="OracleProxy"),"DISPOSABLE_NO_PREEXISTING_PRODUCT_TUN");
        Require(!NativeGuard.TunPresent,"REAL_NATIVE_INTERFACE_TABLE_HAS_NO_PREEXISTING_PRODUCT_TUN");
        Require(await Tcp(),"BASELINE_REAL_PHYSICAL_TCP");Require(await Dns(),"BASELINE_REAL_PHYSICAL_UDP_DNS");
        string[] uuPaths=UuDiscovery.Discover().Paths;
        Require(uuPaths.Length==19,"REAL_SYSTEM_TRUSTS_NINETEEN_SIGNED_NETEASE_PATHS");
        var synthetic=KeyPair();var saved=new DurableState{Token="synthetic-not-a-production-token",PrivateKey=synthetic.Private,PublicKey=synthetic.Public};saved.Save();
        Require(File.ReadAllBytes(Path.Combine(Platform.StateRoot,"state.dpapi")).AsSpan().IndexOf(Encoding.UTF8.GetBytes(synthetic.Private))<0,"REAL_KEY_FILE_HAS_NO_PLAINTEXT_PRIVATE_KEY");
        Require(DurableState.Load().Token==saved.Token,"REAL_SYSTEM_DPAPI_STATE_ROUNDTRIP");
        NativeGuard.Apply(uuPaths);
        Require(NativeGuard.Active,"REAL_OWNED_PERSISTENT_AND_BOOT_FILTERS");
        Require(!await Tcp(),"REAL_ALL_APP_PHYSICAL_TCP_BLOCK");Require(!await Dns(),"REAL_ALL_APP_PHYSICAL_UDP_DNS_BLOCK");
        File.WriteAllText(Path.Combine(Root,"public-sha256"),Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(saved.PublicKey))));
        var serverKey=KeyPair();var clientKey=KeyPair();
        string loopback=NetworkInterface.GetAllNetworkInterfaces().First(n=>n.NetworkInterfaceType==NetworkInterfaceType.Loopback).Name;
        var server=new JsonObject{
            ["log"]=new JsonObject{["disabled"]=true},
            ["endpoints"]=new JsonArray(new JsonObject{["type"]="wireguard",["tag"]="wg-server",["bind_interface"]=loopback,["system"]=false,["address"]=new JsonArray("10.200.0.1/24"),["private_key"]=serverKey.Private,["listen_port"]=59999,["peers"]=new JsonArray(new JsonObject{["public_key"]=clientKey.Public,["allowed_ips"]=new JsonArray("10.200.0.2/32")})}),
            ["outbounds"]=new JsonArray(new JsonObject{["type"]="direct",["tag"]="exit"}),["route"]=new JsonObject{["auto_detect_interface"]=true,["final"]="exit"}
        };
        var state=new JsonObject{["tunnel"]=new JsonObject{["endpoint"]="152.67.156.100:59999",["server_public_key"]=serverKey.Public,["addresses"]=new JsonArray("10.200.0.2/32"),["ipv6_policy"]="block"}};
        // This selected image outside UU discovery uses only the TUN process
        // rule and receives no persistent WFP exemption.
        string applicationDirectory=Path.Combine(Root,"Manual apps (x86)");
        Directory.CreateDirectory(applicationDirectory);
        string routeProbe=Path.Combine(applicationDirectory,"Uu-route-probe.exe");
        File.Copy(Environment.ProcessPath!,routeProbe);
        DirectApplication selected;
        using(var registration=new DirectApplicationLease(routeProbe))selected=registration.Application;
        saved.DirectApplications=[selected];saved.Save();
        Require(DurableState.Load().DirectApplications.SequenceEqual(new[]{selected}),"DIRECT_APP_SELECTION_ROUND_TRIPS_DPAPI_STATE");
        File.AppendAllText(routeProbe,"changed executable fixture");
        using(var changed=DirectApplicationLease.TryAcquire(selected))Require(changed is null,"DIRECT_APP_CHANGED_IMAGE_HAS_NO_BYPASS");
        File.Copy(Environment.ProcessPath!,routeProbe,true);
        using var selectedImage=DirectApplicationLease.TryAcquire(selected);
        Require(selectedImage is not null,"DIRECT_APP_MATCHING_LOCAL_EXE_CAN_BE_PINNED");
        bool writeBlocked=false,renameBlocked=false;
        try{using var writer=File.OpenWrite(routeProbe);}catch(IOException){writeBlocked=true;}
        try{Directory.Move(applicationDirectory,applicationDirectory+"-moved");}catch(IOException){renameBlocked=true;}
        Require(writeBlocked && renameBlocked,"DIRECT_APP_IMAGE_WRITE_AND_PARENT_RENAME_BLOCKED_WHILE_SELECTED");
        var config=CoreConfig.Build(state,new DurableState{PrivateKey=clientKey.Private,UuPaths=uuPaths},"synthetic-probe-only",out _,directApplicationPaths:[selectedImage!.Application.Path]);
        var uuRule=config["route"]!["rules"]![0]!;
        Require(config["route"]!["find_process"]!.GetValue<bool>() &&
            uuRule["outbound"]!.GetValue<string>()=="uu-direct" &&
            uuRule["inbound"]!.GetValue<string>()=="device" &&
            uuRule["process_path_regex"]!.AsArray().Count==uuPaths.Length+1,
            "UU_ROUTE_MATCHES_CONFIGURED_PROCESS_PATHS_ONLY_ON_TUN_INBOUND");
        string manualPattern=uuRule["process_path_regex"]!.AsArray()[^1]!.GetValue<string>();
        Require(System.Text.RegularExpressions.Regex.IsMatch(routeProbe.ToUpperInvariant(),manualPattern) &&
            !System.Text.RegularExpressions.Regex.IsMatch(routeProbe.Replace("apps","appſ",StringComparison.Ordinal),manualPattern),
            "DIRECT_APP_ROUTE_MATCHES_WINDOWS_ASCII_CASE_WITHOUT_UNICODE_ALIAS");
        var diagnosticState=(JsonObject)state.DeepClone();diagnosticState["tunnel"]!["endpoint"]="152.67.156.100:51820";
        var diagnosticSecret=new DurableState{PrivateKey=clientKey.Private,NativeUdpPortPreference=8443};
        bool diagnosticRefused=false;try{CoreConfig.Build(diagnosticState,diagnosticSecret,"synthetic-probe-only");}catch(IOException error)when(error.Message=="NATIVE_UDP_PORT_NOT_AVAILABLE"){diagnosticRefused=true;}
        Require(diagnosticRefused,"UNADVERTISED_NATIVE_8443_REFUSED");
        diagnosticState["tunnel"]!["native_udp_ports"]=new JsonArray(51820,443,8443);
        var diagnosticConfig=CoreConfig.Build(diagnosticState,diagnosticSecret,"synthetic-probe-only",out var nativePorts);
        Require(!diagnosticConfig["route"]!["find_process"]!.GetValue<bool>() && diagnosticConfig["route"]!["final"]!.GetValue<string>()=="oracle-wireguard","DEFAULT_WIREGUARD_ROUTE_SKIPS_UNUSED_PROCESS_LOOKUP");
        Require(nativePorts.SequenceEqual(new[]{8443}),"PORT_DIAGNOSTICS_USE_THE_SAME_ORDER_AS_THE_CORE");
        Require(diagnosticConfig["outbounds"]![1]!["ports"]!.ToJsonString()=="[8443]" && diagnosticConfig["endpoints"]![0]!["peers"]![0]!["port"]!.GetValue<int>()==51820,"FIXED_NATIVE_8443_HAS_SINGLE_UNWRAPPED_PORT_AND_UNCHANGED_WG_PEER");
        Require(config["inbounds"]![0]!["mtu"]!.GetValue<int>()==1280 && config["endpoints"]![0]!["mtu"]!.GetValue<int>()==1200,"WINDOWS_TUN_IPV6_MINIMUM_WITH_IPV4_WG_1232_BYTE_OUTER_DATAGRAM_BUDGET");
        // The released service cannot do this: CI changes its *own* in-memory
        // synthetic configuration to loopback, never a production response.
        config["endpoints"]![0]!["peers"]![0]!["address"]="127.0.0.1";
        // Non-shipped fixture only: its synthetic server is on loopback. The
        // production configuration separately pins the physical carrier IP.
        config["outbounds"]![1]!.AsObject().Remove("address");

        if(!uuOnly){
            await OffDormantRecovery(config,uuPaths);
            Require(NativeGuard.Active,"REAL_EXISTING_GUARDED_FIXTURE_POLICY_RESTORED_AFTER_OFF_DORMANT_CASES");
        }

        Process? exit=null,client=null;
        try{
            exit=await Launch(server);
            Require(IPGlobalProperties.GetIPGlobalProperties().GetActiveUdpListeners().Any(p=>p.Port==59999),"REAL_ISOLATED_WIREGUARD_UDP_LISTENER");
            if(uuOnly){
                client=await Launch(config,standby:true);
                TunReceipt.ConsumePrepared(client);
                await client.StandardInput.WriteLineAsync("ACTIVATE");await client.StandardInput.FlushAsync();
                Require(await client.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(5))=="TUN_ACTIVE","REAL_UU_FIXTURE_ACTIVE_TUN");
                NativeGuard.AuthorizeTun((uint)client.Id);
                Require(await Tcp(),"REAL_UU_FIXTURE_ORDINARY_PROCESS_HAS_WIREGUARD_BEFORE_PEER_LOSS");
                await Stop(exit);exit=null;
                await VerifyUuRouteAfterPeerLoss(routeProbe);
                return;
            }
            NativeGuard.Clear();
            client=await Launch(config,standby:true);
            Require(NativeGuard.TunPresent,"REAL_NATIVE_INTERFACE_TABLE_DETECTS_CREATED_STANDBY_ADAPTER");
            bool presentRefused=false;
            try{await VpnRuntime.EnsureTunnelRemoved();}
            catch(IOException error)when(error.Message=="OWNED_TUNNEL_REMOVAL_NOT_VERIFIED"){presentRefused=true;}
            Require(presentRefused,"REAL_COLD_REMOVAL_PROOF_REJECTS_PRESENT_SESSIONLESS_ADAPTER");
            Require(VpnRuntime.TunnelInactive() && NativeGuard.TunDormant && !NativeGuard.TunPermitted && await Tcp() && await Dns(),"REAL_STANDBY_DORMANT_ADAPTER_HAS_NO_FORWARDING_ROUTES_OR_ROUTABLE_ADDRESSES_AND_ORDINARY_TRAFFIC_REMAINS_DIRECT");
            var warmProxy=new WebProxy("socks5://127.0.0.1:28083"){Credentials=new NetworkCredential("service","synthetic-probe-only")};
            using(var probe=new HttpClient(new SocketsHttpHandler{Proxy=warmProxy,UseProxy=true,AllowAutoRedirect=false}){Timeout=TimeSpan.FromSeconds(8)}){
                using var response=await probe.GetAsync("https://1.1.1.1/cdn-cgi/trace");
                Require(response.IsSuccessStatusCode,"REAL_STANDBY_AUTHENTICATED_SOCKS_ESTABLISHES_ENCRYPTED_WIREGUARD");
            }
            var switchTimer=Stopwatch.StartNew();NativeGuard.Apply(uuPaths);
            TunReceipt.ConsumePrepared(client);
            await client.StandardInput.WriteLineAsync("ACTIVATE");await client.StandardInput.FlushAsync();
            Require(await client.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(5))=="TUN_ACTIVE","REAL_PRIVATE_CORE_ACTIVATE_ACKNOWLEDGED");
            NativeGuard.AuthorizeTun((uint)client.Id);
            Require(NativeGuard.TunPresent,"REAL_NATIVE_INTERFACE_TABLE_DETECTS_ACTIVE_ADAPTER");
            Evidence.Add("REAL_ISOLATED_PREPARED_SWITCH_MS="+switchTimer.ElapsedMilliseconds);
            Require(await Tcp() && await Dns(),"REAL_PREPARED_DYNAMIC_TUN_HAS_TCP_AND_FRESH_UDP_DNS");
            ulong preparedLuid=NativeGuard.TunLuid();
            bool liveCreatorDenied=false;
            try{await TunReceipt.RecoverOrphan();}
            catch(IOException error)when(error.Message=="TUN_OWNER_CREATOR_STILL_RUNNING"){liveCreatorDenied=true;}
            Require(liveCreatorDenied && NativeGuard.Active && NativeGuard.TunPresent && NativeGuard.TunLuid()==preparedLuid,"REAL_ORPHAN_RECOVERY_REJECTS_LIVE_CREATOR_WITH_GUARD_AND_DEVICE_PRESERVED");
            NativeGuard.SuspendTun();await client.StandardInput.WriteLineAsync("DEACTIVATE");await client.StandardInput.FlushAsync();
            Require(await client.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(5))=="STANDBY_READY","REAL_PRIVATE_CORE_DEACTIVATE_ACKNOWLEDGED");
            await VpnRuntime.EnsureTunnelInactive();
            Require(await VpnRuntime.AuditDisconnectedTunnel(true,()=>throw new IOException("UNEXPECTED_COLD_CLEANUP")),"REAL_CLEAN_DORMANT_DISCONNECT_PRESERVES_WARM_CORE");
            Require(NativeGuard.TunDormant && !NativeGuard.TunPermitted,"REAL_DORMANT_ADAPTER_HAS_NO_LIVE_LEASE_OR_NONLOCAL_ROUTES");
            Require(!await Tcp() && NativeGuard.Active,"REAL_DEACTIVATION_REMOVES_TUN_AND_RETAINS_GUARD");
            await client.StandardInput.WriteLineAsync("ACTIVATE");await client.StandardInput.FlushAsync();
            Require(await client.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(5))=="TUN_ACTIVE" && NativeGuard.TunLuid()==preparedLuid,"REAL_REACTIVATION_REUSES_EXACT_PREPARED_ADAPTER");
            NativeGuard.AuthorizeTun((uint)client.Id);
            Require(await Tcp() && await Dns(),"REAL_REUSED_ADAPTER_HAS_FRESH_TCP_AND_UDP_DNS");
            // Reproduce a retained adapter acquiring an unexpected address.
            // Only this fixture-owned dormant TUN is changed, never a physical NIC.
            NativeGuard.SuspendTun();await client.StandardInput.WriteLineAsync("DEACTIVATE");await client.StandardInput.FlushAsync();
            Require(await client.StandardOutput.ReadLineAsync().WaitAsync(TimeSpan.FromSeconds(5))=="STANDBY_READY","REAL_DIRTY_DORMANT_FIXTURE_DEACTIVATE_ACKNOWLEDGED");
            var dirtyAddress=new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,"netsh.exe")){UseShellExecute=false,CreateNoWindow=true,RedirectStandardOutput=true,RedirectStandardError=true};
            foreach(string arg in new[]{"interface","ipv4","add","address","name=OracleProxy","address=198.18.0.2","mask=255.255.255.255","store=active"})dirtyAddress.ArgumentList.Add(arg);
            using(var fault=Process.Start(dirtyAddress)!){await fault.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(10));Require(fault.ExitCode==0,"REAL_OWNED_DORMANT_ADDRESS_FAULT_INSTALLED");}
            Require(!VpnRuntime.TunnelInactive() && NativeGuard.Active && !NativeGuard.TunPermitted,"REAL_DIRTY_DORMANT_ADAPTER_IS_REJECTED_WITH_GUARD_RETAINED");
            bool refused=false;
            try{await VpnRuntime.AuditDisconnectedTunnel(true,()=>throw new IOException("SYNTHETIC_STOP_FAILED"));}
            catch(IOException error)when(error.Message=="SYNTHETIC_STOP_FAILED"){refused=true;}
            Require(refused && NativeGuard.Active && !await Tcp(),"REAL_FAILED_COLD_CLEANUP_CANNOT_CLEAR_GUARD");
            bool retained=await VpnRuntime.AuditDisconnectedTunnel(true,async()=>{await Stop(client);client=null;});
            Require(!retained && client is null && NativeGuard.Active && !await Tcp(),"REAL_DIRTY_DORMANT_COLD_CLEANUP_REMOVES_ADAPTER_BEFORE_CLEARING_GUARD");
            NativeGuard.Clear();Require(await Tcp() && await Dns(),"REAL_VERIFIED_COLD_DISCONNECT_RESTORES_DIRECT_TCP_AND_DNS");NativeGuard.Apply(uuPaths);
            client=await Launch(config);
            ulong luid=NativeGuard.TunLuid();bool wrongCoreDenied=false;
            NativeGuard.Clear();bool missingGuardDenied=false;
            try{NativeGuard.AuthorizeTun((uint)client.Id);}catch(IOException){missingGuardDenied=true;}
            Require(missingGuardDenied && !NativeGuard.TunPermitted,"REAL_LEASE_ONLY_AUTHORIZATION_REQUIRES_EXISTING_GUARD");
            NativeGuard.Apply(uuPaths);
            bool wrongLeaseDenied=false;
            try{NativeGuard.AuthorizeTun((uint)Environment.ProcessId);}catch(IOException){wrongLeaseDenied=true;}
            Require(wrongLeaseDenied && NativeGuard.Active && !NativeGuard.TunPermitted,"REAL_LEASE_ONLY_AUTHORIZATION_REJECTS_WRONG_SYSTEM_IMAGE");
            try{NativeGuard.Apply(uuPaths,luid,(uint)Environment.ProcessId);}catch(IOException error){wrongCoreDenied=error.Message.StartsWith("WFP_APPLY_5_",StringComparison.Ordinal);}
            Require(wrongCoreDenied && NativeGuard.Active && !NativeGuard.TunPermitted,"REAL_TUN_PERMISSION_REJECTS_WRONG_SYSTEM_PROCESS_IMAGE");
            NativeGuard.Apply(uuPaths,luid,(uint)client.Id);
            Require(NativeGuard.TunPermitted && NativeGuard.CoreLifecycle==3,"REAL_CURRENT_TUN_DYNAMIC_SESSION_PERMIT_AUDITED");
            bool tunneled=await Tcp();
            if(!tunneled){
                var proxy=new WebProxy("socks5://127.0.0.1:28083"){Credentials=new NetworkCredential("service","synthetic-probe-only")};
                using var probe=new HttpClient(new SocketsHttpHandler{Proxy=proxy,UseProxy=true,AllowAutoRedirect=false}){Timeout=TimeSpan.FromSeconds(8)};
                try{using var response=await probe.GetAsync("https://1.1.1.1/cdn-cgi/trace");Evidence.Add("SYNTHETIC_WG_SOCKS_PATH="+(response.IsSuccessStatusCode?"PASS":"FAIL"));}catch{Evidence.Add("SYNTHETIC_WG_SOCKS_PATH=FAIL");}
                foreach(var item in CoreEvents.OrderBy(p=>p.Key))Evidence.Add("SYNTHETIC_CORE_EVENT_"+item.Key.Replace(' ','_').ToUpperInvariant()+"="+item.Value);
                NativeGuard.Clear();Evidence.Add("SYNTHETIC_TUN_WITHOUT_OWNED_GUARD="+(await Tcp()?"PASS":"FAIL"));
            }
            Require(tunneled,"REAL_TUN_USERSPACE_WIREGUARD_TCP_TO_ISOLATED_PEER");
            Require(await Dns(),"REAL_TUN_USERSPACE_WIREGUARD_UDP_DNS_TO_ISOLATED_PEER");
            await Stop(exit);exit=null;
            await VerifyUuRouteAfterPeerLoss(routeProbe);
            Require(!await Dns(),"REAL_ENCRYPTED_PEER_LOSS_NO_DIRECT_DNS_FALLBACK");
            client.Kill(true);await client.WaitForExitAsync();client.Dispose();client=null;
            Require(NativeGuard.Active,"REAL_CORE_CRASH_PERSISTENT_GUARD_SURVIVES");
            Evidence.Add("REAL_CORE_EXIT_LIFECYCLE_FLAGS="+NativeGuard.CoreLifecycle);
            Require((NativeGuard.CoreLifecycle&1)==0 && !NativeGuard.TunPermitted,"REAL_DEAD_TUN_CANNOT_AUTHORIZE_A_STALE_PERMIT");
            Require(!await Tcp(),"REAL_CORE_CRASH_NO_DIRECT_TCP_FALLBACK");
            Require(!await Dns(),"REAL_CORE_CRASH_NO_DIRECT_DNS_FALLBACK");
            Require(NativeGuard.TunPresent,"REAL_HARD_KILLED_CREATOR_LEAVES_NATIVE_ORPHAN_FOR_FIXED_RECOVERY");
            ulong orphanLuid=NativeGuard.TunLuid();
            var recorded=JsonNode.Parse(File.ReadAllBytes(TunReceipt.ReceiptPath))!.AsObject();
            var foreign=(JsonObject)recorded.DeepClone();foreign["guid"]="11223344-5566-7788-99aa-bbccddeeff00";
            await RejectOrphanReceipt(foreign,orphanLuid,"REAL_ORPHAN_RECOVERY_REJECTS_FOREIGN_GUID_WITH_GUARD_AND_DEVICE_PRESERVED");
            var unknown=(JsonObject)recorded.DeepClone();unknown["unexpected_command"]="not-an-interface-operation";
            await RejectOrphanReceipt(unknown,orphanLuid,"REAL_ORPHAN_RECOVERY_REJECTS_UNKNOWN_RECEIPT_FIELDS_WITH_GUARD_AND_DEVICE_PRESERVED");
        }finally{
            await Stop(client);await Stop(exit);if(uuOnly)NativeGuard.Clear();
            selectedImage.Dispose();File.Delete(routeProbe);Directory.Delete(applicationDirectory);
        }
        NativeGuard.Clear();
        Require(await Tcp(),"REAL_EXPLICIT_OFF_PHYSICAL_TCP_RESTORED");Require(await Dns(),"REAL_EXPLICIT_OFF_PHYSICAL_UDP_DNS_RESTORED");
        Require(!UuDiscovery.Trusted(Environment.ProcessPath!),"UU_UNSIGNED_TEST_EXECUTABLE_REJECTED");
        // No IPv6 or GameViewer proof is manufactured from IPv4 loopback tests.
        saved.Token="";saved.ConnectIntent=true;saved.RecoveryRequired=true;saved.Save();NativeGuard.Apply([]);
        Evidence.Add("PRODUCT_RECOVERY_FIXTURE_GUARDED_WITH_ENCRYPTED_KEY=PASS");
        uint presenceError=NativeGuard.QueryTunPresence(out uint presence);
        Evidence.Add("SYSTEM_NATIVE_TUN_PRESENCE_ERROR="+presenceError);
        Evidence.Add("SYSTEM_NATIVE_TUN_PRESENCE_VALUE="+presence);
        var metadata=NetworkInterface.GetAllNetworkInterfaces().Where(n=>n.Name=="OracleProxy").ToArray();
        Evidence.Add("SYSTEM_TUN_METADATA_COUNT="+metadata.Length);
        foreach(var nic in metadata)
            Evidence.Add("SYSTEM_TUN_METADATA_NAME_OracleProxy_STATUS_"+nic.OperationalStatus+"_TYPE_"+nic.NetworkInterfaceType);
        Evidence.Add("REAL_GAMEVIEWER_CONTINUITY=NOT_TESTED");Evidence.Add("ACTUAL_OS_REBOOT=NOT_TESTED");Evidence.Add("PHYSICAL_IPV6=NOT_TESTED");
    }

    private static async Task VerifyUuRouteAfterPeerLoss(string routeProbe)
    {
        Require(!await Tcp(),"REAL_ENCRYPTED_PEER_LOSS_NO_DIRECT_TCP_FALLBACK");
        using var probe=Process.Start(new ProcessStartInfo(routeProbe){UseShellExecute=false,ArgumentList={"--uu-route-probe"}})!;
        try{
            await probe.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(10));
            Require(probe.ExitCode==0 && NativeGuard.TunPermitted,"REAL_EXACT_PROCESS_RULE_USES_DIRECT_OUTBOUND_DURING_PEER_LOSS");
        }finally{if(!probe.HasExited)probe.Kill();}
    }
}
