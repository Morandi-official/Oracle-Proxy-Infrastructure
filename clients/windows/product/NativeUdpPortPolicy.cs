using System.Text.Json.Nodes;
namespace OracleProxy.Product;

// A port preference is a performance hint, never permission to use an
// arbitrary destination or to bypass WireGuard authentication.
internal static class NativeUdpPortPolicy
{
    internal static bool Upgrade(DurableState secret)
    {
        if(secret.NativeUdpPortPolicyVersion>=1)return false;
        secret.NativeUdpPortPolicyVersion=1;
        secret.NativeUdpAdaptive=true;
        secret.CarrierHintUntil=0;
        // Older ordinary UI selections persisted a hard 8443 pin. Migrate it
        // once; a later explicit single-port diagnostic remains explicit.
        if(secret.NativeUdpPortPreference==8443)secret.NativeUdpPortPreference=0;
        return true;
    }

    internal static int[] Select(JsonObject state,DurableState secret,int endpointPort)
    {
        if(secret.NativeUdpPortPreference is not (0 or 443 or 8443 or 51820))throw new IOException("INVALID_NATIVE_PORT_PREFERENCE");
        if(secret.NativeUdpPortPreference>0){
            if(state["tunnel"]?["native_udp_ports"] is not JsonArray available || !available.Any(p=>p?.GetValue<int>()==secret.NativeUdpPortPreference))throw new IOException("NATIVE_UDP_PORT_NOT_AVAILABLE");
            return [secret.NativeUdpPortPreference];
        }
        if(endpointPort!=51820 || state["tunnel"]?["native_udp_ports"] is not JsonArray advertised)return [endpointPort];
        var ports=new List<int>{endpointPort};
        if(secret.NativeUdpAdaptive && advertised.Any(port=>port?.GetValue<int>()==8443))ports.Add(8443);
        if(advertised.Any(port=>port?.GetValue<int>()==443))ports.Add(443);
        int hintIndex=ports.IndexOf(secret.NativeUdpPortHint);
        if(hintIndex>0 && secret.CarrierHintUntil>DateTimeOffset.UtcNow.ToUnixTimeSeconds() && secret.CarrierNetworkHash==CarrierMemory.NetworkHash(state)){
            ports.RemoveAt(hintIndex);ports.Insert(0,secret.NativeUdpPortHint);
        }
        return ports.ToArray();
    }
}
