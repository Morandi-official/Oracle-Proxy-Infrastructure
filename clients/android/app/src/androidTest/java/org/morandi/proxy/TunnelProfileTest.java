package org.morandi.proxy;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import androidx.test.ext.junit.runners.AndroidJUnit4;

import com.wireguard.config.Config;
import com.wireguard.crypto.Key;

import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.Test;
import org.junit.runner.RunWith;

import java.io.IOException;
import java.net.InetAddress;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.stream.Collectors;

@RunWith(AndroidJUnit4.class)
public final class TunnelProfileTest {
    private static final String PRIMARY = "152.67.156.100";
    private static final String BACKUP = "150.230.113.158";

    @Test public void endpointOrderAndKeysFollowAccountPolicy() throws Exception {
        String primaryKey = TunnelEngine.publicKey(TunnelEngine.generatePrivateKey());
        String backupKey = TunnelEngine.publicKey(TunnelEngine.generatePrivateKey());
        JSONObject tunnel = tunnel(primaryKey);
        tunnel.put("backup_address", BACKUP);
        tunnel.put("server_public_keys", new JSONObject().put(PRIMARY, primaryKey).put(BACKUP, backupKey));
        tunnel.put("egress_ipv4_candidates", new JSONArray().put(PRIMARY).put(BACKUP));

        TunnelProfile profile = read(tunnel, 8443);
        assertEquals(6, profile.candidates.size());
        assertEquals(PRIMARY + ":8443", profile.candidates.get(0).endpoint());
        assertEquals(PRIMARY + ":51820", profile.candidates.get(1).endpoint());
        assertEquals(PRIMARY + ":443", profile.candidates.get(2).endpoint());
        assertEquals(BACKUP + ":8443", profile.candidates.get(3).endpoint());
        assertEquals(primaryKey, profile.candidates.get(0).key.toBase64());
        assertEquals(backupKey, profile.candidates.get(3).key.toBase64());
        assertEquals(PRIMARY, profile.candidates.get(0).exit);
        assertEquals(BACKUP, profile.candidates.get(3).exit);
    }

    @Test public void autoPortPrefersAdvertisedListenerAndKeepsManualPreference() throws Exception {
        String key = TunnelEngine.publicKey(TunnelEngine.generatePrivateKey());
        JSONObject tunnel = tunnel(key).put("endpoint", PRIMARY + ":8443");
        assertEquals(Arrays.asList(8443, 51820, 443), ports(read(tunnel, 0)));
        assertEquals(Arrays.asList(443, 8443, 51820), ports(read(tunnel, 443)));

        // Legacy or stale listener information can only reorder authorized ports.
        assertEquals(Arrays.asList(51820, 8443, 443), ports(read(tunnel.put("endpoint", PRIMARY + ":53000"), 0)));
        assertEquals(Arrays.asList(51820, 8443, 443), ports(read(tunnel.put("endpoint", "invalid"), 0)));
        tunnel.put("native_udp_ports", new JSONArray().put(443).put(8443));
        assertEquals(Arrays.asList(8443, 443), ports(read(tunnel.put("endpoint", PRIMARY + ":51820"), 0)));
    }

    @Test public void onlyUsesAdvertisedEndpointsAndPorts() throws Exception {
        String key = TunnelEngine.publicKey(TunnelEngine.generatePrivateKey());
        JSONObject tunnel = tunnel(key);
        TunnelProfile profile = read(tunnel, 123);
        assertEquals(3, profile.candidates.size());
        assertTrue(profile.candidates.stream().allMatch(
                candidate -> PRIMARY.equals(candidate.address) && candidate.port != 123));

        tunnel.put("backup_address", BACKUP);
        assertThrows(IOException.class, () -> read(tunnel, 0));
        tunnel.put("server_public_keys", new JSONObject().put(PRIMARY, key));
        assertThrows(IOException.class, () -> read(tunnel, 0));
    }

    @Test public void permitsExactlyTheRequestedDefaultRoutesAndFamilies() throws Exception {
        Key privateKey = Key.fromBase64(TunnelEngine.generatePrivateKey());
        JSONObject tunnel = tunnel(TunnelEngine.publicKey(privateKey.toBase64()));
        TunnelProfile blocked = read(tunnel, 0);
        Config blockedConfig = blocked.wireGuardConfig(blocked.candidates.get(0), privateKey);
        assertEquals(1, blockedConfig.getInterface().getAddresses().size());
        assertEquals(1, blockedConfig.getPeers().get(0).getAllowedIps().size());
        assertTrue(blocked.ipv6Exit.isEmpty());
        assertEquals(1200, blockedConfig.getInterface().getMtu().get().intValue());
        assertEquals(privateKey, blockedConfig.getInterface().getKeyPair().getPrivateKey());
        assertEquals(Arrays.asList("1.1.1.1", "8.8.8.8"), dnsServers(blockedConfig));

        tunnel.put("ipv6_policy", "tunnel");
        tunnel.put("ipv6_egress", "2603:c020:c015:8100::10");
        tunnel.getJSONArray("addresses").put("fd77:4242:77::2/128");
        tunnel.getJSONArray("allowed_ips").put("::/0");
        TunnelProfile dual = read(tunnel, 0);
        Config dualConfig = dual.wireGuardConfig(dual.candidates.get(0), privateKey);
        assertEquals(2, dualConfig.getInterface().getAddresses().size());
        assertEquals(2, dualConfig.getPeers().get(0).getAllowedIps().size());

        assertEquals(1280, dualConfig.getInterface().getMtu().get().intValue());
        assertEquals(PRIMARY + ":51820", dualConfig.getPeers().get(0).getEndpoint().get().toString());
        assertEquals(dual.candidates.get(0).key, dualConfig.getPeers().get(0).getPublicKey());
        assertEquals(25, dualConfig.getPeers().get(0).getPersistentKeepalive().get().intValue());
        assertEquals(Arrays.asList("1.1.1.1", "8.8.8.8"), dnsServers(dualConfig));

        tunnel.put("allowed_ips", new JSONArray().put("10.77.0.0/24").put("::/0"));
        assertThrows(IOException.class, () -> read(tunnel, 0));
    }

    @Test public void preservesExplicitAccountDnsWithoutAddingPublicResolver() throws Exception {
        Key privateKey = Key.fromBase64(TunnelEngine.generatePrivateKey());
        JSONObject tunnel = tunnel(TunnelEngine.publicKey(privateKey.toBase64()));
        TunnelProfile privateDns = read(tunnel.put("dns", new JSONArray().put("10.77.0.1")), 0);
        assertEquals(Collections.singletonList("10.77.0.1"),
                dnsServers(privateDns.wireGuardConfig(privateDns.candidates.get(0), privateKey)));

        TunnelProfile explicit = read(tunnel.put("dns", new JSONArray().put("1.1.1.1").put("1.0.0.1")), 0);
        assertEquals(Arrays.asList("1.1.1.1", "1.0.0.1"),
                dnsServers(explicit.wireGuardConfig(explicit.candidates.get(0), privateKey)));
    }

    @Test public void rejectsInternalEndpointsAndMalformedProfilesInProduction() throws Exception {
        String key = TunnelEngine.publicKey(TunnelEngine.generatePrivateKey());
        JSONObject tunnel = tunnel(key);
        tunnel.put("transport_address", "10.0.2.2");
        assertThrows(IOException.class, () -> read(tunnel, 0));
        tunnel.put("transport_address", PRIMARY);
        tunnel.getJSONArray("addresses").put("0.0.0.0/32");
        assertThrows(IOException.class, () -> read(tunnel, 0));
    }

    private static JSONObject tunnel(String key) throws Exception {
        return new JSONObject()
                .put("transport_address", PRIMARY)
                .put("endpoint", PRIMARY + ":51820")
                .put("server_public_key", key)
                .put("addresses", new JSONArray().put("10.77.0.2/32"))
                .put("allowed_ips", new JSONArray().put("0.0.0.0/0"))
                .put("dns", new JSONArray().put("1.1.1.1"))
                .put("ipv6_policy", "block")
                .put("native_udp_ports", new JSONArray().put(51820).put(443).put(8443));
    }

    private static TunnelProfile read(JSONObject tunnel, int port) throws Exception {
        return TunnelProfile.read(new JSONObject().put("tunnel", tunnel), port, false);
    }

    private static List<Integer> ports(TunnelProfile profile) {
        return profile.candidates.stream().map(candidate -> candidate.port).collect(Collectors.toList());
    }

    private static List<String> dnsServers(Config config) {
        return config.getInterface().getDnsServers().stream().map(InetAddress::getHostAddress)
                .collect(Collectors.toList());
    }
}
