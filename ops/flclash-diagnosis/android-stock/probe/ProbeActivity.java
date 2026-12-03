package org.morandi.flclashlab;

import android.app.Activity;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.InetAddresses;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.Bundle;
import android.os.SystemClock;
import android.util.Log;

import org.json.JSONException;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.Proxy;
import java.net.URI;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

public final class ProbeActivity extends Activity {
    private static final String TAG = "FlClashLabProbe";
    private static final Pattern RUN_ID = Pattern.compile("[A-Za-z0-9_-]{1,48}");
    private static final int MIB = 1024 * 1024;
    private static final int TIMEOUT_MS = 15_000;
    private static final int PHASE_SECONDS = 110;
    private static final byte[] DATA = new byte[64 * 1024];

    static {
        for (int i = 0; i < DATA.length; i++) {
            DATA[i] = (byte) i;
        }
    }

    @Override
    public void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        Intent request = getIntent();
        new Thread(() -> {
            try {
                report(request);
            } finally {
                runOnUiThread(this::finish);
            }
        }, "flclash-probe").start();
    }

    private void report(Intent request) {
        String run = request.getStringExtra("run");
        if (run == null || !RUN_ID.matcher(run).matches()) {
            Log.i(TAG, "{\"run\":\"invalid\",\"status\":\"error\",\"error\":\"InvalidRunId\"}");
            return;
        }
        try {
            Log.i(TAG, measure(request, run).toString());
        } catch (Exception error) {
            String errorClass = error instanceof ProbeException
                    ? error.getMessage() : error.getClass().getSimpleName();
            try {
                Log.i(TAG, new JSONObject().put("run", run).put("status", "error")
                        .put("error", errorClass).toString());
            } catch (JSONException impossible) {
                Log.i(TAG, "{\"run\":\"" + run + "\",\"status\":\"error\",\"error\":\"JsonError\"}");
            }
        }
    }

    private JSONObject measure(Intent request, String run) throws Exception {
        String target = request.getStringExtra("target");
        int streams = request.getIntExtra("streams", 3);
        int bytes = request.getIntExtra("bytes", 4 * MIB);
        if (target == null || streams < 1 || streams > 4 || bytes < 1 || bytes > 32 * MIB) {
            throw new ProbeException("InvalidProbeOptions");
        }
        boolean expectVpn = request.getBooleanExtra("expect_vpn", false);
        ConnectivityManager connectivity = getSystemService(ConnectivityManager.class);
        Network network = activeNetwork(connectivity, expectVpn);

        URI uri = new URI(target);
        if (!("http".equals(uri.getScheme()) || "https".equals(uri.getScheme()))
                || uri.getHost() == null || uri.getUserInfo() != null
                || uri.getRawQuery() != null || uri.getRawFragment() != null) {
            throw new ProbeException("InvalidTarget");
        }
        String base = uri.toASCIIString();
        if (base.endsWith("/")) {
            base = base.substring(0, base.length() - 1);
        }
        URL identity = new URL(base + "/identity?run=" + run);
        URL download = new URL(base + "/download?run=" + run + "&bytes=" + bytes);
        URL upload = new URL(base + "/upload?run=" + run);

        String source = identify(identity);
        ExecutorService executor = Executors.newFixedThreadPool(streams);
        try {
            Transfer downloadStats = parallel(executor, streams, download, bytes, false);
            checkNetwork(connectivity, network, expectVpn);
            Transfer uploadStats = parallel(executor, streams, upload, bytes, true);
            if (!source.equals(identify(identity))) {
                throw new ProbeException("SourceChanged");
            }
            checkNetwork(connectivity, network, expectVpn);
            return new JSONObject().put("run", run).put("status", "ok").put("vpn", expectVpn)
                    .put("source", source).put("streams", streams).put("bytes_per_stream", bytes)
                    .put("download_bytes", downloadStats.bytes).put("download_mbps", downloadStats.mbps())
                    .put("download_ms_from_first_data", downloadStats.millis())
                    .put("upload_bytes", uploadStats.bytes).put("upload_mbps", uploadStats.mbps())
                    .put("upload_ms_from_first_data", uploadStats.millis());
        } finally {
            executor.shutdownNow();
        }
    }

    private static Network activeNetwork(ConnectivityManager connectivity, boolean expectVpn)
            throws ProbeException {
        Network network = connectivity.getActiveNetwork();
        if (network == null) {
            throw new ProbeException("MissingDefaultNetwork");
        }
        NetworkCapabilities caps = connectivity.getNetworkCapabilities(network);
        if (caps == null) {
            throw new ProbeException("MissingDefaultNetwork");
        }
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) != expectVpn) {
            throw new ProbeException("UnexpectedVpnState");
        }
        return network;
    }

    private static void checkNetwork(ConnectivityManager connectivity, Network expected, boolean expectVpn)
            throws ProbeException {
        if (!expected.equals(activeNetwork(connectivity, expectVpn))) {
            throw new ProbeException("DefaultNetworkChanged");
        }
    }

    private static String identify(URL target) throws IOException {
        HttpURLConnection connection = connect(target);
        try {
            requireOk(connection);
            String reply = controlReply(connection);
            if (!reply.startsWith("WHO ")) {
                throw new ProbeException("InvalidIdentity");
            }
            try {
                return InetAddresses.parseNumericAddress(reply.substring(4)).getHostAddress();
            } catch (IllegalArgumentException error) {
                throw new ProbeException("InvalidIdentity");
            }
        } finally {
            connection.disconnect();
        }
    }

    private static Transfer parallel(ExecutorService executor, int streams, URL target, int bytes,
            boolean upload) throws Exception {
        long deadline = SystemClock.elapsedRealtimeNanos() + TimeUnit.SECONDS.toNanos(PHASE_SECONDS);
        List<Future<Transfer>> futures = new ArrayList<>(streams);
        try {
            for (int i = 0; i < streams; i++) {
                futures.add(executor.submit(() -> upload ? upload(target, bytes) : download(target, bytes)));
            }
            long total = 0;
            long first = Long.MAX_VALUE;
            long last = 0;
            for (Future<Transfer> future : futures) {
                long remaining = deadline - SystemClock.elapsedRealtimeNanos();
                Transfer transfer = future.get(remaining, TimeUnit.NANOSECONDS);
                total += transfer.bytes;
                first = Math.min(first, transfer.start);
                last = Math.max(last, transfer.finish);
            }
            return new Transfer(total, first, last);
        } catch (ExecutionException error) {
            if (error.getCause() instanceof Exception) {
                throw (Exception) error.getCause();
            }
            throw error;
        } finally {
            for (Future<Transfer> future : futures) {
                future.cancel(true);
            }
        }
    }

    private static Transfer download(URL target, int bytes) throws IOException {
        HttpURLConnection connection = connect(target);
        try {
            requireOk(connection);
            if (connection.getContentLengthLong() != bytes) {
                throw new ProbeException("UnexpectedDownloadLength");
            }
            byte[] block = new byte[DATA.length];
            int tailLength = bytes % DATA.length;
            byte[] tail = new byte[tailLength];
            byte[] expectedTail = Arrays.copyOf(DATA, tailLength);
            try (DataInputStream input = new DataInputStream(connection.getInputStream())) {
                long started = SystemClock.elapsedRealtimeNanos();
                for (int remaining = bytes; remaining >= DATA.length; remaining -= DATA.length) {
                    input.readFully(block);
                    if (!Arrays.equals(block, DATA)) {
                        throw new ProbeException("DownloadPayloadMismatch");
                    }
                }
                input.readFully(tail);
                if (!Arrays.equals(tail, expectedTail)) {
                    throw new ProbeException("DownloadPayloadMismatch");
                }
                return new Transfer(bytes, started, SystemClock.elapsedRealtimeNanos());
            }
        } finally {
            connection.disconnect();
        }
    }

    private static Transfer upload(URL target, int bytes) throws IOException {
        HttpURLConnection connection = connect(target);
        try {
            connection.setRequestMethod("POST");
            connection.setDoOutput(true);
            connection.setFixedLengthStreamingMode(bytes);
            connection.setRequestProperty("Content-Type", "application/octet-stream");
            long started;
            try (OutputStream output = connection.getOutputStream()) {
                started = SystemClock.elapsedRealtimeNanos();
                for (int remaining = bytes; remaining > 0; remaining -= DATA.length) {
                    output.write(DATA, 0, Math.min(remaining, DATA.length));
                }
            }
            requireOk(connection);
            if (!("OK " + bytes).equals(controlReply(connection))) {
                throw new ProbeException("UploadNotAcknowledged");
            }
            return new Transfer(bytes, started, SystemClock.elapsedRealtimeNanos());
        } finally {
            connection.disconnect();
        }
    }

    private static HttpURLConnection connect(URL target) throws IOException {
        HttpURLConnection connection = (HttpURLConnection) target.openConnection(Proxy.NO_PROXY);
        connection.setInstanceFollowRedirects(false);
        connection.setUseCaches(false);
        connection.setConnectTimeout(TIMEOUT_MS);
        connection.setReadTimeout(TIMEOUT_MS);
        connection.setRequestProperty("Accept-Encoding", "identity");
        connection.setRequestProperty("Connection", "close");
        return connection;
    }

    private static void requireOk(HttpURLConnection connection) throws IOException {
        if (connection.getResponseCode() != HttpURLConnection.HTTP_OK) {
            throw new ProbeException("UnexpectedHttpStatus");
        }
    }

    private static String controlReply(HttpURLConnection connection) throws IOException {
        byte[] chunk = new byte[64];
        try (InputStream input = connection.getInputStream()) {
            ByteArrayOutputStream reply = new ByteArrayOutputStream();
            int count;
            while ((count = input.read(chunk)) != -1) {
                reply.write(chunk, 0, count);
                if (reply.size() > 128) {
                    throw new ProbeException("ControlReplyTooLong");
                }
            }
            return new String(reply.toByteArray(), StandardCharsets.US_ASCII).trim();
        }
    }

    private static final class ProbeException extends IOException {
        ProbeException(String code) {
            super(code);
        }
    }

    private static final class Transfer {
        final long bytes;
        final long start;
        final long finish;

        Transfer(long bytes, long start, long finish) {
            this.bytes = bytes;
            this.start = start;
            this.finish = finish;
        }

        double millis() {
            return Math.max(1, finish - start) / 1_000_000d;
        }

        double mbps() {
            return bytes * 8d / millis() / 1000d;
        }
    }
}
