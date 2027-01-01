// Reconstructed by hand from the 0.3.65 APK bytecode. Not compiled or tested.
package snmp.menu;

import android.util.Log;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.cert.*;
import java.util.*;
import javax.net.ssl.*;

final class OnlineRoom {
    private static final byte[] MAGIC = {'S', 'N', 'R', '3'};
    private static final int GAME_PORT = 47777, MAX_REMOTE_PEERS = 3, MAX_PACKET = 2048;
    private static final long HEARTBEAT_NS = 4_000_000_000L;
    private static final String TAG = "SNMP-Relay";
    // status values passed to LobbyPanel.relayStatus
    private static final int READY = 2, DISCONNECTED = 6;

    private static Link current;
    private static String lastFailure = "";

    static synchronized void update(int generation, String host, int port,
                                    String fingerprint, boolean hosting, String code) {
        if (current != null) current.close();
        current = host.isEmpty() ? null : new Link(generation, host, port, fingerprint, hosting, code);
        if (current != null) new Thread(current, "SNMP relay").start();
    }

    static String lastDiagnostic() { return lastFailure; }

    private static String failureCategory(Throwable e) {
        if (e instanceof UnknownHostException) return "dns";
        if (e instanceof SocketTimeoutException) return "timeout";
        if (e instanceof ConnectException) return "connect_refused";
        if (e instanceof SSLPeerUnverifiedException || e instanceof SSLHandshakeException
                || e instanceof CertificateException) return "tls_verify";
        if (e instanceof SSLException) return "tls";
        if (e instanceof GeneralSecurityException) return "security";
        if (e instanceof IllegalArgumentException) return "config";
        return "io";
    }

    private static void recordFailure(String stage, Throwable e, boolean hosting, int port) {
        lastFailure = "stage=" + stage + " category=" + failureCategory(e)
                + " exception=" + e.getClass().getSimpleName() + " hosting=" + hosting + " port=" + port;
        Log.w(TAG, "relay failure: " + lastFailure);
    }

    /** Empty fingerprint: normal system trust. Otherwise pin the server's certificate. */
    private static SSLSocketFactory socketFactory(String fingerprint) throws Exception {
        if (fingerprint.isEmpty()) return (SSLSocketFactory) SSLSocketFactory.getDefault();
        if (fingerprint.length() != 64) throw new CertificateException("Invalid fingerprint");
        final byte[] expected = new byte[32];
        for (int i = 0; i < 32; i++)
            expected[i] = (byte) Integer.parseInt(fingerprint.substring(i * 2, i * 2 + 2), 16);
        X509TrustManager pin = new X509TrustManager() {
            public void checkClientTrusted(X509Certificate[] c, String a) throws CertificateException {
                throw new CertificateException("Client certificates are unavailable");
            }
            public void checkServerTrusted(X509Certificate[] c, String a) throws CertificateException {
                if (c == null || c.length == 0) throw new CertificateException("Missing relay certificate");
                c[0].checkValidity();
                try {
                    byte[] actual = MessageDigest.getInstance("SHA-256").digest(c[0].getEncoded());
                    if (!MessageDigest.isEqual(actual, expected))
                        throw new CertificateException("Unexpected relay certificate");
                } catch (NoSuchAlgorithmException e) {
                    throw new CertificateException(e);
                }
            }
            public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
        };
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(null, new TrustManager[]{pin}, null);
        return context.getSocketFactory();
    }

    private static final class Link implements Runnable {
        private final int generation, port;
        private final String host, fingerprint, code;
        private final boolean hosting;
        private volatile boolean closed, joined;
        private volatile Socket socket;
        private volatile DatagramSocket local;
        private int reconnects;

        Link(int generation, String host, int port, String fingerprint, boolean hosting, String code) {
            this.generation = generation;
            this.host = host;
            this.port = port;
            this.fingerprint = fingerprint;
            this.hosting = hosting;
            this.code = code;
        }

        public void run() {
            String stage = "tcp_connect";
            int status = DISCONNECTED;
            try (Socket raw = new Socket()) {
                if (closed) return;
                socket = raw;
                raw.connect(new InetSocketAddress(host, port), 12000);
                raw.setSoTimeout(12000);
                raw.setTcpNoDelay(true);
                stage = "tls_handshake";
                try (SSLSocket tls = (SSLSocket) socketFactory(fingerprint).createSocket(raw, host, port, true)) {
                    tls.setSoTimeout(12000);
                    SSLParameters params = tls.getSSLParameters();
                    params.setEndpointIdentificationAlgorithm("HTTPS");
                    params.setServerNames(Collections.singletonList(new SNIHostName(host)));
                    tls.setSSLParameters(params);
                    tls.startHandshake();
                    stage = "ws_upgrade";
                    WebSocket ws = new WebSocket(tls, host, port);

                    // Join request: "SNR3", role (1 host, 2 guest), then 12-char code for guests.
                    stage = "room_admission";
                    byte[] hello = new byte[17];
                    System.arraycopy(MAGIC, 0, hello, 0, MAGIC.length);
                    hello[4] = (byte) (hosting ? 1 : 2);
                    if (!hosting)
                        System.arraycopy(code.getBytes(StandardCharsets.US_ASCII), 0, hello, 5, 12);
                    ws.write(2, hello, hosting ? 5 : 17);

                    byte[] reply = new byte[13];
                    int length = ws.read(reply);
                    if (length < 1) throw new IOException("Missing relay reply");
                    if (reply[0] != 0) {
                        if (length == 1 && reply[0] >= 1 && reply[0] <= 3) status = reply[0] + 2;
                        lastFailure = "stage=room_admission category=relay_reply reply=" + reply[0]
                                + " hosting=" + hosting;
                        Log.i(TAG, "relay refused room: " + lastFailure);
                        return; // finally block reconnects or reports status
                    }
                    if (length != 13) throw new IOException("Invalid room code reply");
                    String room = new String(reply, 1, 12, StandardCharsets.US_ASCII);

                    stage = "udp_bind";
                    InetAddress loopback = InetAddress.getByAddress(new byte[]{127, 0, 0, 1});
                    try (DatagramSocket udp = openLocal(loopback)) {
                        if (closed) return;
                        local = udp;
                        lastFailure = "";
                        LobbyPanel.relayStatus(generation, READY, udp.getLocalPort(), room);
                        joined = true;
                        stage = "relay_loop";
                        startSender(udp, ws, 0);
                        receive(ws, loopback);
                    }
                }
            } catch (Exception e) {
                if (!closed) recordFailure(stage, e, hosting, port);
            } finally {
                close();
                if (!reconnect(status)) LobbyPanel.relayStatus(generation, status, 0, "");
            }
        }

        /** Guests that had joined retry up to 5 times with exponential backoff. */
        private boolean reconnect(int status) {
            if (hosting || !joined || reconnects >= 5 || (status != 6 && status != 4)) return false;
            try {
                Thread.sleep(750L << reconnects);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return true;
            }
            synchronized (OnlineRoom.class) {
                if (current != this) return true;
                Link next = new Link(generation, host, port, fingerprint, false, code);
                next.joined = true;
                next.reconnects = reconnects + 1;
                current = next;
                new Thread(next, "SNMP relay retry").start();
                return true;
            }
        }

        private DatagramSocket openLocal(InetAddress address) throws IOException {
            DatagramSocket udp = new DatagramSocket(new InetSocketAddress(address, 0));
            try {
                udp.connect(address, GAME_PORT);
                udp.setSoTimeout(4000);
                return udp;
            } catch (RuntimeException e) {
                udp.close();
                throw e;
            }
        }

        private void closePeer(DatagramSocket peer) {
            if (peer == null) return;
            int peerPort = peer.getLocalPort();
            peer.close();
            LobbyPanel.relayPeer(generation, peerPort, 0);
        }

        private void startSender(DatagramSocket udp, WebSocket ws, int route) {
            new Thread(() -> send(udp, ws, route), "SNMP relay send").start();
        }

        /** Game UDP to relay. Frame: u16 length (payload + 2), u16 route, payload. */
        private void send(DatagramSocket udp, WebSocket ws, int route) {
            byte[] in = new byte[MAX_PACKET + 1];
            DatagramPacket packet = new DatagramPacket(in, in.length);
            byte[] frame = new byte[MAX_PACKET + 4];
            frame[2] = (byte) (route >> 8);
            frame[3] = (byte) route;
            long nextBeat = 0;
            try {
                while (!closed && !udp.isClosed()) {
                    int n = 0;
                    packet.setLength(in.length);
                    try {
                        udp.receive(packet);
                        n = packet.getLength();
                        if (n > MAX_PACKET) continue;
                    } catch (SocketTimeoutException ignored) { }
                    long now = System.nanoTime();
                    if (route == 0 && now >= nextBeat) {
                        ws.write(2, new byte[2], 2);
                        nextBeat = now + HEARTBEAT_NS;
                    }
                    if (n == 0) continue;
                    frame[0] = (byte) ((n + 2) >> 8);
                    frame[1] = (byte) (n + 2);
                    System.arraycopy(in, 0, frame, 4, n);
                    ws.write(2, frame, n + 4);
                }
            } catch (Exception e) {
                if (!closed && !udp.isClosed()) recordFailure("udp_send", e, hosting, port);
            } finally {
                if (!udp.isClosed()) close();
            }
        }

        /** Relay to game UDP, with one local socket per remote route. */
        private void receive(WebSocket ws, InetAddress loopback) throws IOException {
            Map<Integer, DatagramSocket> peers = new HashMap<>();
            byte[] frame = new byte[MAX_PACKET + 4];
            try {
                while (!closed) {
                    int length = ws.read(frame);
                    if (length < 2) throw new IOException("Missing relay frame length");
                    int body = ((frame[0] & 255) << 8) | (frame[1] & 255);
                    if (length != body + 2) throw new IOException("Invalid relay frame length");
                    if (body == 0) continue; // heartbeat
                    if (body < 2) throw new IOException("Invalid relay frame");
                    int route = ((frame[2] & 255) << 8) | (frame[3] & 255);
                    int payload = body - 2;
                    if (route == 0) throw new IOException("Missing sender route");
                    if (payload == 0) {
                        closePeer(peers.remove(route));
                        continue;
                    }
                    DatagramSocket peer = peers.get(route);
                    if (peer == null) {
                        if (peers.size() >= MAX_REMOTE_PEERS) throw new IOException("Too many relay peers");
                        peer = openLocal(loopback);
                        if (!LobbyPanel.relayPeer(generation, peer.getLocalPort(), 1)) {
                            peer.close();
                            return;
                        }
                        peers.put(route, peer);
                        startSender(peer, ws, route);
                    }
                    peer.send(new DatagramPacket(frame, 4, payload));
                }
            } finally {
                for (DatagramSocket peer : peers.values()) closePeer(peer);
            }
        }

        void close() {
            closed = true;
            if (local != null) local.close();
            if (socket != null) {
                try { socket.close(); } catch (IOException ignored) { }
            }
        }
    }

    private static final class WebSocket {
        private static final String GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
        private final SecureRandom random = new SecureRandom();
        private final byte[] mask = new byte[4];
        private final byte[] frame = new byte[MAX_PACKET + 12];
        private final DataInputStream input;
        private final OutputStream output;

        WebSocket(SSLSocket tls, String host, int port) throws Exception {
            input = new DataInputStream(new BufferedInputStream(tls.getInputStream()));
            output = tls.getOutputStream();
            byte[] nonce = new byte[16];
            random.nextBytes(nonce);
            String key = Base64.getEncoder().encodeToString(nonce);
            String authority = port == 443 ? host : host + ":" + port;
            output.write(("GET /room HTTP/1.1\r\nHost: " + authority
                    + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13"
                    + "\r\nSec-WebSocket-Key: " + key + "\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
            output.flush();

            StringBuilder response = new StringBuilder();
            while (response.length() < 8192) {
                response.append((char) input.readUnsignedByte());
                if (response.length() >= 4 && response.substring(response.length() - 4).equals("\r\n\r\n")) break;
            }
            String text = response.toString();
            String[] lines = text.split("\r\n");
            if (!text.endsWith("\r\n\r\n") || !lines[0].matches("HTTP/1\\.1 101(?: .*)?"))
                throw new IOException("Relay refused WebSocket upgrade");
            Map<String, String> headers = new HashMap<>();
            for (int i = 1; i < lines.length; i++) {
                int colon = lines[i].indexOf(':');
                if (colon <= 0) throw new IOException("Invalid relay header");
                headers.merge(lines[i].substring(0, colon).toLowerCase(Locale.ROOT),
                        lines[i].substring(colon + 1).trim(), (a, b) -> a + "," + b);
            }
            String accept = Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-1")
                    .digest((key + GUID).getBytes(StandardCharsets.US_ASCII)));
            boolean upgrade = false;
            for (String token : headers.getOrDefault("connection", "").toLowerCase(Locale.ROOT).split(","))
                if (token.trim().equals("upgrade")) upgrade = true;
            if (!accept.equals(headers.get("sec-websocket-accept")) || !upgrade
                    || !"websocket".equalsIgnoreCase(headers.get("upgrade"))
                    || headers.containsKey("sec-websocket-extensions")
                    || headers.containsKey("sec-websocket-protocol"))
                throw new IOException("Invalid relay upgrade response");
        }

        /** Reads one binary message, answering pings on the way. */
        int read(byte[] target) throws IOException {
            int total = 0;
            boolean continuation = false;
            byte[] control = new byte[125];
            while (true) {
                int first = input.readUnsignedByte();
                int opcode = first & 15;
                boolean fin = (first & 128) != 0;
                int n = input.readUnsignedByte();
                if ((first & 112) != 0 || n >= 127 || (opcode >= 8 && (!fin || n > 125)))
                    throw new IOException("Invalid WebSocket frame");
                if (n == 126) {
                    n = input.readUnsignedShort();
                    if (n < 126) throw new IOException("Invalid WebSocket length");
                }
                if (opcode >= 8 && opcode <= 10) {
                    input.readFully(control, 0, n);
                    if (opcode == 8) throw new IOException("Relay closed WebSocket");
                    if (opcode == 9) write(10, control, n);
                    continue;
                }
                if (opcode != (continuation ? 0 : 2) || n > target.length - total)
                    throw new IOException("Invalid WebSocket message");
                input.readFully(target, total, n);
                total += n;
                if (fin) return total;
                continuation = true;
            }
        }

        synchronized void write(int opcode, byte[] data, int n) throws IOException {
            int header = n < 126 ? 2 : 4;
            if (n > frame.length - header - 4) throw new IOException("Relay frame too large");
            frame[0] = (byte) (128 | opcode);
            frame[1] = (byte) (128 | Math.min(n, 126));
            if (header == 4) {
                frame[2] = (byte) (n >> 8);
                frame[3] = (byte) n;
            }
            random.nextBytes(mask);
            System.arraycopy(mask, 0, frame, header, 4);
            for (int i = 0; i < n; i++) frame[header + 4 + i] = (byte) (data[i] ^ mask[i % 4]);
            output.write(frame, 0, header + 4 + n);
            output.flush();
        }
    }
}
