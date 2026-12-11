package server;

import common.Args;
import common.Protocol;
import common.Transport;

import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Entry point for the group chat server.
 *
 * Usage:
 * java -cp out server.ChatServer [--port 8888] [--secure]
 *
 * In TLS mode (--secure), sockets are created through the Transport
 * layer which provides encrypted communication using SSL/TLS. Level 3
 * adds PBKDF2-backed credential authentication, account lockout/attempt
 * throttling, and validated chat messaging over that transport.
 *
 * The main thread only accepts connections; each client is handed to a
 * ClientHandler running on a thread pool, so one slow or misbehaving
 * client never blocks the others.
 */
public class ChatServer {

    private static final DateTimeFormatter TIME =
            DateTimeFormatter.ofPattern("HH:mm:ss");
    private static final String DEFAULT_USER_STORE = "users.db";

    private final int port;
    private final Transport.Mode mode;
    private final ClientRegistry registry = new ClientRegistry();
    private final ExecutorService pool = Executors.newCachedThreadPool();
    private final AuthManager authManager;

    private volatile ServerSocket serverSocket;

    public ChatServer(int port, Transport.Mode mode, AuthManager authManager) {
        this.port = port;
        this.mode = mode;
        this.authManager = authManager;
    }

    public void start() throws IOException {

        serverSocket = Transport.createServerSocket(mode, port);

        log("Server listening on port "
                + port
                + " ("
                + mode
                + " mode). Ctrl+C to stop.");
        logLocalAddresses();

        Runtime.getRuntime().addShutdownHook(new Thread(this::stop));

        while (!serverSocket.isClosed()) {
            try {

                Socket socket = serverSocket.accept();

                log("CONN  "
                        + socket.getInetAddress().getHostAddress()
                        + ":"
                        + socket.getPort());

                pool.execute(new ClientHandler(socket, registry, authManager));

            } catch (SocketException e) {

                if (!serverSocket.isClosed()) {
                    log("Accept failed: " + e.getMessage());
                }
            }
        }
    }

    public void stop() {

        try {

            if (serverSocket != null && !serverSocket.isClosed()) {

                log("Shutting down...");

                registry.broadcast("*** Server is shutting down.");

                serverSocket.close();
            }

        } catch (IOException ignored) {
            // Server is already shutting down.
        }

        registry.closeAll();
        pool.shutdownNow();
    }

    /**
     * Prints this machine's network addresses so a client on another
     * machine knows which --host to use (Level 4).
     */
    private void logLocalAddresses() {
        try {
            java.util.List<String> addresses = new java.util.ArrayList<>();
            for (java.net.NetworkInterface nif : java.util.Collections.list(
                    java.net.NetworkInterface.getNetworkInterfaces())) {
                if (!nif.isUp() || nif.isLoopback() || nif.isVirtual()) {
                    continue;
                }
                for (java.net.InetAddress addr : java.util.Collections.list(nif.getInetAddresses())) {
                    if (addr instanceof java.net.Inet4Address) {
                        addresses.add(addr.getHostAddress() + " (" + nif.getDisplayName() + ")");
                    }
                }
            }
            if (addresses.isEmpty()) {
                log("No network address found - only local clients can connect.");
            } else {
                log("Clients on other machines can connect with --host using: " + String.join(", ", addresses));
            }
        } catch (SocketException e) {
            log("Could not list network addresses: " + e.getMessage());
        }
    }

    static void log(String message) {

        System.out.println(
                "[" + LocalTime.now().format(TIME) + "] " + message);
    }

    public static void main(String[] args) {

        try {

            int port = Args.getInt(
                    args,
                    "--port",
                    Protocol.DEFAULT_PORT);

            Transport.Mode mode = Transport.modeFromArgs(args);
            AuthManager authManager = new AuthManager(DEFAULT_USER_STORE);

            new ChatServer(
                    port,
                    mode,
                    authManager)
                    .start();

        } catch (IllegalArgumentException | UnsupportedOperationException e) {

            System.err.println("Error: " + e.getMessage());
            System.exit(1);

        } catch (IOException e) {

            System.err.println(
                    "Could not start server: " + e.getMessage());
            System.exit(1);
        }
    }
}
