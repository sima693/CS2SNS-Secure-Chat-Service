package server;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.io.*;
import java.nio.file.*;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.security.spec.InvalidKeySpecException;
import java.util.Base64;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Manages user credential storage, PBKDF2 password hashing, and brute-force protection.
 */
public class AuthManager {
    private static final String ALGORITHM = "PBKDF2WithHmacSHA256";
    private static final int ITERATIONS = 310_000; // OWASP recommended minimum
    private static final int KEY_LENGTH = 256;
    private static final int SALT_LENGTH = 16;
    private static final int MAX_FAILED_ATTEMPTS = 3;
    private static final long LOCKOUT_DURATION_MS = 60_000; // 1 minute lockout

    private final Path userStorePath;
    private final Map<String, String> userRecords = new ConcurrentHashMap<>();
    private final Map<String, FailedAttempt> failedAttempts = new ConcurrentHashMap<>();

    private record FailedAttempt(int count, long lockoutUntil) {}

    public AuthManager(String filePath) throws IOException {
        this.userStorePath = Paths.get(filePath);
        loadUsers();
    }

    /**
     * Loads stored credentials (format: username:saltBase64:hashBase64) from disk.
     */
    private void loadUsers() throws IOException {
        if (!Files.exists(userStorePath)) {
            // First run: start with no accounts. Users create their own with REGISTER.
            Files.createFile(userStorePath);
            return;
        }
        for (String line : Files.readAllLines(userStorePath)) {
            String[] parts = line.split(":");
            if (parts.length == 3) {
                userRecords.put(normalise(parts[0]), parts[1] + ":" + parts[2]);
            }
        }
    }

    /**
     * Registers a new user by generating a random salt and hashing the password.
     */
    public synchronized boolean registerUser(String username, String password) throws IOException {
        if (username == null || username.isBlank() || password == null || password.length() < 8) {
            return false;
        }
        username = normalise(username);
        if (userRecords.containsKey(username)) {
            return false;
        }

        byte[] salt = new byte[SALT_LENGTH];
        new SecureRandom().nextBytes(salt);
        String hash = hashPassword(password.toCharArray(), salt);
        String saltB64 = Base64.getEncoder().encodeToString(salt);

        String record = saltB64 + ":" + hash;
        userRecords.put(username, record);
        Files.writeString(userStorePath, username + ":" + record + System.lineSeparator(),
                StandardOpenOption.APPEND);
        return true;
    }

    /**
     * Validates user credentials using constant-time comparison and enforces lockout rules.
     */
    public AuthResult authenticate(String username, String password) {
        if (username == null || password == null) {
            return AuthResult.INVALID_CREDENTIALS;
        }
        username = normalise(username);

        // Check if account is temporarily locked
        FailedAttempt attempt = failedAttempts.get(username);
        if (attempt != null && System.currentTimeMillis() < attempt.lockoutUntil()) {
            return AuthResult.ACCOUNT_LOCKED;
        }

        String stored = userRecords.get(username);
        if (stored == null) {
            // Perform dummy hash to prevent timing attacks (username enumeration)
            hashPassword(password.toCharArray(), new byte[SALT_LENGTH]);
            recordFailure(username);
            return AuthResult.INVALID_CREDENTIALS;
        }

        String[] parts = stored.split(":");
        byte[] salt = Base64.getDecoder().decode(parts[0]);
        byte[] expectedHash = Base64.getDecoder().decode(parts[1]);
        byte[] actualHash = Base64.getDecoder().decode(hashPassword(password.toCharArray(), salt));

        // Constant-time comparison prevents side-channel timing leaks
        if (MessageDigest.isEqual(expectedHash, actualHash)) {
            failedAttempts.remove(username);
            return AuthResult.SUCCESS;
        } else {
            recordFailure(username);
            return AuthResult.INVALID_CREDENTIALS;
        }
    }

    /**
     * Usernames are case-insensitive (matching ClientRegistry), so "Bob" and
     * "bob" are the same account and share the same lockout counter.
     */
    private static String normalise(String username) {
        return username.toLowerCase(java.util.Locale.ROOT);
    }

    private void recordFailure(String username) {
        failedAttempts.compute(username, (user, current) -> {
            long now = System.currentTimeMillis();
            // Start a fresh count only if there is no history, or a previous
            // lockout has expired. (lockoutUntil == 0 means "not locked yet".)
            boolean expiredLock = current != null && current.lockoutUntil() != 0 && now >= current.lockoutUntil();
            int newCount = (current == null || expiredLock) ? 1 : current.count() + 1;
            long lockUntil = (newCount >= MAX_FAILED_ATTEMPTS)
                    ? System.currentTimeMillis() + LOCKOUT_DURATION_MS : 0;
            return new FailedAttempt(newCount, lockUntil);
        });
    }

    private String hashPassword(char[] password, byte[] salt) {
        try {
            PBEKeySpec spec = new PBEKeySpec(password, salt, ITERATIONS, KEY_LENGTH);
            SecretKeyFactory factory = SecretKeyFactory.getInstance(ALGORITHM);
            byte[] hash = factory.generateSecret(spec).getEncoded();
            spec.clearPassword(); // Wipe password from memory
            return Base64.getEncoder().encodeToString(hash);
        } catch (NoSuchAlgorithmException | InvalidKeySpecException e) {
            throw new IllegalStateException("Password hashing algorithm unavailable", e);
        }
    }

    public enum AuthResult {
        SUCCESS,
        INVALID_CREDENTIALS,
        ACCOUNT_LOCKED
    }
}
