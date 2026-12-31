package hn.gob.sesal.common;

import hn.gob.sesal.TokenProperties;
import hn.gob.sesal.exceptions.AuthException;
import java.time.Instant;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

@Component
public class LoginAttempts {
    @Autowired
    private TokenProperties properties;

    private final Map<String, Bucket> buckets = new HashMap<>();
    private Instant nextCleanup = Instant.EPOCH;

    public synchronized void record(String userName, String address) {
        Instant now = Instant.now();
        var settings = properties.login();
        if (!now.isBefore(nextCleanup)) {
            buckets.values().removeIf(bucket -> !now.isBefore(bucket.expiresAt()));
            nextCleanup = now.plusSeconds(1);
        }
        increment("address:" + address, settings.attemptsPerAddress(), now);
        increment("account:" + userName.toLowerCase(Locale.ROOT), settings.attemptsPerAccount(), now);
    }

    private void increment(String key, int limit, Instant now) {
        var bucket = buckets.get(key);
        if (bucket == null || !now.isBefore(bucket.expiresAt())) {
            if (bucket == null && buckets.size() >= properties.login().maxBuckets()) {
                throw AuthException.limited();
            }
            bucket = new Bucket(0, now.plus(properties.login().window()));
        }
        if (bucket.attempts() >= limit) {
            throw AuthException.limited();
        }
        buckets.put(key, new Bucket(bucket.attempts() + 1, bucket.expiresAt()));
    }

    private record Bucket(int attempts, Instant expiresAt) {
    }
}
