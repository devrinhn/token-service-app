package hn.gob.sesal.service.imp;

import hn.gob.sesal.TokenProperties;
import hn.gob.sesal.model.AuthSession;
import hn.gob.sesal.repo.AuthSessionRepository;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Optional;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import static java.nio.charset.StandardCharsets.US_ASCII;

@Service
@Transactional(propagation = Propagation.MANDATORY)
public class AuthSessionService {
    @Autowired
    private AuthSessionRepository repo;
    @Autowired
    private TokenProperties properties;

    private final SecureRandom random = new SecureRandom();

    public record Issued(AuthSession session, String refreshToken) {
        @Override
        public String toString() {
            return "Issued[sessionId=" + session.getId() + "]";
        }
    }

    public Issued start(String userName, String applicationCode, Instant now) {
        UUID id = UUID.randomUUID();
        return issue(id, id, userName, applicationCode, now, now.plus(properties.sessionTtl()));
    }

    public Optional<String> userNameForToken(String token) {
        if (token == null || !token.matches("[A-Za-z0-9_-]{43}")) {
            return Optional.empty();
        }
        return repo.userNameForHash(hash(token));
    }

    public Optional<AuthSession> lockByToken(String token) {
        if (token == null || !token.matches("[A-Za-z0-9_-]{43}")) {
            return Optional.empty();
        }
        String hash = hash(token);
        // All operations on a family take the same lock before reading renewal state.
        return repo.familyForHash(hash).flatMap(repo::lockRoot)
            .flatMap(root -> repo.findByRefreshHash(hash));
    }

    public Issued rotate(AuthSession current, Instant now) {
        current.consume(now);
        return issue(UUID.randomUUID(), current.getFamilyId(), current.getUserName(),
            current.getApplicationCode(), now, current.getExpiresAt());
    }

    public void revoke(AuthSession session, Instant now) {
        repo.revokeFamily(session.getFamilyId(), now);
    }

    public void revokeForUser(String userName, Instant now) {
        repo.revokeForUser(userName, now);
    }

    private Issued issue(UUID id, UUID family, String user, String application,
                         Instant now, Instant expires) {
        byte[] entropy = new byte[32];
        random.nextBytes(entropy);
        String token = Base64.getUrlEncoder().withoutPadding().encodeToString(entropy);
        var session = AuthSession.builder().id(id).familyId(family).userName(user).applicationCode(application)
            .refreshHash(hash(token)).createdAt(now).expiresAt(expires).build();
        return new Issued(repo.save(session), token);
    }

    private static String hash(String token) {
        try {
            var digest = java.security.MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(digest.digest(token.getBytes(US_ASCII)));
        } catch (java.security.NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 unavailable", exception);
        }
    }
}
