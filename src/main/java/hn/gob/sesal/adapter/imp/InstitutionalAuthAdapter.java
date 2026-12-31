package hn.gob.sesal.adapter.imp;

import hn.gob.sesal.*;
import hn.gob.sesal.adapter.AuthAdapter;
import hn.gob.sesal.common.LoginAttempts;
import hn.gob.sesal.exceptions.AuthException;
import hn.gob.sesal.mapper.AuthMapper;
import hn.gob.sesal.model.AuthSession;
import hn.gob.sesal.repo.InstitutionalRepository.Identity;
import hn.gob.sesal.request.ChangePasswordRequest;
import hn.gob.sesal.request.LoginRequest;
import hn.gob.sesal.response.*;
import hn.gob.sesal.service.imp.*;
import jakarta.annotation.PostConstruct;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Pattern;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;

import static java.nio.charset.StandardCharsets.UTF_8;

@Component
public class InstitutionalAuthAdapter implements AuthAdapter {
    private static final String BCRYPT_PREFIX = "{bcrypt}";
    private static final Pattern BCRYPT = Pattern.compile(
        "[$]2[aby][$](0[4-9]|[12][0-9]|3[01])[$][./A-Za-z0-9]{53}");

    @Autowired
    private InstitutionalService institution;
    @Autowired
    private AuthSessionService sessions;
    @Autowired
    private JwtService jwtService;
    @Autowired
    private PasswordEncoder encoder;
    @Autowired
    private LoginAttempts attempts;
    @Autowired
    private TokenProperties properties;

    private String dummyHash;

    @PostConstruct
    void initialize() {
        dummyHash = encoder.encode(UUID.randomUUID().toString());
    }

    @Override
    @Transactional(isolation = Isolation.READ_COMMITTED)
    public Optional<Tokens> login(LoginRequest request, String address) {
        attempts.record(request.user_name(), address);
        institution.lockAccount(request.user_name());
        Identity user = verifyLocalPassword(request.user_name(), request.password());
        requireApplication(user.getUserName(), request.application_code());
        if (user.getForcePasswordChange()) {
            return Optional.empty();
        }

        var now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        return Optional.of(issue(user, sessions.start(user.getUserName(), request.application_code(), now), now));
    }

    @Override
    @Transactional(isolation = Isolation.READ_COMMITTED)
    public void changePassword(ChangePasswordRequest request, Jwt jwt, String address) {
        attempts.record(request.user_id(), address);
        if (jwt != null && !request.user_id().equals(jwt.getSubject())) {
            throw AuthException.forbidden();
        }

        institution.lockAccount(request.user_id());
        Identity user = verifyLocalPassword(request.user_id(), request.current_password());
        if (!user.getForcePasswordChange() && jwt == null) {
            throw AuthException.credentials();
        }

        String password = request.new_password();
        if (password.codePointCount(0, password.length()) < 15 || password.getBytes(UTF_8).length > 72
            || !password.equals(request.confirm_password()) || encoder.matches(password, localHash(user))) {
            throw AuthException.invalidNewPassword();
        }

        String hash = encoder.encode(password);
        Instant now = Instant.now();
        institution.changeLocalPassword(user.getUserName(), hash, now);
        sessions.revokeForUser(user.getUserName(), now);
    }

    @Override
    @Transactional(isolation = Isolation.READ_COMMITTED, noRollbackFor = AuthException.class)
    public Tokens refresh(String token) {
        var session = lockSession(token);
        var now = Instant.now();
        if (session.getRevokedAt() != null || !now.isBefore(session.getExpiresAt())) {
            throw AuthException.credentials();
        }
        if (session.getConsumedAt() != null) {
            sessions.revoke(session, now);
            throw AuthException.credentials();
        }
        Identity user = institution.identity(session.getUserName()).orElse(null);
        if (user == null || user.getForcePasswordChange() || localHash(user) == null) {
            sessions.revoke(session, now);
            throw AuthException.credentials();
        }
        if (!authorized(user.getUserName(), session.getApplicationCode())) {
            sessions.revoke(session, now);
            throw AuthException.forbidden();
        }
        return issue(user, sessions.rotate(session, now), now.truncatedTo(ChronoUnit.SECONDS));
    }

    @Override
    @Transactional(isolation = Isolation.READ_COMMITTED)
    public void logout(String token) {
        var session = lockSession(token);
        sessions.revoke(session, Instant.now());
    }

    @Override
    @Transactional(readOnly = true)
    public SessionResponse session(Jwt jwt) {
        return AuthMapper.session(current(jwt), jwt.getClaimAsString("application_code"));
    }

    @Override
    @Transactional(readOnly = true)
    public List<ApplicationResponse> applications(Jwt jwt) {
        return institution.applications(current(jwt).getUserName()).stream()
            .map(AuthMapper::application).toList();
    }

    @Override
    @Transactional(readOnly = true)
    public List<MenuResponse> menus(Jwt jwt, String application) {
        var user = current(jwt);
        var menus = institution.menus(user.getUserName(), application);
        if (menus.isEmpty()) {
            throw AuthException.forbidden();
        }
        return menus.stream().map(AuthMapper::menu).toList();
    }

    private Identity current(Jwt jwt) {
        Object employeeId = jwt.getClaim("employee_id");
        var user = institution.identity(jwt.getSubject())
            .filter(identity -> !identity.getForcePasswordChange() && localHash(identity) != null)
            .filter(identity -> employeeId instanceof Number id && id.doubleValue() == identity.getEmployeeId())
            .orElseThrow(AuthException::credentials);
        requireApplication(user.getUserName(), jwt.getClaimAsString("application_code"));
        return user;
    }

    private Tokens issue(Identity user, AuthSessionService.Issued issued, Instant now) {
        return new Tokens(jwtService.issue(user, issued.session(), now), issued.refreshToken(),
            issued.session().getExpiresAt());
    }

    private void requireApplication(String user, String application) {
        if (!authorized(user, application)) {
            throw AuthException.forbidden();
        }
    }

    private boolean authorized(String user, String application) {
        return properties.audiences().contains(application)
            && institution.applications(user).stream().anyMatch(app -> app.getCode().equals(application));
    }

    private AuthSession lockSession(String token) {
        String userName = sessions.userNameForToken(token).orElseThrow(AuthException::credentials);
        institution.lockAccount(userName);
        return sessions.lockByToken(token).orElseThrow(AuthException::credentials);
    }

    private Identity verifyLocalPassword(String userName, String password) {
        var identity = institution.identity(userName);
        String hash = identity.map(this::localHash).orElse(null);
        if (password.getBytes(UTF_8).length > 72
            || !encoder.matches(password, hash == null ? dummyHash : hash)
            || hash == null) {
            throw AuthException.credentials();
        }
        return identity.orElseThrow(AuthException::credentials);
    }

    private String localHash(Identity user) {
        if (user.getUseActiveDirectory() || user.getPassword() == null) {
            return null;
        }
        String hash = user.getPassword();
        if (hash.startsWith(BCRYPT_PREFIX)) {
            hash = hash.substring(BCRYPT_PREFIX.length());
        }
        return BCRYPT.matcher(hash).matches() ? hash : null;
    }
}
