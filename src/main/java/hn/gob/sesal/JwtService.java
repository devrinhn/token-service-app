package hn.gob.sesal;

import hn.gob.sesal.model.AuthSession;
import hn.gob.sesal.repo.InstitutionalRepository.Identity;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.*;
import org.springframework.stereotype.Service;

@Service
public class JwtService {
    @Autowired
    private JwtEncoder encoder;
    @Autowired
    private TokenProperties properties;

    public Jwt issue(Identity user, AuthSession session, Instant now) {
        var expires = now.plus(properties.accessTtl());
        if (expires.isAfter(session.getExpiresAt())) {
            expires = session.getExpiresAt();
        }
        var header = JwsHeader.with(SignatureAlgorithm.RS256).keyId(properties.kid()).build();
        var claims = JwtClaimsSet.builder()
            .issuer(properties.issuer().toString()).subject(user.getUserName())
            .audience(List.of(session.getApplicationCode())).issuedAt(now).notBefore(now).expiresAt(expires)
            .id(UUID.randomUUID().toString())
            .claim("sid", session.getFamilyId().toString())
            .claim("employee_id", user.getEmployeeId())
            .claim("application_code", session.getApplicationCode()).build();
        return encoder.encode(JwtEncoderParameters.from(header, claims));
    }
}
