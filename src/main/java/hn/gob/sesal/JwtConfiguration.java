package hn.gob.sesal;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.*;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.interfaces.RSAPrivateCrtKey;
import java.time.Duration;
import java.util.List;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.*;
import org.springframework.security.converter.RsaKeyConverters;
import org.springframework.security.oauth2.core.*;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.*;

@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(TokenProperties.class)
public class JwtConfiguration {
    @Autowired
    private TokenProperties properties;

    @Bean
    RSAKey signingKey() throws IOException {
        try (var publicFile = Files.newInputStream(Path.of(properties.publicKey()));
             var privateFile = Files.newInputStream(Path.of(properties.privateKey()))) {
            var publicKey = RsaKeyConverters.x509().convert(publicFile);
            var privateKey = RsaKeyConverters.pkcs8().convert(privateFile);
            if (publicKey == null || !(privateKey instanceof RSAPrivateCrtKey rsaPrivate)
                || publicKey.getModulus().bitLength() < 2048
                || !publicKey.getModulus().equals(rsaPrivate.getModulus())
                || !publicKey.getPublicExponent().equals(rsaPrivate.getPublicExponent())) {
                throw new IllegalStateException("Se requiere un par RSA coincidente de al menos 2048 bits");
            }
            return new RSAKey.Builder(publicKey).privateKey(privateKey).keyUse(KeyUse.SIGNATURE)
                .algorithm(JWSAlgorithm.RS256).keyID(properties.kid()).build();
        }
    }

    @Bean
    JwtEncoder jwtEncoder(RSAKey key) {
        return new NimbusJwtEncoder(new ImmutableJWKSet<>(new JWKSet(key)));
    }

    @Bean
    JwtDecoder jwtDecoder(RSAKey key) throws com.nimbusds.jose.JOSEException {
        var decoder = NimbusJwtDecoder.withPublicKey(key.toRSAPublicKey())
            .signatureAlgorithm(SignatureAlgorithm.RS256).build();
        decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(
            new JwtTimestampValidator(Duration.ZERO),
            new JwtIssuerValidator(properties.issuer().toString()),
            this::validateClaims
        ));
        return decoder;
    }

    private OAuth2TokenValidatorResult validateClaims(Jwt jwt) {
        var application = jwt.getClaimAsString("application_code");
        if (application != null && properties.audiences().contains(application)
            && List.of(application).equals(jwt.getAudience())
            && properties.kid().equals(jwt.getHeaders().get("kid"))
            && jwt.getExpiresAt() != null && jwt.getIssuedAt() != null
            && jwt.getSubject() != null && !jwt.getSubject().isBlank()) {
            return OAuth2TokenValidatorResult.success();
        }
        return OAuth2TokenValidatorResult.failure(new OAuth2Error("invalid_token"));
    }
}
