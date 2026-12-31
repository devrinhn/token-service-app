package hn.gob.sesal;

import jakarta.validation.Valid;
import jakarta.validation.constraints.*;
import java.net.URI;
import java.time.Duration;
import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

@Validated
@ConfigurationProperties("token")
public record TokenProperties(
    @NotNull URI issuer,
    @NotEmpty List<@NotBlank String> audiences,
    @NotBlank String kid,
    @NotBlank String privateKey,
    @NotBlank String publicKey,
    @NotNull Duration accessTtl,
    @NotNull Duration sessionTtl,
    @Valid @NotNull Cookies cookies,
    @NotNull List<@NotBlank String> corsOrigins,
    @Valid @NotNull LoginLimit login
) {
    public record Cookies(
        @NotBlank @Pattern(regexp = "[A-Za-z0-9_-]+") String accessName,
        @NotBlank @Pattern(regexp = "[A-Za-z0-9_-]+") String refreshName,
        @NotBlank @Pattern(regexp = "[A-Za-z0-9_-]+") String csrfName,
        boolean secure,
        @Pattern(regexp = "Strict|Lax|None") @NotNull String sameSite
    ) {
        @AssertTrue
        public boolean isValidConfiguration() {
            return accessName != null && refreshName != null && csrfName != null
                && !accessName.equals(refreshName) && !accessName.equals(csrfName)
                && !refreshName.equals(csrfName) && (secure || !"None".equals(sameSite));
        }
    }

    public record LoginLimit(@Min(1) int attemptsPerAccount, @Min(1) int attemptsPerAddress,
                             @NotNull Duration window, @Min(2) int maxBuckets) {
        @AssertTrue
        public boolean isValidWindow() {
            return window != null && window.isPositive();
        }
    }

    @AssertTrue
    public boolean isValidLifetime() {
        return accessTtl != null && sessionTtl != null && accessTtl.compareTo(Duration.ofSeconds(1)) >= 0
            && accessTtl.compareTo(sessionTtl) <= 0;
    }
}
