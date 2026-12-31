package hn.gob.sesal;

import hn.gob.sesal.adapter.AuthAdapter.Tokens;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.time.Duration;
import java.time.Instant;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.stereotype.Component;

@Component
public class TokenCookies {
    private static final String ACCESS_PATH = "/";
    private static final String REFRESH_PATH = "/api/auth";

    @Autowired
    private TokenProperties properties;

    public String access(HttpServletRequest request) {
        return read(request, properties.cookies().accessName());
    }

    public String refresh(HttpServletRequest request) {
        return read(request, properties.cookies().refreshName());
    }

    public void write(HttpServletResponse response, Tokens tokens) {
        var now = Instant.now();
        write(response, properties.cookies().accessName(), tokens.access().getTokenValue(),
            ACCESS_PATH, lifetime(now, tokens.access().getExpiresAt()));
        write(response, properties.cookies().refreshName(), tokens.refresh(),
            REFRESH_PATH, lifetime(now, tokens.sessionExpiry()));
    }

    public void clear(HttpServletResponse response) {
        write(response, properties.cookies().accessName(), "", ACCESS_PATH, Duration.ZERO);
        write(response, properties.cookies().refreshName(), "", REFRESH_PATH, Duration.ZERO);
    }

    private void write(HttpServletResponse response, String name, String value, String path, Duration lifetime) {
        var settings = properties.cookies();
        var cookie = ResponseCookie.from(name, value).httpOnly(true).secure(settings.secure())
            .sameSite(settings.sameSite()).path(path).maxAge(lifetime).build();
        response.addHeader(HttpHeaders.SET_COOKIE, cookie.toString());
    }

    private static Duration lifetime(Instant now, Instant until) {
        var remaining = Duration.between(now, until);
        return remaining.isNegative() ? Duration.ZERO : remaining;
    }

    private static String read(HttpServletRequest request, String name) {
        String value = null;
        if (request.getCookies() != null) {
            for (var cookie : request.getCookies()) {
                if (name.equals(cookie.getName())) {
                    if (value != null) {
                        return null;
                    }
                    value = cookie.getValue();
                }
            }
        }
        return value;
    }
}
