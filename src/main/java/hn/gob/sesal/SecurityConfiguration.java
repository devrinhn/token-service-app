package hn.gob.sesal;

import hn.gob.sesal.response.ErrorResponse;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.net.URI;
import java.util.Date;
import java.util.List;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.Environment;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.server.resource.web.DefaultBearerTokenResolver;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.OrRequestMatcher;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;
import tools.jackson.databind.json.JsonMapper;

@Configuration(proxyBeanMethods = false)
public class SecurityConfiguration {
    private static final String CSRF_HEADER = "X-XSRF-TOKEN";

    @Autowired
    private TokenProperties properties;
    @Autowired
    private TokenCookies cookies;
    @Autowired
    private Environment environment;
    @Autowired
    private JsonMapper json;

    @Bean
    PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    @Bean
    CookieCsrfTokenRepository csrfRepository() {
        var settings = properties.cookies();
        if (!settings.secure() && !environment.matchesProfiles("local & !prod & !production")) {
            throw new IllegalStateException("Las cookies sin Secure requieren el perfil local");
        }
        var repository = CookieCsrfTokenRepository.withHttpOnlyFalse();
        repository.setCookieName(settings.csrfName());
        repository.setHeaderName(CSRF_HEADER);
        repository.setCookieCustomizer(cookie -> cookie.secure(settings.secure())
            .sameSite(settings.sameSite()).path("/"));
        return repository;
    }

    @Bean
    UrlBasedCorsConfigurationSource corsConfigurationSource() {
        var config = new CorsConfiguration();
        for (String origin : properties.corsOrigins()) {
            URI uri = URI.create(origin);
            if ((!"https".equals(uri.getScheme()) && !"http".equals(uri.getScheme()))
                || uri.getHost() == null || uri.getRawUserInfo() != null || !uri.getRawPath().isEmpty()
                || uri.getRawQuery() != null || uri.getRawFragment() != null || origin.contains("*")) {
                throw new IllegalStateException("Cada origen CORS debe indicar esquema, host y puerto opcional");
            }
        }
        config.setAllowedOrigins(properties.corsOrigins());
        config.setAllowCredentials(true);
        config.setAllowedMethods(List.of("GET", "POST", "OPTIONS"));
        config.setAllowedHeaders(List.of("Content-Type", "Authorization", CSRF_HEADER));
        var source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/**", config);
        return source;
    }

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http, CookieCsrfTokenRepository csrfRepository,
                                            UrlBasedCorsConfigurationSource corsConfigurationSource)
        throws Exception {
        var paths = PathPatternRequestMatcher.withDefaults();
        var publicRoutes = new OrRequestMatcher(
            paths.matcher(HttpMethod.POST, "/api/auth/login"),
            paths.matcher(HttpMethod.GET, "/api/auth/csrf"),
            paths.matcher(HttpMethod.GET, "/.well-known/jwks.json"),
            paths.matcher(HttpMethod.GET, "/actuator/health")
        );
        var passwordChange = paths.matcher(HttpMethod.POST, "/api/auth/change-password");
        var renewalRoutes = new OrRequestMatcher(
            paths.matcher(HttpMethod.POST, "/api/auth/refresh"),
            paths.matcher(HttpMethod.POST, "/api/auth/logout")
        );
        var bearer = new DefaultBearerTokenResolver();
        var jwtAuthentication = new JwtAuthenticationConverter();
        jwtAuthentication.setPrincipalClaimName("sub");
        jwtAuthentication.setJwtGrantedAuthoritiesConverter(jwt -> List.of());

        return http.sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            .requestCache(AbstractHttpConfigurer::disable)
            .httpBasic(AbstractHttpConfigurer::disable)
            .formLogin(AbstractHttpConfigurer::disable)
            .logout(AbstractHttpConfigurer::disable)
            .cors(cors -> cors.configurationSource(corsConfigurationSource))
            .csrf(csrf -> csrf.spa().csrfTokenRepository(csrfRepository))
            .exceptionHandling(errors -> errors
                .authenticationEntryPoint((request, response, failure) -> writeError(response, HttpStatus.UNAUTHORIZED))
                .accessDeniedHandler((request, response, failure) -> writeError(response, HttpStatus.FORBIDDEN)))
            .oauth2ResourceServer(resource -> resource
                .authenticationEntryPoint((request, response, failure) -> writeError(response, HttpStatus.UNAUTHORIZED))
                .bearerTokenResolver(request -> {
                    if (publicRoutes.matches(request) || renewalRoutes.matches(request)) {
                        return null;
                    }
                    String headerToken = bearer.resolve(request);
                    return headerToken == null ? cookies.access(request) : headerToken;
                })
                .jwt(jwt -> jwt.jwtAuthenticationConverter(jwtAuthentication)))
            .authorizeHttpRequests(routes -> routes
                .requestMatchers(publicRoutes).permitAll()
                // The adapter requires a principal once the mandatory change is complete.
                .requestMatchers(passwordChange).permitAll()
                .requestMatchers(renewalRoutes).access((authentication, context) ->
                    new AuthorizationDecision(cookies.refresh(context.getRequest()) != null))
                .requestMatchers(HttpMethod.GET, "/api/auth/session", "/api/auth/applications",
                    "/api/auth/menus/{applicationCode}", "/v3/api-docs", "/v3/api-docs/**",
                    "/swagger-ui.html", "/swagger-ui/**").authenticated()
                .anyRequest().denyAll())
            .build();
    }

    private void writeError(HttpServletResponse response, HttpStatus status) throws IOException {
        response.setStatus(status.value());
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        if (status == HttpStatus.UNAUTHORIZED) {
            response.setHeader("WWW-Authenticate", "Bearer");
        }
        String message = status == HttpStatus.UNAUTHORIZED ? "Autenticación requerida o inválida" : "Acceso no autorizado";
        json.writeValue(response.getOutputStream(), new ErrorResponse(status.value(), new Date(), message, ""));
    }
}
