package hn.gob.sesal.controller;

import hn.gob.sesal.TokenCookies;
import hn.gob.sesal.adapter.AuthAdapter;
import hn.gob.sesal.request.ChangePasswordRequest;
import hn.gob.sesal.request.LoginRequest;
import hn.gob.sesal.response.*;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.Valid;
import java.util.List;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/auth")
public class AuthController {
    @Autowired
    private AuthAdapter adapter;
    @Autowired
    private TokenCookies cookies;
    @Autowired
    private CookieCsrfTokenRepository csrf;

    @GetMapping("/csrf")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void csrf() {
        // Spring Security's SPA handler materializes the CSRF cookie.
    }

    @Operation(summary = "Iniciar sesión con una cuenta local")
    @ApiResponse(responseCode = "200", description = "La cuenta requiere cambiar la contraseña")
    @ApiResponse(responseCode = "204", description = "Sesión iniciada mediante cookies")
    @PostMapping("/login")
    public ResponseEntity<LoginResponse> login(@Valid @RequestBody LoginRequest login,
                                                HttpServletRequest request, HttpServletResponse response) {
        var tokens = adapter.login(login, request.getRemoteAddr());
        renewCsrf(request, response);
        if (tokens.isEmpty()) {
            cookies.clear(response);
            return ResponseEntity.ok(new LoginResponse(true));
        }
        cookies.write(response, tokens.orElseThrow());
        return ResponseEntity.noContent().build();
    }

    @Operation(summary = "Cambiar la contraseña de una cuenta local",
        description = "Requiere la contraseña actual y la cabecera X-XSRF-TOKEN. "
            + "Para el cambio obligatorio se verifica la contraseña temporal. "
            + "En los demás casos se requiere un JWT de la misma cuenta.")
    @ApiResponse(responseCode = "200", description = "Contraseña cambiada. Se requiere iniciar sesión de nuevo")
    @ApiResponse(responseCode = "400", description = "Solicitud inválida o contraseña nueva no permitida")
    @ApiResponse(responseCode = "401", description = "Credenciales inválidas o autenticación requerida")
    @ApiResponse(responseCode = "403", description = "Cuenta distinta al principal o validación CSRF fallida")
    @ApiResponse(responseCode = "429", description = "Límite de intentos alcanzado")
    @PostMapping("/change-password")
    public SuccessResponse<String> changePassword(@Valid @RequestBody ChangePasswordRequest change,
                                                   @AuthenticationPrincipal Jwt jwt,
                                                   HttpServletRequest request, HttpServletResponse response) {
        adapter.changePassword(change, jwt, request.getRemoteAddr());
        cookies.clear(response);
        renewCsrf(request, response);
        return new SuccessResponse<>(change.user_id(), HttpStatus.OK.value(),
            "Contraseña actualizada. Inicie sesión de nuevo.");
    }

    @PostMapping("/refresh")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void refresh(HttpServletRequest request, HttpServletResponse response) {
        cookies.write(response, adapter.refresh(cookies.refresh(request)));
    }

    @PostMapping("/logout")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void logout(HttpServletRequest request, HttpServletResponse response) {
        adapter.logout(cookies.refresh(request));
        cookies.clear(response);
        renewCsrf(request, response);
    }

    @GetMapping("/session")
    public SessionResponse session(@AuthenticationPrincipal Jwt jwt) {
        return adapter.session(jwt);
    }

    @GetMapping("/applications")
    public List<ApplicationResponse> applications(@AuthenticationPrincipal Jwt jwt) {
        return adapter.applications(jwt);
    }

    @GetMapping("/menus/{applicationCode}")
    public List<MenuResponse> menus(@AuthenticationPrincipal Jwt jwt, @PathVariable String applicationCode) {
        return adapter.menus(jwt, applicationCode);
    }

    private void renewCsrf(HttpServletRequest request, HttpServletResponse response) {
        csrf.saveToken(csrf.generateToken(request), request, response);
    }
}
