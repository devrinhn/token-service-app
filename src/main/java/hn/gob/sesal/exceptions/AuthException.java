package hn.gob.sesal.exceptions;

import org.springframework.http.HttpStatus;

public class AuthException extends RuntimeException {
    private final HttpStatus status;

    private AuthException(HttpStatus status, String message) {
        super(message);
        this.status = status;
    }

    public HttpStatus status() {
        return status;
    }

    public static AuthException credentials() {
        return new AuthException(HttpStatus.UNAUTHORIZED, "Credenciales inválidas");
    }

    public static AuthException forbidden() {
        return new AuthException(HttpStatus.FORBIDDEN, "Acceso no autorizado");
    }

    public static AuthException invalidNewPassword() {
        return new AuthException(HttpStatus.BAD_REQUEST,
            "La contraseña nueva debe tener al menos 15 caracteres y hasta 72 bytes, "
                + "coincidir con la confirmación y ser diferente de la contraseña actual");
    }

    public static AuthException limited() {
        return new AuthException(HttpStatus.TOO_MANY_REQUESTS, "Límite de intentos alcanzado");
    }
}
