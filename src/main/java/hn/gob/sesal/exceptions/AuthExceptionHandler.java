package hn.gob.sesal.exceptions;

import hn.gob.sesal.response.ErrorResponse;
import jakarta.servlet.http.HttpServletRequest;
import java.util.Date;
import org.springframework.http.*;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.*;

@RestControllerAdvice
public class AuthExceptionHandler {
    @ExceptionHandler(AuthException.class)
    public ResponseEntity<ErrorResponse> auth(AuthException exception, HttpServletRequest request) {
        return error(exception.status(), exception.getMessage(), request);
    }

    @ExceptionHandler({MethodArgumentNotValidException.class, HttpMessageNotReadableException.class})
    public ResponseEntity<ErrorResponse> invalidRequest(HttpServletRequest request) {
        return error(HttpStatus.BAD_REQUEST, "Solicitud inválida", request);
    }

    private ResponseEntity<ErrorResponse> error(HttpStatus status, String message, HttpServletRequest request) {
        return ResponseEntity.status(status)
            .body(new ErrorResponse(status.value(), new Date(), message, request.getServletPath()));
    }
}
