package hn.gob.sesal.request;

import com.fasterxml.jackson.annotation.JsonProperty;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.io.Serializable;

public record LoginRequest(
    @NotBlank @Size(max = 100) String user_name,
    @JsonProperty(access = JsonProperty.Access.WRITE_ONLY)
    @NotBlank @Size(max = 72) String password,
    @NotBlank @Size(max = 10) String application_code
) implements Serializable {
    @Override
    public String toString() {
        return "LoginRequest[credentials redacted]";
    }
}
