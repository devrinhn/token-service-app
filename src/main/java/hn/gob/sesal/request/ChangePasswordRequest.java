package hn.gob.sesal.request;

import com.fasterxml.jackson.annotation.JsonProperty;
import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.io.Serializable;

public record ChangePasswordRequest(
    @NotBlank @Size(max = 100) String user_id,
    @JsonProperty(access = JsonProperty.Access.WRITE_ONLY)
    @Schema(format = "password", accessMode = Schema.AccessMode.WRITE_ONLY)
    @NotBlank @Size(max = 72) String current_password,
    @JsonProperty(access = JsonProperty.Access.WRITE_ONLY)
    @Schema(format = "password", accessMode = Schema.AccessMode.WRITE_ONLY, minLength = 15)
    @NotBlank @Size(max = 72) String new_password,
    @JsonProperty(access = JsonProperty.Access.WRITE_ONLY)
    @Schema(format = "password", accessMode = Schema.AccessMode.WRITE_ONLY)
    @NotBlank @Size(max = 72) String confirm_password
) implements Serializable {
    @Override
    public String toString() {
        return "ChangePasswordRequest[credentials redacted]";
    }
}
