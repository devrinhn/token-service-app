package hn.gob.sesal.response;

import java.io.Serializable;

public record LoginResponse(boolean force_password_change) implements Serializable {
}
