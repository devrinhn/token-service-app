package hn.gob.sesal.response;

import java.io.Serializable;

public record ApplicationResponse(String code, String name, String initials, String description)
    implements Serializable {
}
