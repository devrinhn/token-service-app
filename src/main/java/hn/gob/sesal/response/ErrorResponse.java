package hn.gob.sesal.response;

import java.io.Serializable;
import java.util.Date;

public record ErrorResponse(int status_code, Date timestamp, String message, String description)
    implements Serializable {
}
