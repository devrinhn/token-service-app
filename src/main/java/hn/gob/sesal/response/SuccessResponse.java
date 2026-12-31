package hn.gob.sesal.response;

import java.io.Serializable;

public record SuccessResponse<T>(T id, Integer code, String message) implements Serializable {
}
