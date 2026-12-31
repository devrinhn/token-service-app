package hn.gob.sesal.response;

import java.io.Serializable;

public record SessionResponse(String user_id, int employee_id, String employee_name,
                              int department_office_id, int unit_id, String application_code,
                              boolean force_password_change) implements Serializable {
}
