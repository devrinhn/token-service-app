package hn.gob.sesal.response;

import java.io.Serializable;

public record MenuResponse(int id, String application_code, Integer parent_id,
                           String parent_application_code, String path, String title,
                           String icon, String css_class, Integer extra_link,
                           String label, String label_class) implements Serializable {
}
