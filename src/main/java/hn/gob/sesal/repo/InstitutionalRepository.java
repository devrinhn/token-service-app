package hn.gob.sesal.repo;

import hn.gob.sesal.model.InstitutionalUser;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.Repository;
import org.springframework.data.repository.query.Param;

public interface InstitutionalRepository extends Repository<InstitutionalUser, String> {
    // Login, refresh, logout and password changes acquire this lock before touching sessions.
    @Query(value = "SELECT user_name FROM security.users WHERE user_name = :userName FOR NO KEY UPDATE",
        nativeQuery = true)
    Optional<String> lockAccount(@Param("userName") String userName);

    @Modifying
    @Query(value = """
        UPDATE security.users u
        SET password = :hash, force_password_change = false, password_changed_at = :changedAt
        WHERE u.user_name = :userName AND u.active AND NOT u.use_active_directory
          AND EXISTS (SELECT 1 FROM general.employees e WHERE e.id = u.employee_id AND e.active)
        """, nativeQuery = true)
    int changeLocalPassword(@Param("userName") String userName, @Param("hash") String hash,
                            @Param("changedAt") Instant changedAt);

    interface Identity {
        String getUserName();
        int getEmployeeId();
        String getEmployeeName();
        int getDepartmentOfficeId();
        int getUnitId();
        boolean getForcePasswordChange();
        boolean getUseActiveDirectory();
        String getPassword();
    }

    interface ApplicationAccess {
        String getCode();
        String getName();
        String getInitials();
        String getDescription();
    }

    interface MenuAccess {
        int getId();
        String getApplicationCode();
        Integer getParentId();
        String getParentApplicationCode();
        String getPath();
        String getTitle();
        String getIcon();
        String getCssClass();
        Integer getExtraLink();
        String getLabel();
        String getLabelClass();
    }

    @Query(value = """
        SELECT u.user_name AS "userName", e.id AS "employeeId", e.name AS "employeeName",
               d.id AS "departmentOfficeId", n.id AS "unitId",
               u.force_password_change AS "forcePasswordChange",
               u.use_active_directory AS "useActiveDirectory", u.password
        FROM security.users u
        JOIN general.employees e ON e.id = u.employee_id
        JOIN general.department_offices d ON d.id = e.department_office_id
        JOIN general.units n ON n.id = d.unit_id
        WHERE u.user_name = :userName AND u.active AND e.active
        """, nativeQuery = true)
    Optional<Identity> identity(@Param("userName") String userName);

    @Query(value = """
        SELECT a.code, a.name, a.initials, a.description
        FROM security.applications a
        WHERE a.active AND EXISTS (
            SELECT 1 FROM security.application_menu_users mu
            JOIN security.application_menus m
              ON m.id = mu.menu_id AND m.application_code = mu.application_code
            WHERE mu.application_code = a.code AND mu.user_name = :userName
              AND mu.active AND m.active
        )
        ORDER BY a.code
        """, nativeQuery = true)
    List<ApplicationAccess> applications(@Param("userName") String userName);

    @Query(value = """
        SELECT m.id, m.application_code AS "applicationCode", m.parent_id AS "parentId",
               m.parent_application_code AS "parentApplicationCode", m.path, m.title, m.icon,
               m.css_class AS "cssClass", m.extra_link AS "extraLink", m.label, m.label_class AS "labelClass"
        FROM security.application_menu_users mu
        JOIN security.application_menus m
          ON m.id = mu.menu_id AND m.application_code = mu.application_code
        JOIN security.applications a ON a.code = m.application_code
        WHERE mu.user_name = :userName AND mu.application_code = :applicationCode
          AND mu.active AND m.active AND a.active
        ORDER BY m.id
        """, nativeQuery = true)
    List<MenuAccess> menus(@Param("userName") String userName,
                           @Param("applicationCode") String applicationCode);
}
