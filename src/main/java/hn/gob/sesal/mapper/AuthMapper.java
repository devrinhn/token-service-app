package hn.gob.sesal.mapper;

import hn.gob.sesal.repo.InstitutionalRepository.*;
import hn.gob.sesal.response.*;

public final class AuthMapper {
    private AuthMapper() {
    }

    public static SessionResponse session(Identity user, String application) {
        return new SessionResponse(user.getUserName(), user.getEmployeeId(), user.getEmployeeName(),
            user.getDepartmentOfficeId(), user.getUnitId(), application, user.getForcePasswordChange());
    }

    public static ApplicationResponse application(ApplicationAccess app) {
        return new ApplicationResponse(app.getCode(), app.getName(), app.getInitials(), app.getDescription());
    }

    public static MenuResponse menu(MenuAccess menu) {
        return new MenuResponse(menu.getId(), menu.getApplicationCode(), menu.getParentId(),
            menu.getParentApplicationCode(), menu.getPath(), menu.getTitle(), menu.getIcon(),
            menu.getCssClass(), menu.getExtraLink(), menu.getLabel(), menu.getLabelClass());
    }
}
