package hn.gob.sesal.service.imp;

import hn.gob.sesal.exceptions.AuthException;
import hn.gob.sesal.repo.InstitutionalRepository;
import hn.gob.sesal.repo.InstitutionalRepository.*;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

@Service
@Transactional(readOnly = true)
public class InstitutionalService {
    @Autowired
    private InstitutionalRepository repo;

    @Transactional(propagation = Propagation.MANDATORY)
    public void lockAccount(String userName) {
        repo.lockAccount(userName);
    }

    @Transactional(propagation = Propagation.MANDATORY)
    public void changeLocalPassword(String userName, String hash, Instant changedAt) {
        if (repo.changeLocalPassword(userName, hash, changedAt) != 1) {
            throw AuthException.credentials();
        }
    }

    public Optional<Identity> identity(String userName) {
        return repo.identity(userName);
    }

    public List<ApplicationAccess> applications(String userName) {
        return repo.applications(userName);
    }

    public List<MenuAccess> menus(String userName, String applicationCode) {
        return repo.menus(userName, applicationCode);
    }
}
