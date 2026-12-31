package hn.gob.sesal.repo;

import hn.gob.sesal.model.AuthSession;
import jakarta.persistence.LockModeType;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.*;
import org.springframework.data.repository.query.Param;

public interface AuthSessionRepository extends JpaRepository<AuthSession, UUID> {
    @Query("select s.familyId from AuthSession s where s.refreshHash = :hash")
    Optional<UUID> familyForHash(@Param("hash") String hash);

    @Query("select s.userName from AuthSession s where s.refreshHash = :hash")
    Optional<String> userNameForHash(@Param("hash") String hash);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select s from AuthSession s where s.id = :id")
    Optional<AuthSession> lockRoot(@Param("id") UUID id);

    Optional<AuthSession> findByRefreshHash(String refreshHash);

    @Modifying(flushAutomatically = true)
    @Query("""
        update AuthSession s set s.revokedAt = :now
        where s.familyId = :family and s.revokedAt is null
        """)
    void revokeFamily(@Param("family") UUID family, @Param("now") Instant now);

    @Modifying(flushAutomatically = true)
    @Query("""
        update AuthSession s set s.revokedAt = :now
        where s.userName = :userName and s.revokedAt is null
        """)
    void revokeForUser(@Param("userName") String userName, @Param("now") Instant now);
}
