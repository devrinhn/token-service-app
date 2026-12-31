package hn.gob.sesal.model;

import jakarta.persistence.*;
import java.time.Instant;
import java.util.UUID;
import lombok.*;

@Entity
@Table(schema = "security", name = "auth_sessions")
@Getter
@Builder
@AllArgsConstructor(access = AccessLevel.PRIVATE)
@NoArgsConstructor(access = AccessLevel.PROTECTED)
public class AuthSession {
    @Id
    private UUID id;
    private UUID familyId;
    @Column(length = 100)
    private String userName;
    @Column(length = 10)
    private String applicationCode;
    @Column(length = 64)
    private String refreshHash;
    private Instant createdAt;
    private Instant expiresAt;
    private Instant consumedAt;
    private Instant revokedAt;

    public void consume(Instant now) {
        consumedAt = now;
    }
}
