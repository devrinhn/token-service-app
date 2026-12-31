package hn.gob.sesal.model;

import jakarta.persistence.*;
import lombok.AccessLevel;
import lombok.NoArgsConstructor;
import org.hibernate.annotations.Immutable;

@Entity
@Immutable
@Table(schema = "security", name = "users")
@NoArgsConstructor(access = AccessLevel.PROTECTED)
public class InstitutionalUser {
    @Id
    @Column(name = "user_name", length = 100)
    private String userName;
}
