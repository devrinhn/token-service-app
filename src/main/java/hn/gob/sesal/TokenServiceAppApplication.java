package hn.gob.sesal;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.security.autoconfigure.UserDetailsServiceAutoConfiguration;

@SpringBootApplication(exclude = UserDetailsServiceAutoConfiguration.class)
public class TokenServiceAppApplication {

	public static void main(String[] args) {
		SpringApplication.run(TokenServiceAppApplication.class, args);
	}

}
