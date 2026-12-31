package hn.gob.sesal;

import io.swagger.v3.oas.models.OpenAPI;
import io.swagger.v3.oas.models.info.Info;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration(proxyBeanMethods = false)
public class OpenApiConfiguration {
    @Bean
    OpenAPI tokenOpenApi() {
        return new OpenAPI().info(new Info().title("SESAL Token Service").version("1"));
    }
}
