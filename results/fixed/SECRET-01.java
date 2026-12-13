package com.example.security;

import org.springframework.core.env.Environment;

/**
 * JWT 密钥提供器（安全靶场样本：CWE-798 硬编码凭证）。
 */
public class JwtSecretProvider {

    private final Environment environment;

    public JwtSecretProvider(Environment environment) {
        this.environment = environment;
    }

    public String getSecret() {
        String secret = environment.getProperty("app.jwt.secret");
        if (secret == null || secret.trim().isEmpty()) {
            throw new IllegalStateException("JWT secret is not configured. Please set 'app.jwt.secret' in application.properties or environment.");
        }
        if (secret.length() < 16) {
            throw new IllegalArgumentException("JWT secret must be at least 16 characters long.");
        }
        return secret;
    }
}
