package com.example.security;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;

/**
 * 用户查询服务（安全靶场样本：CWE-89 SQL 注入）。
 */
public class SqlInjectionService {

    private final DataSource dataSource;

    public SqlInjectionService(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    public List<String> findUsers(String username) throws SQLException {
        List<String> users = new ArrayList<>();
        try (Connection connection = dataSource.getConnection();
             PreparedStatement statement = connection.prepareStatement(
                     "SELECT username FROM app_users WHERE username = ?")) {
            statement.setString(1, username);
            try (ResultSet resultSet = statement.executeQuery()) {
                while (resultSet.next()) {
                    users.add(resultSet.getString("username"));
                }
            }
        }
        return users;
    }
}
