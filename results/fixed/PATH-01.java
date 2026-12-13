package com.example.security;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

/**
 * 文件下载服务（安全靶场样本：CWE-22 路径遍历）。
 */
public class FileDownloadService {

    private final Path baseDir;

    public FileDownloadService(Path baseDir) {
        this.baseDir = baseDir.toAbsolutePath().normalize();
    }

    public String readFile(String fileName) throws IOException {
        Path target = baseDir.resolve(fileName).normalize();
        if (!target.startsWith(baseDir)) {
            throw new SecurityException("Path traversal attempted");
        }
        return Files.readString(target);
    }
}
