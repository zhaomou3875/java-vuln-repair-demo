package com.example.security;

import java.net.InetAddress;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.UnknownHostException;

/**
 * 服务端请求目标校验（安全靶场样本：CWE-918 SSRF）。
 */
public class UrlFetchService {

    public URI validateTarget(String url) throws URISyntaxException {
        // Only allow http/https schemes
        if (!url.startsWith("http://") && !url.startsWith("https://")) {
            throw new SecurityException("Only http:// or https:// schemes are allowed.");
        }

        URI uri = new URI(url);
        String host = uri.getHost();

        // Resolve host and check for dangerous addresses
        try {
            InetAddress addr = InetAddress.getByName(host);
            if (addr.isLoopbackAddress() || addr.isSiteLocalAddress() || addr.isLinkLocalAddress() || addr.isAnyLocalAddress()) {
                throw new SecurityException("Loopback, site-local, link-local, or wildcard addresses are not allowed.");
            }
        } catch (UnknownHostException e) {
            throw new SecurityException("Invalid host address: " + host);
        }

        return uri;
    }
}
