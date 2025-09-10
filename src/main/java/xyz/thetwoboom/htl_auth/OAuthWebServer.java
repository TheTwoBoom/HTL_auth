package xyz.thetwoboom.htl_auth;

import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.Request;
import org.eclipse.jetty.server.Response;
import org.eclipse.jetty.server.Handler;
import org.eclipse.jetty.server.ServerConnector;
import org.eclipse.jetty.server.SslConnectionFactory;
import org.eclipse.jetty.server.HttpConnectionFactory;
import org.eclipse.jetty.util.Callback;
import org.eclipse.jetty.util.ssl.SslContextFactory;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Base64;
import java.util.UUID;
import java.util.logging.Logger;

public class OAuthWebServer {
    private final HTL_auth plugin;
    private final int port;
    private final File certFile;
    private final File keyFile;
    private final Logger logger;
    private Server server;

    public OAuthWebServer(int port, HTL_auth plugin, File certFile, File keyFile) {
        this.port = port;
        this.plugin = plugin;
        this.certFile = certFile;
        this.keyFile = keyFile;
        this.logger = plugin.getLogger();
    }

    public void start() throws Exception {
        server = new Server();

        // HTTPS-Konfiguration wenn Zertifikate verfügbar sind
        if (certFile != null && keyFile != null && certFile.exists() && keyFile.exists()) {
            logger.info("Starting HTTPS server with SSL certificates from Certificate Manager");
            setupHttpsConnector();
        } else {
            logger.warning("SSL certificates not found, starting HTTP server (insecure!)");
            setupHttpConnector();
        }

        server.setHandler(new AuthHandler(plugin));
        server.start();
    }

    private void setupHttpsConnector() throws Exception {
        // SSL Context Factory konfigurieren
        SslContextFactory.Server sslContextFactory = new SslContextFactory.Server();

        // KeyStore erstellen und Zertifikat + Private Key laden
        KeyStore keyStore = createKeyStoreFromPemFiles();
        sslContextFactory.setKeyStore(keyStore);
        sslContextFactory.setKeyStorePassword("changeit");
        sslContextFactory.setKeyManagerPassword("changeit");

        // SSL-Connector erstellen
        ServerConnector httpsConnector = new ServerConnector(server,
            new SslConnectionFactory(sslContextFactory, "http/1.1"),
            new HttpConnectionFactory());
        httpsConnector.setPort(port);

        server.addConnector(httpsConnector);
    }

    private void setupHttpConnector() {
        // Fallback HTTP-Connector (unsicher)
        ServerConnector httpConnector = new ServerConnector(server, new HttpConnectionFactory());
        httpConnector.setPort(port);
        server.addConnector(httpConnector);
    }

    private KeyStore createKeyStoreFromPemFiles() throws Exception {
        KeyStore keyStore = KeyStore.getInstance("JKS");
        keyStore.load(null, null);

        // Private Key laden
        PrivateKey privateKey = loadPrivateKeyFromPemFile(keyFile);

        // Zertifikat laden
        Certificate[] certificateChain = loadCertificateChainFromPemFile(certFile);

        // Key und Zertifikat in KeyStore speichern
        keyStore.setKeyEntry("server", privateKey, "changeit".toCharArray(), certificateChain);

        return keyStore;
    }

    private PrivateKey loadPrivateKeyFromPemFile(File keyFile) throws Exception {
        StringBuilder keyContent = new StringBuilder();
        try (java.io.BufferedReader reader = new java.io.BufferedReader(new java.io.FileReader(keyFile))) {
            String line;
            boolean inKey = false;
            while ((line = reader.readLine()) != null) {
                if (line.contains("BEGIN PRIVATE KEY") || line.contains("BEGIN RSA PRIVATE KEY")) {
                    inKey = true;
                    continue;
                }
                if (line.contains("END PRIVATE KEY") || line.contains("END RSA PRIVATE KEY")) {
                    break;
                }
                if (inKey) {
                    keyContent.append(line);
                }
            }
        }

        byte[] keyBytes = Base64.getDecoder().decode(keyContent.toString());
        PKCS8EncodedKeySpec keySpec = new PKCS8EncodedKeySpec(keyBytes);
        KeyFactory keyFactory = KeyFactory.getInstance("RSA");
        return keyFactory.generatePrivate(keySpec);
    }

    private Certificate[] loadCertificateChainFromPemFile(File certFile) throws Exception {
        CertificateFactory certificateFactory = CertificateFactory.getInstance("X.509");
        java.util.List<X509Certificate> certificates = new java.util.ArrayList<>();

        try (FileInputStream fis = new FileInputStream(certFile)) {
            java.util.Collection<? extends Certificate> certs = certificateFactory.generateCertificates(fis);
            for (Certificate cert : certs) {
                if (cert instanceof X509Certificate) {
                    certificates.add((X509Certificate) cert);
                }
            }
        }

        return certificates.toArray(new Certificate[0]);
    }

    private static class AuthHandler extends Handler.Abstract {
        private final HTL_auth plugin;

        public AuthHandler(HTL_auth plugin) {
            this.plugin = plugin;
        }

        @Override
        public boolean handle(Request request, Response response, Callback callback) {
            try {
                String target = request.getHttpURI().getPath();

                if (!"/auth".equals(target)) {
                    response.setStatus(404);
                    response.getHeaders().put("Content-Type", "text/plain");
                    byte[] notFoundBytes = "Not Found".getBytes();
                    response.write(true, ByteBuffer.wrap(notFoundBytes), callback);
                    return true;
                }

                String code = Request.getParameters(request).getValue("code");
                String state = Request.getParameters(request).getValue("state");

                if (code == null || state == null) {
                    response.setStatus(400);
                    response.getHeaders().put("Content-Type", "text/plain");
                    byte[] missingParamsBytes = "Missing parameters.".getBytes();
                    response.write(true, ByteBuffer.wrap(missingParamsBytes), callback);
                    return true;
                }

                try {
                    UUID playerUUID = UUID.fromString(state);
                    plugin.handleOAuthCallback(code, playerUUID);
                    response.setStatus(200);
                    response.getHeaders().put("Content-Type", "text/plain");
                    byte[] successBytes = "Success. Please close this window and return to the game.".getBytes();
                    response.write(true, ByteBuffer.wrap(successBytes), callback);
                } catch (IllegalArgumentException e) {
                    response.setStatus(400);
                    response.getHeaders().put("Content-Type", "text/plain");
                    byte[] invalidUuidBytes = "Invalid UUID.".getBytes();
                    response.write(true, ByteBuffer.wrap(invalidUuidBytes), callback);
                }

                callback.succeeded();
                return true;
            } catch (Exception e) {
                callback.failed(e);
                return true;
            }
        }
    }

    public void stop() {
        if (server != null) {
            try {
                server.stop();
                logger.info("OAuth Webserver stopped.");
            } catch (Exception e) {
                logger.severe("Error stopping Jetty server: " + e.getMessage());
            }
        }
    }
}
