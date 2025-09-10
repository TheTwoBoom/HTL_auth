package xyz.thetwoboom.htl_auth;

import java.io.File;
import java.io.FileWriter;
import java.io.FileReader;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.KeyPair;
import java.util.List;
import java.util.logging.Logger;

import org.shredzone.acme4j.*;
import org.shredzone.acme4j.challenge.Challenge;
import org.shredzone.acme4j.challenge.Dns01Challenge;
import org.shredzone.acme4j.util.KeyPairUtils;
import org.shredzone.acme4j.util.CSRBuilder;

import com.google.gson.*;

public class CertificateManager {
    private final Logger logger;
    private final String cloudflareApiToken;
    private final String cloudflareZoneId;
    private final String acmeDomain;
    private final String acmeContactEmail;
    private final File acmeAccountKeyFile;
    private final File acmeDomainKeyFile;
    private final File acmeCertFile;
    private final File acmeChainFile;
    private final File acmeFullchainFile;

    public CertificateManager(Logger logger, String cloudflareApiToken, String cloudflareZoneId, String acmeDomain, String acmeContactEmail,
                              File acmeAccountKeyFile, File acmeDomainKeyFile, File acmeCertFile, File acmeChainFile, File acmeFullchainFile) {
        this.logger = logger;
        this.cloudflareApiToken = cloudflareApiToken;
        this.cloudflareZoneId = cloudflareZoneId;
        this.acmeDomain = acmeDomain;
        this.acmeContactEmail = acmeContactEmail;
        this.acmeAccountKeyFile = acmeAccountKeyFile;
        this.acmeDomainKeyFile = acmeDomainKeyFile;
        this.acmeCertFile = acmeCertFile;
        this.acmeChainFile = acmeChainFile;
        this.acmeFullchainFile = acmeFullchainFile;
    }

    public void ensureCertificate() {
        if (acmeCertFile.exists() && acmeFullchainFile.exists() && acmeDomainKeyFile.exists()) {
            logger.info("HTTPS-Zertifikat bereits vorhanden.");
            return;
        }
        logger.info("Starte Zertifikatsgenerierung...");
        issueCertificateWithAcmeDns01();
    }

    public void issueCertificateWithAcmeDns01() {
        try {
            KeyPair accountKey;
            if (acmeAccountKeyFile.exists()) {
                try (FileReader fr = new FileReader(acmeAccountKeyFile)) {
                    accountKey = KeyPairUtils.readKeyPair(fr);
                }
            } else {
                accountKey = KeyPairUtils.createKeyPair(2048);
                try (FileWriter fw = new FileWriter(acmeAccountKeyFile)) {
                    KeyPairUtils.writeKeyPair(accountKey, fw);
                }
            }

            Session session = new Session("acme://letsencrypt.org");
            Account account = new AccountBuilder()
                    .addContact("mailto:" + acmeContactEmail)
                    .agreeToTermsOfService()
                    .useKeyPair(accountKey)
                    .create(session);

            Order order = account.newOrder().domains(acmeDomain).create();
            Authorization auth = order.getAuthorizations().get(0);

            Dns01Challenge dnsChallenge = auth.findChallenge(Dns01Challenge.class).orElse(null);
            if (dnsChallenge == null) {
                logger.severe("No DNS-01 challenge found");
                return;
            }

            String recordName = "_acme-challenge." + acmeDomain;
            String recordValue = dnsChallenge.getDigest();

            upsertDnsTxtRecord(recordName, recordValue);
            logger.info("Waiting for DNS propagation...");
            Thread.sleep(60_000);

            dnsChallenge.trigger();

            // Warten auf Autorisierung
            int attempts = 0;
            while (auth.getStatus() != Status.VALID && attempts < 30) {
                Thread.sleep(3000);
                auth.fetch();
                logger.info("Authorization status: " + auth.getStatus());
                if (auth.getStatus() == Status.INVALID) {
                    logger.severe("DNS challenge failed");
                    return;
                }
                attempts++;
            }

            if (auth.getStatus() != Status.VALID) {
                logger.severe("Authorization timed out");
                return;
            }

            KeyPair domainKey;
            if (acmeDomainKeyFile.exists()) {
                try (FileReader fr = new FileReader(acmeDomainKeyFile)) {
                    domainKey = KeyPairUtils.readKeyPair(fr);
                }
            } else {
                domainKey = KeyPairUtils.createKeyPair(2048);
                try (FileWriter fw = new FileWriter(acmeDomainKeyFile)) {
                    KeyPairUtils.writeKeyPair(domainKey, fw);
                }
            }

            CSRBuilder csrb = new CSRBuilder();
            csrb.addDomain(acmeDomain);
            csrb.sign(domainKey);
            order.execute(csrb.getEncoded());

            // Warten auf Zertifikat
            attempts = 0;
            while (order.getStatus() != Status.VALID && attempts < 30) {
                Thread.sleep(3000);
                order.fetch();
                logger.info("Order status: " + order.getStatus());
                if (order.getStatus() == Status.INVALID) {
                    logger.severe("Order failed");
                    return;
                }
                attempts++;
            }

            if (order.getStatus() != Status.VALID) {
                logger.severe("Order timed out");
                return;
            }

            Certificate certificate = order.getCertificate();
            if (certificate == null) {
                logger.severe("Certificate is null");
                return;
            }

            List<java.security.cert.X509Certificate> certChain = certificate.getCertificateChain();

            // Zertifikat schreiben
            try (FileWriter fw = new FileWriter(acmeCertFile)) {
                writeCertificatePem(certChain.get(0), fw);
            }

            // Chain schreiben (ohne erstes Zertifikat)
            try (FileWriter fw = new FileWriter(acmeChainFile)) {
                for (int i = 1; i < certChain.size(); i++) {
                    writeCertificatePem(certChain.get(i), fw);
                }
            }

            // Fullchain schreiben (alle Zertifikate)
            try (FileWriter fw = new FileWriter(acmeFullchainFile)) {
                for (java.security.cert.X509Certificate c : certChain) {
                    writeCertificatePem(c, fw);
                }
            }

            logger.info("Certificate successfully issued for " + acmeDomain);
        } catch (Exception ex) {
            logger.severe("ACME/Cloudflare error: " + ex.getMessage());
            ex.printStackTrace();
        }
    }

    private void writeCertificatePem(java.security.cert.X509Certificate cert, FileWriter writer) throws Exception {
        String encoded = java.util.Base64.getEncoder().encodeToString(cert.getEncoded());
        writer.write("-----BEGIN CERTIFICATE-----\n");
        // Zeilenumbruch alle 64 Zeichen
        for (int i = 0; i < encoded.length(); i += 64) {
            int end = Math.min(i + 64, encoded.length());
            writer.write(encoded.substring(i, end) + "\n");
        }
        writer.write("-----END CERTIFICATE-----\n");
    }

    private void upsertDnsTxtRecord(String name, String value) throws Exception {
        HttpClient client = HttpClient.newHttpClient();

        // DNS Record suchen
        HttpRequest getRequest = HttpRequest.newBuilder()
                .uri(URI.create("https://api.cloudflare.com/client/v4/zones/" + cloudflareZoneId + "/dns_records?type=TXT&name=" + name))
                .header("Authorization", "Bearer " + cloudflareApiToken)
                .header("Content-Type", "application/json")
                .GET()
                .build();

        HttpResponse<String> getResponse = client.send(getRequest, HttpResponse.BodyHandlers.ofString());
        if (getResponse.statusCode() != 200) {
            throw new RuntimeException("Cloudflare API error: " + getResponse.statusCode() + " " + getResponse.body());
        }

        JsonObject body = JsonParser.parseString(getResponse.body()).getAsJsonObject();
        JsonArray result = body.getAsJsonArray("result");

        JsonObject payload = new JsonObject();
        payload.addProperty("type", "TXT");
        payload.addProperty("name", name);
        payload.addProperty("content", value);
        payload.addProperty("ttl", 120);

        if (!result.isEmpty()) {
            // Record existiert, aktualisieren
            String recordId = result.get(0).getAsJsonObject().get("id").getAsString();
            HttpRequest updateRequest = HttpRequest.newBuilder()
                    .uri(URI.create("https://api.cloudflare.com/client/v4/zones/" + cloudflareZoneId + "/dns_records/" + recordId))
                    .header("Authorization", "Bearer " + cloudflareApiToken)
                    .header("Content-Type", "application/json")
                    .PUT(HttpRequest.BodyPublishers.ofString(payload.toString()))
                    .build();

            HttpResponse<String> updateResponse = client.send(updateRequest, HttpResponse.BodyHandlers.ofString());
            if (updateResponse.statusCode() != 200) {
                throw new RuntimeException("Cloudflare API update error: " + updateResponse.statusCode() + " " + updateResponse.body());
            }
        } else {
            // Record existiert nicht, erstellen
            HttpRequest createRequest = HttpRequest.newBuilder()
                    .uri(URI.create("https://api.cloudflare.com/client/v4/zones/" + cloudflareZoneId + "/dns_records"))
                    .header("Authorization", "Bearer " + cloudflareApiToken)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(payload.toString()))
                    .build();

            HttpResponse<String> createResponse = client.send(createRequest, HttpResponse.BodyHandlers.ofString());
            if (createResponse.statusCode() != 200) {
                throw new RuntimeException("Cloudflare API create error: " + createResponse.statusCode() + " " + createResponse.body());
            }
        }
    }
}
