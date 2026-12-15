/*
 *  Licensed to the Apache Software Foundation (ASF) under one or more
 *  contributor license agreements.  See the NOTICE file distributed with
 *  this work for additional information regarding copyright ownership.
 *  The ASF licenses this file to You under the Apache License, Version 2.0
 *  (the "License"); you may not use this file except in compliance with
 *  the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package org.apache.tomcat.util.net.openssl;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

import org.junit.Assert;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.junit.runners.Parameterized.Parameter;

import org.apache.catalina.Context;
import org.apache.catalina.LifecycleException;
import org.apache.catalina.LifecycleState;
import org.apache.catalina.connector.Connector;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.util.buf.ByteChunk;
import org.apache.tomcat.util.net.SSLHostConfig;
import org.apache.tomcat.util.net.SSLHostConfigCertificate;
import org.apache.tomcat.util.net.SSLHostConfigCertificate.Type;
import org.apache.tomcat.util.net.TesterSupport;

/**
 * Checks that the certificate revocation list (CRL) configuration is applied
 * by the OpenSSL based TLS implementations, whether the server certificate is
 * provided as PEM files or via a key store, and that a CRL that cannot be
 * loaded is reported rather than ignored. If the CRL is ignored, the connector
 * starts without the expected revocation checks and revoked client
 * certificates are accepted.
 * <p>
 * Client certificates are verified by OpenSSL (CA certificate file rather than
 * a Java trust store) so that the CRL configuration under test is the one used
 * for the verification.
 */
@RunWith(Parameterized.class)
public class TestOpenSSLCertificateRevocation extends TomcatBaseTest {

    private static final String FFM_IMPLEMENTATION = "org.apache.tomcat.util.net.openssl.panama.OpenSSLImplementation";

    /*
     * A well formed PEM block that does not contain a valid CRL.
     */
    private static final String INVALID_CRL =
            "-----BEGIN X509 CRL-----\n" + "bm90LWEtdmFsaWQtQ1JM\n" + "-----END X509 CRL-----\n";

    @Parameterized.Parameters(name = "{0}, key store {2}")
    public static Collection<Object[]> parameters() {
        List<Object[]> parameterSets = new ArrayList<>();
        for (Boolean useKeyStore : booleans) {
            parameterSets.add(new Object[] {
                    "OpenSSL", "org.apache.tomcat.util.net.openssl.OpenSSLImplementation", useKeyStore });
            parameterSets.add(new Object[] {
                    "OpenSSL-FFM", FFM_IMPLEMENTATION, useKeyStore });
        }
        return parameterSets;
    }

    @Parameter(0)
    public String connectorName;

    @Parameter(1)
    public String sslImplementationName;

    @Parameter(2)
    public boolean useKeyStore;


    @Override
    public void setUp() throws Exception {
        super.setUp();

        Tomcat tomcat = getTomcatInstance();
        TesterSupport.configureSSLImplementation(tomcat, sslImplementationName, true);

        Connector connector = tomcat.getConnector();
        connector.setSecure(true);
        Assert.assertTrue(connector.setProperty("SSLEnabled", "true"));

        SSLHostConfig sslHostConfig = new SSLHostConfig();
        SSLHostConfigCertificate certificate = new SSLHostConfigCertificate(sslHostConfig, Type.UNDEFINED);
        sslHostConfig.addCertificate(certificate);
        connector.addSslHostConfig(sslHostConfig);

        sslHostConfig.setSslProtocol("tls");
        if (useKeyStore) {
            certificate.setCertificateKeystoreFile(new File(TesterSupport.LOCALHOST_RSA_JKS).getAbsolutePath());
        } else {
            certificate.setCertificateFile(new File(TesterSupport.LOCALHOST_RSA_CERT_PEM).getAbsolutePath());
            certificate.setCertificateKeyFile(new File(TesterSupport.LOCALHOST_RSA_KEY_PEM).getAbsolutePath());
        }
        // Client certificates are verified by OpenSSL
        sslHostConfig.setCaCertificateFile(new File(TesterSupport.CA_CERT_PEM).getAbsolutePath());
        sslHostConfig.setCertificateVerification("required");

        if (FFM_IMPLEMENTATION.equals(sslImplementationName)) {
            /*
             * The test client certificate does not provide an OCSP responder
             * so an OCSP check is not possible. OCSP soft-fail is not
             * supported so the OCSP check has to be disabled for the client
             * certificate to be accepted.
             */
            OpenSSLConf conf = new OpenSSLConf();
            OpenSSLConfCmd cmd = new OpenSSLConfCmd();
            cmd.setName("NO_OCSP_CHECK");
            cmd.setValue("true");
            conf.addCmd(cmd);
            sslHostConfig.setOpenSslConf(conf);
        }

        Context ctx = getProgrammaticRootContext();
        Tomcat.addServlet(ctx, "simple", new TesterSupport.SimpleServlet());
        ctx.addServletMappingDecoded("/", "simple");

        TesterSupport.configureClientSsl();
    }


    @Test
    public void testNoCrl() throws Exception {
        // Control: no CRL configured so CRL checking is not enabled
        getTomcatInstance().start();

        ByteChunk res = getUrl("https://localhost:" + getPort() + "/");
        Assert.assertEquals("OK", res.toString());
    }


    @Test
    public void testEmptyCrlPath() throws Exception {
        /*
         * CRL checking is enabled but there is no CRL for the issuer of the
         * client certificate. The revocation status of the client certificate
         * cannot be determined so the client certificate must be rejected. If
         * the CRL configuration is ignored, the client certificate is accepted.
         */
        File crlPath = new File(getTemporaryDirectory(), "crl-empty");
        Assert.assertTrue(crlPath.mkdirs());
        addDeleteOnTearDown(crlPath);
        getSslHostConfig().setCertificateRevocationListPath(crlPath.getAbsolutePath());

        getTomcatInstance().start();

        try {
            ByteChunk res = getUrl("https://localhost:" + getPort() + "/");
            Assert.fail("Client certificate accepted without CRL check, response [" + res + "]");
        } catch (IOException expected) {
            // Handshake failure
        }
    }


    @Test
    public void testInvalidCrlFile() throws Exception {
        File invalidCrl = File.createTempFile("invalid-crl-", ".pem", getTemporaryDirectory());
        addDeleteOnTearDown(invalidCrl);
        Files.write(invalidCrl.toPath(), INVALID_CRL.getBytes(StandardCharsets.US_ASCII));
        getSslHostConfig().setCertificateRevocationListFile(invalidCrl.getAbsolutePath());

        doTestConnectorFailure();
    }


    @Test
    public void testMissingCrlFile() throws Exception {
        File missingCrl = new File(getTemporaryDirectory(), "missing-crl.pem");
        Assert.assertFalse(missingCrl.exists());
        getSslHostConfig().setCertificateRevocationListFile(missingCrl.getAbsolutePath());

        doTestConnectorFailure();
    }


    private void doTestConnectorFailure() throws Exception {
        Tomcat tomcat = getTomcatInstance();
        try {
            tomcat.start();
        } catch (LifecycleException e) {
            // May be thrown depending on how the failure is reported
        }
        Assert.assertEquals("Connector started with a CRL that could not be loaded",
                LifecycleState.FAILED, tomcat.getConnector().getState());
    }


    private SSLHostConfig getSslHostConfig() {
        SSLHostConfig[] sslHostConfigs = getTomcatInstance().getConnector().findSslHostConfigs();
        Assert.assertEquals(1, sslHostConfigs.length);
        return sslHostConfigs[0];
    }
}
