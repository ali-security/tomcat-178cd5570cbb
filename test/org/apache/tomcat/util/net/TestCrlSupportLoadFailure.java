/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.tomcat.util.net;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collection;
import java.util.List;

import org.junit.Assert;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.junit.runners.Parameterized.Parameter;
import org.junit.runners.Parameterized.Parameters;

import org.apache.catalina.LifecycleException;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.util.buf.ByteChunk;

/**
 * Tests that the OpenSSL FFM implementation reports, rather than logs and ignores, a CRL that cannot be loaded. If the
 * failure is only logged the connector starts with CRL checking requested but no CRL loaded and revoked client
 * certificates are accepted.
 */
@RunWith(Parameterized.class)
public class TestCrlSupportLoadFailure extends TomcatBaseTest {

    private static final String FFM_IMPLEMENTATION = "org.apache.tomcat.util.net.openssl.panama.OpenSSLImplementation";

    @Parameters(name = "{0} with OpenSSL trust {1}")
    public static Collection<Object[]> parameters() {
        List<Object[]> parameterSets = new ArrayList<>();
        parameterSets.add(new Object[] { "OpenSSL-FFM", Boolean.TRUE });
        parameterSets.add(new Object[] { "OpenSSL-FFM", Boolean.FALSE });
        return parameterSets;
    }

    @Parameter(0)
    public String connectorName;

    @Parameter(1)
    public boolean useOpenSSLTrust;


    @Override
    public void setUp() throws Exception {
        super.setUp();
        Tomcat tomcat = getTomcatInstance();
        // Skips the test if the FFM implementation is not available
        TesterSupport.configureSSLImplementation(tomcat, FFM_IMPLEMENTATION, true);
        TesterSupport.configureClientCertContext(tomcat, useOpenSSLTrust, TesterSupport.CLIENT_JKS);
    }


    /*
     * Control case. A valid PEM CRL must still be accepted.
     */
    @Test
    public void testValidPemCrlFileIsAccepted() throws Exception {
        Tomcat tomcat = getTomcatInstance();
        tomcat.getConnector().findSslHostConfigs()[0].setCertificateRevocationListFile(
                new File(TesterSupport.EMPTY_CRL).getAbsolutePath());

        TesterSupport.configureClientSsl();

        tomcat.start();

        ByteChunk res = getUrl("https://localhost:" + getPort() + "/unprotected");
        Assert.assertEquals("OK", res.toString());
    }


    /*
     * A DER encoded CRL exists (so the path checks pass) but cannot be loaded by the PEM loader used by OpenSSL. The
     * failure must prevent the connector from starting.
     */
    @Test
    public void testUnloadableCrlFileIsNotIgnored() throws Exception {
        File derCrl = File.createTempFile("crl-", ".der", getTemporaryDirectory());
        addDeleteOnTearDown(derCrl);
        Files.write(derCrl.toPath(), toDer(new File(TesterSupport.EMPTY_CRL)));

        Tomcat tomcat = getTomcatInstance();
        tomcat.getConnector().findSslHostConfigs()[0].setCertificateRevocationListFile(derCrl.getAbsolutePath());

        assertStartFails(tomcat);
    }


    /*
     * An empty CRL path is not a valid directory so OpenSSL fails to add it. The failure must prevent the connector
     * from starting.
     */
    @Test
    public void testUnloadableCrlPathIsNotIgnored() throws Exception {
        Tomcat tomcat = getTomcatInstance();
        tomcat.getConnector().findSslHostConfigs()[0].setCertificateRevocationListPath("");

        assertStartFails(tomcat);
    }


    private static void assertStartFails(Tomcat tomcat) {
        try {
            tomcat.start();
        } catch (LifecycleException e) {
            // Expected. The CRL could not be loaded and the failure was reported.
            return;
        }
        Assert.fail("Connector started with a CRL that could not be loaded");
    }


    private static byte[] toDer(File pemFile) throws Exception {
        String pem = new String(Files.readAllBytes(pemFile.toPath()), StandardCharsets.US_ASCII);
        StringBuilder base64 = new StringBuilder();
        for (String line : pem.split("\\r?\\n")) {
            if (!line.startsWith("-----")) {
                base64.append(line.trim());
            }
        }
        return Base64.getDecoder().decode(base64.toString());
    }
}
