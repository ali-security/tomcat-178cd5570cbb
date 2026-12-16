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
package org.apache.tomcat.util.net.openssl.panama;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.invoke.MethodHandle;
import java.lang.reflect.Array;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.net.InetSocketAddress;
import java.net.URL;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import org.junit.After;
import org.junit.AfterClass;
import org.junit.Assert;
import org.junit.Assume;
import org.junit.BeforeClass;
import org.junit.Test;

import org.apache.catalina.core.OpenSSLLifecycleListener;
import org.apache.tomcat.util.compat.JreCompat;

/**
 * Checks the OCSP processing performed by the OpenSSL FFM engine when OpenSSL
 * is used to verify client certificates.
 * <p>
 * An OCSP response must only be accepted if it is signed by a trusted
 * responder, matches the nonce sent in the request, contains a status for the
 * certificate being checked and is fresh. The OCSP request must also be
 * subject to a timeout. Without this, an attacker able to tamper with, or
 * replay, OCSP responses could have a revoked client certificate accepted.
 * <p>
 * A test PKI and the OCSP responses are created with OpenSSL. The client
 * certificate includes an AIA extension that points to an OCSP responder
 * provided by this test. Certificates are verified with X509_verify_cert()
 * using the verification callback of the FFM engine.
 * <p>
 * The test sources are compiled for a Java version that does not include the
 * FFM API so all access to the FFM API and to the FFM based classes is via
 * reflection.
 */
public class TestOpenSSLEngineOcsp {

    // Constants from OpenSSL's x509_vfy.h and ocsp.h
    private static final int X509_V_OK = 0;
    private static final int X509_V_ERR_UNABLE_TO_GET_CRL = 3;
    private static final int X509_V_ERR_APPLICATION_VERIFICATION = 50;
    private static final int X509_V_ERR_OCSP_RESP_INVALID = 96;
    private static final int X509_V_ERR_OCSP_SIGNATURE_FAILURE = 97;
    private static final int X509_V_ERR_OCSP_NOT_YET_VALID = 98;
    private static final int X509_V_ERR_OCSP_HAS_EXPIRED = 99;
    private static final int V_OCSP_CERTSTATUS_GOOD = 0;
    private static final int V_OCSP_CERTSTATUS_REVOKED = 1;
    private static final int V_OCSP_CERTSTATUS_UNKNOWN = 2;
    private static final int OCSP_RESPONSE_STATUS_SUCCESSFUL = 0;
    private static final int OCSP_RESPONSE_STATUS_MALFORMEDREQUEST = 1;
    private static final int OCSP_RESPONSE_STATUS_INTERNALERROR = 2;
    private static final int OCSP_RESPONSE_STATUS_TRYLATER = 3;
    private static final int OCSP_RESPONSE_STATUS_SIGREQUIRED = 5;
    private static final int OCSP_RESPONSE_STATUS_UNAUTHORIZED = 6;
    // Same as OpenSSLEngine
    private static final int OCSP_MAX_RESPONSE_SIZE = 64 * 1024;
    private static final int MBSTRING_ASC = 0x1001;

    private static final int DEFAULT_OCSP_TIMEOUT = 15000;
    private static final int SHORT_OCSP_TIMEOUT = 1000;
    private static final long SLOW_RESPONDER_DELAY = 6000;

    private static final long ONE_DAY = 24 * 60 * 60;

    private static final String OPENSSL_H = "org.apache.tomcat.util.openssl.openssl_h";
    private static final String ENGINE = "org.apache.tomcat.util.net.openssl.panama.OpenSSLEngine";
    private static final String VERIFY_CALLBACK_UPCALL = "org.apache.tomcat.util.openssl.SSL_CTX_set_verify$callback";

    private static final String HOST = "127.0.0.1";
    private static final String OCSP_PATH = "/ocsp";

    private static Class<?> memorySegmentClass;
    private static Class<?> arenaClass;
    private static Class<?> opensslH;
    private static Object nullSegment;
    private static Object addressLayout;
    private static Object byteLayout;
    private static Object classArena;

    // Functions not exposed by openssl_h
    private static MethodHandle x509StoreCtxNew;
    private static MethodHandle x509StoreCtxFree;
    private static MethodHandle x509StoreCtxInit;
    private static MethodHandle x509StoreCtxSetExData;
    private static MethodHandle x509StoreCtxSetVerifyCb;
    private static MethodHandle x509VerifyCert;
    private static MethodHandle x509New;
    private static MethodHandle x509SetVersion;
    private static MethodHandle x509GetSerialNumber;
    private static MethodHandle asn1IntegerSet;
    private static MethodHandle x509GetmNotBefore;
    private static MethodHandle x509GetmNotAfter;
    private static MethodHandle x509GmtimeAdj;
    private static MethodHandle x509SetPubkey;
    private static MethodHandle x509GetSubjectName;
    private static MethodHandle x509NameAddEntryByTxt;
    private static MethodHandle x509SetIssuerName;
    private static MethodHandle x509V3ExtNconfNid;
    private static MethodHandle x509AddExt;
    private static MethodHandle x509ExtensionFree;
    private static MethodHandle x509Sign;
    private static MethodHandle evpSha256;
    private static MethodHandle d2iAutoPrivateKey;
    private static MethodHandle x509StoreNew;
    private static MethodHandle x509StoreAddCert;
    private static MethodHandle x509StoreFree;
    private static MethodHandle asn1TimeFree;
    private static MethodHandle d2iOcspRequest;
    private static MethodHandle ocspBasicRespNew;
    private static MethodHandle ocspBasicAdd1Status;
    private static MethodHandle ocspCopyNonce;
    private static MethodHandle ocspBasicAdd1Nonce;
    private static MethodHandle ocspBasicSign;
    private static MethodHandle ocspResponseCreate;
    private static MethodHandle i2dOcspResponse;

    // Test PKI with keys available so OCSP responses can be signed
    private static Object caCert;
    private static Object caKey;
    private static Object leafCert;
    private static Object leafKey;
    private static Object rogueCaCert;
    private static Object rogueCaKey;
    private static Object trustStore;
    // Client certificate without an AIA extension
    private static Object noAiaLeafCert;
    private static Object noAiaLeafKey;

    // Verification callback of the FFM engine as a native function pointer
    private static Object verifyCallback;

    private static ExecutorService ocspResponderExecutor;
    private static HttpServer ocspResponder;

    // The response the OCSP responder will return
    private static volatile ResponseMode responseMode = ResponseMode.GOOD;

    // The verification error after the last call to verifyChain()
    private int lastVerifyError;

    private Object sslCtx;
    private Object engineState;
    private Object x509ctx;


    @BeforeClass
    public static void setUp() throws Throwable {
        Assume.assumeTrue("FFM requires Java 22 or later", JreCompat.isJre22Available());
        @SuppressWarnings("unused")
        OpenSSLLifecycleListener listener = new OpenSSLLifecycleListener();
        Assume.assumeTrue("OpenSSL is not available", OpenSSLLifecycleListener.isAvailable());
        Assume.assumeFalse("OCSP is not supported with BoringSSL and LibreSSL before 3.5",
                Class.forName("org.apache.tomcat.util.openssl.openssl_h_Compatibility").getField("BORINGSSL")
                        .getBoolean(null) ||
                        ((Boolean) Class.forName("org.apache.tomcat.util.openssl.openssl_h_Compatibility")
                                .getMethod("isLibreSSLPre35").invoke(null)).booleanValue());

        memorySegmentClass = Class.forName("java.lang.foreign.MemorySegment");
        arenaClass = Class.forName("java.lang.foreign.Arena");
        opensslH = Class.forName(OPENSSL_H);
        nullSegment = memorySegmentClass.getField("NULL").get(null);
        Class<?> valueLayoutClass = Class.forName("java.lang.foreign.ValueLayout");
        addressLayout = valueLayoutClass.getField("ADDRESS").get(null);
        byteLayout = valueLayoutClass.getField("JAVA_BYTE").get(null);
        Object intLayout = valueLayoutClass.getField("JAVA_INT").get(null);
        Object longLayout = opensslH.getField("C_LONG").get(null);
        classArena = arenaClass.getMethod("ofAuto").invoke(null);

        x509StoreCtxNew = downcall("X509_STORE_CTX_new", addressLayout);
        x509StoreCtxFree = downcall("X509_STORE_CTX_free", null, addressLayout);
        x509StoreCtxInit = downcall("X509_STORE_CTX_init", intLayout,
                addressLayout, addressLayout, addressLayout, addressLayout);
        x509StoreCtxSetExData = downcall("X509_STORE_CTX_set_ex_data", intLayout,
                addressLayout, intLayout, addressLayout);
        x509StoreCtxSetVerifyCb = downcall("X509_STORE_CTX_set_verify_cb", null, addressLayout, addressLayout);
        x509VerifyCert = downcall("X509_verify_cert", intLayout, addressLayout);
        x509New = downcall("X509_new", addressLayout);
        x509SetVersion = downcall("X509_set_version", intLayout, addressLayout, longLayout);
        x509GetSerialNumber = downcall("X509_get_serialNumber", addressLayout, addressLayout);
        asn1IntegerSet = downcall("ASN1_INTEGER_set", intLayout, addressLayout, longLayout);
        x509GetmNotBefore = downcall("X509_getm_notBefore", addressLayout, addressLayout);
        x509GetmNotAfter = downcall("X509_getm_notAfter", addressLayout, addressLayout);
        x509GmtimeAdj = downcall("X509_gmtime_adj", addressLayout, addressLayout, longLayout);
        x509SetPubkey = downcall("X509_set_pubkey", intLayout, addressLayout, addressLayout);
        x509GetSubjectName = downcall("X509_get_subject_name", addressLayout, addressLayout);
        x509NameAddEntryByTxt = downcall("X509_NAME_add_entry_by_txt", intLayout, addressLayout,
                addressLayout, intLayout, addressLayout, intLayout, intLayout, intLayout);
        x509SetIssuerName = downcall("X509_set_issuer_name", intLayout, addressLayout, addressLayout);
        x509V3ExtNconfNid = downcall("X509V3_EXT_nconf_nid", addressLayout, addressLayout, addressLayout,
                intLayout, addressLayout);
        x509AddExt = downcall("X509_add_ext", intLayout, addressLayout, addressLayout, intLayout);
        x509ExtensionFree = downcall("X509_EXTENSION_free", null, addressLayout);
        x509Sign = downcall("X509_sign", intLayout, addressLayout, addressLayout, addressLayout);
        evpSha256 = downcall("EVP_sha256", addressLayout);
        d2iAutoPrivateKey = downcall("d2i_AutoPrivateKey", addressLayout,
                addressLayout, addressLayout, longLayout);
        x509StoreNew = downcall("X509_STORE_new", addressLayout);
        x509StoreAddCert = downcall("X509_STORE_add_cert", intLayout, addressLayout, addressLayout);
        x509StoreFree = downcall("X509_STORE_free", null, addressLayout);
        asn1TimeFree = downcall("ASN1_TIME_free", null, addressLayout);
        d2iOcspRequest = downcall("d2i_OCSP_REQUEST", addressLayout,
                addressLayout, addressLayout, longLayout);
        ocspBasicRespNew = downcall("OCSP_BASICRESP_new", addressLayout);
        ocspBasicAdd1Status = downcall("OCSP_basic_add1_status", addressLayout, addressLayout,
                addressLayout, intLayout, intLayout, addressLayout, addressLayout, addressLayout);
        ocspCopyNonce = downcall("OCSP_copy_nonce", intLayout, addressLayout, addressLayout);
        ocspBasicAdd1Nonce = downcall("OCSP_basic_add1_nonce", intLayout,
                addressLayout, addressLayout, intLayout);
        ocspBasicSign = downcall("OCSP_basic_sign", intLayout, addressLayout,
                addressLayout, addressLayout, addressLayout, addressLayout, longLayout);
        ocspResponseCreate = downcall("OCSP_response_create", addressLayout, intLayout, addressLayout);
        i2dOcspResponse = downcall("i2d_OCSP_RESPONSE", intLayout, addressLayout, addressLayout);

        // The verification callback used by the FFM engine
        Class<?> verifyCallbackClass = Class.forName(ENGINE + "$VerifyCallback");
        Constructor<?> verifyCallbackConstructor = verifyCallbackClass.getDeclaredConstructor();
        verifyCallbackConstructor.setAccessible(true);
        verifyCallback = Class.forName(VERIFY_CALLBACK_UPCALL)
                .getMethod("allocate", Class.forName(VERIFY_CALLBACK_UPCALL + "$Function"), arenaClass)
                .invoke(null, verifyCallbackConstructor.newInstance(), classArena);

        // OCSP responder
        ocspResponderExecutor = Executors.newCachedThreadPool();
        ocspResponder = HttpServer.create(new InetSocketAddress(HOST, 0), 0);
        ocspResponder.setExecutor(ocspResponderExecutor);
        ocspResponder.createContext("/", exchange -> handleOcspRequest(exchange, responseMode));
        ocspResponder.start();

        // Test PKI: a trusted CA, a client certificate it issued and an untrusted (rogue) CA
        Object[] ca = createCertificate("Tomcat OCSP Test CA", 1, null, null, null);
        caCert = ca[0];
        caKey = ca[1];
        Object[] leaf = createCertificate("Tomcat OCSP Test Client", 2, caCert, caKey,
                "OCSP;URI:" + responderUrl(OCSP_PATH));
        leafCert = leaf[0];
        leafKey = leaf[1];
        Object[] noAiaLeaf = createCertificate("Tomcat OCSP Test Client No AIA", 3, caCert, caKey, null);
        noAiaLeafCert = noAiaLeaf[0];
        noAiaLeafKey = noAiaLeaf[1];
        // Same subject as the trusted CA but with a different key
        Object[] rogueCa = createCertificate("Tomcat OCSP Test CA", 1, null, null, null);
        rogueCaCert = rogueCa[0];
        rogueCaKey = rogueCa[1];
        trustStore = x509StoreNew.invokeWithArguments();
        Assert.assertNotEquals(nullSegment, trustStore);
        Assert.assertEquals(Integer.valueOf(1), x509StoreAddCert.invokeWithArguments(trustStore, caCert));
    }


    @AfterClass
    public static void tearDown() throws Throwable {
        if (ocspResponder != null) {
            ocspResponder.stop(0);
            ocspResponder = null;
        }
        if (ocspResponderExecutor != null) {
            ocspResponderExecutor.shutdownNow();
            ocspResponderExecutor = null;
        }
        if (trustStore != null) {
            x509StoreFree.invokeWithArguments(trustStore);
            trustStore = null;
        }
        for (Object x509 : new Object[] { caCert, leafCert, rogueCaCert, noAiaLeafCert }) {
            if (x509 != null) {
                call("X509_free", x509);
            }
        }
        caCert = null;
        leafCert = null;
        rogueCaCert = null;
        noAiaLeafCert = null;
        for (Object key : new Object[] { caKey, leafKey, rogueCaKey, noAiaLeafKey }) {
            if (key != null) {
                call("EVP_PKEY_free", key);
            }
        }
        caKey = null;
        leafKey = null;
        rogueCaKey = null;
        noAiaLeafKey = null;
        responseMode = ResponseMode.GOOD;
    }


    @After
    public void releaseVerificationContext() throws Throwable {
        if (x509ctx != null) {
            x509StoreCtxFree.invokeWithArguments(x509ctx);
            x509ctx = null;
        }
        if (engineState != null) {
            // Frees the SSL and the BIO
            ((Runnable) engineState).run();
            engineState = null;
        }
        if (sslCtx != null) {
            call("SSL_CTX_free", sslCtx);
            sslCtx = null;
        }
    }


    @Test
    public void testResponseGood() throws Throwable {
        // Control: a fresh response signed by the CA that issued the certificate is accepted
        responseMode = ResponseMode.GOOD;

        createVerificationContext(leafCert, DEFAULT_OCSP_TIMEOUT);
        Assert.assertEquals(V_OCSP_CERTSTATUS_GOOD, processOCSPRequest(responderUrl(OCSP_PATH)));
        Assert.assertEquals(X509_V_OK, getError());
        releaseVerificationContext();

        Assert.assertTrue("Client certificate rejected although the OCSP response was good", verifyChain());
    }


    @Test
    public void testResponseRevoked() throws Throwable {
        // Control: a valid response that reports the certificate as revoked is rejected
        responseMode = ResponseMode.REVOKED;

        createVerificationContext(leafCert, DEFAULT_OCSP_TIMEOUT);
        Assert.assertEquals(V_OCSP_CERTSTATUS_REVOKED, processOCSPRequest(responderUrl(OCSP_PATH)));
        releaseVerificationContext();

        Assert.assertFalse("Revoked client certificate accepted", verifyChain());
    }


    @Test
    public void testResponseSignedByUntrustedResponder() throws Throwable {
        // Forged response claiming the certificate is good, signed by a CA that is not trusted
        doTestResponseRejected(ResponseMode.SIGNED_BY_ROGUE_CA, X509_V_ERR_OCSP_SIGNATURE_FAILURE);
    }


    @Test
    public void testResponseSignedByCertificateKey() throws Throwable {
        // Forged response claiming the certificate is good, signed with the key of the certificate
        // being checked. The certificate is trusted but it is not authorised to sign OCSP responses.
        doTestResponseRejected(ResponseMode.SIGNED_BY_CERTIFICATE, X509_V_ERR_OCSP_SIGNATURE_FAILURE);
    }


    @Test
    public void testResponseNonceMismatch() throws Throwable {
        // Replayed response - the nonce does not match the one sent in the request
        doTestResponseRejected(ResponseMode.NONCE_MISMATCH, X509_V_ERR_OCSP_RESP_INVALID);
    }


    @Test
    public void testResponseForOtherCertificate() throws Throwable {
        // The response does not include a status for the certificate being checked
        doTestResponseRejected(ResponseMode.OTHER_CERTIFICATE, X509_V_ERR_OCSP_RESP_INVALID);
    }


    @Test
    public void testResponseExpired() throws Throwable {
        // nextUpdate is in the past
        doTestResponseRejected(ResponseMode.EXPIRED, X509_V_ERR_OCSP_NOT_YET_VALID);
    }


    @Test
    public void testResponseNotYetValid() throws Throwable {
        // thisUpdate is in the future
        doTestResponseRejected(ResponseMode.NOT_YET_VALID, X509_V_ERR_OCSP_NOT_YET_VALID);
    }


    @Test
    public void testResponseTooOld() throws Throwable {
        // No nextUpdate and thisUpdate is older than the maximum allowed age
        doTestResponseRejected(ResponseMode.TOO_OLD, X509_V_ERR_OCSP_HAS_EXPIRED);
    }


    @Test
    public void testResponderTimeout() throws Throwable {
        responseMode = ResponseMode.SLOW;
        createVerificationContext(leafCert, SHORT_OCSP_TIMEOUT);

        long start = System.nanoTime();
        Assert.assertEquals(V_OCSP_CERTSTATUS_UNKNOWN, processOCSPRequest(responderUrl(OCSP_PATH)));
        long durationMillis = (System.nanoTime() - start) / 1000000;
        Assert.assertEquals(X509_V_ERR_UNABLE_TO_GET_CRL, getError());
        Assert.assertTrue("The OCSP request took [" + durationMillis + "] ms and did not time out",
                durationMillis < SLOW_RESPONDER_DELAY - 2000);
    }


    @Test
    public void testResponseTryLater() throws Throwable {
        // The responder is temporarily unable to provide a status. This must be reported in the same way as an
        // unavailable responder rather than leaving the verification error unset.
        responseMode = ResponseMode.TRY_LATER;

        createVerificationContext(leafCert, DEFAULT_OCSP_TIMEOUT);
        Assert.assertEquals(V_OCSP_CERTSTATUS_UNKNOWN, processOCSPRequest(responderUrl(OCSP_PATH)));
        Assert.assertEquals(X509_V_ERR_UNABLE_TO_GET_CRL, getError());
        releaseVerificationContext();

        // Soft fail: an unavailable responder does not prevent the client certificate being accepted
        Assert.assertTrue("Client certificate rejected although OCSP soft fail is used", verifyChain());
    }


    @Test
    public void testResponseCertificateStatusUnknown() throws Throwable {
        // A valid response from a trusted responder that does not know the certificate is not a good response
        doTestResponseRejected(ResponseMode.CERT_STATUS_UNKNOWN, X509_V_ERR_APPLICATION_VERIFICATION);
    }


    @Test
    public void testResponseMalformedRequest() throws Throwable {
        // The unsigned malformedRequest response status is not a responder availability issue
        doTestResponseRejected(ResponseMode.MALFORMED_REQUEST, X509_V_ERR_APPLICATION_VERIFICATION);
    }


    @Test
    public void testResponseSigRequired() throws Throwable {
        // The unsigned sigRequired response status is not a responder availability issue
        doTestResponseRejected(ResponseMode.SIG_REQUIRED, X509_V_ERR_APPLICATION_VERIFICATION);
    }


    @Test
    public void testResponseUnauthorized() throws Throwable {
        // The unsigned unauthorized response status is not a responder availability issue
        doTestResponseRejected(ResponseMode.UNAUTHORIZED, X509_V_ERR_APPLICATION_VERIFICATION);
    }


    @Test
    public void testResponseInternalError() throws Throwable {
        // The responder is unable to provide a status. This is a responder availability issue.
        doTestResponseSoftFail(ResponseMode.INTERNAL_ERROR);
    }


    @Test
    public void testResponseHttpError() throws Throwable {
        // The responder is unable to provide a status. This is a responder availability issue.
        doTestResponseSoftFail(ResponseMode.HTTP_ERROR);
    }


    @Test
    public void testResponseTooLarge() throws Throwable {
        // The response must not be read beyond the maximum size
        doTestResponseRejected(ResponseMode.TOO_LARGE, X509_V_ERR_OCSP_RESP_INVALID);
    }


    @Test
    public void testNoOcspUrl() throws Throwable {
        // No OCSP URL so the status cannot be obtained. This is a responder availability issue.
        Assert.assertTrue("Client certificate rejected although OCSP soft fail is used", verifyChain(noAiaLeafCert));
        Assert.assertEquals(X509_V_ERR_UNABLE_TO_GET_CRL, lastVerifyError);
    }


    private void doTestResponseSoftFail(ResponseMode mode) throws Throwable {
        responseMode = mode;

        createVerificationContext(leafCert, DEFAULT_OCSP_TIMEOUT);
        Assert.assertEquals(V_OCSP_CERTSTATUS_UNKNOWN, processOCSPRequest(responderUrl(OCSP_PATH)));
        Assert.assertEquals(X509_V_ERR_UNABLE_TO_GET_CRL, getError());
        releaseVerificationContext();

        // Soft fail: an unavailable responder does not prevent the client certificate being accepted
        Assert.assertTrue("Client certificate rejected although OCSP soft fail is used", verifyChain());
    }


    private void doTestResponseRejected(ResponseMode mode, int expectedError) throws Throwable {
        responseMode = mode;

        createVerificationContext(leafCert, DEFAULT_OCSP_TIMEOUT);
        Assert.assertEquals("OCSP response [" + mode + "] was accepted", V_OCSP_CERTSTATUS_UNKNOWN,
                processOCSPRequest(responderUrl(OCSP_PATH)));
        Assert.assertEquals(expectedError, getError());
        releaseVerificationContext();

        Assert.assertFalse("Client certificate accepted although the OCSP response [" + mode + "] was not valid",
                verifyChain());
    }


    /*
     * Creates a verification context for the given certificate that uses the
     * test trust store and is associated with an FFM engine state that has
     * client certificate verification enabled.
     */
    private void createVerificationContext(Object cert, int ocspTimeout) throws Throwable {
        x509ctx = x509StoreCtxNew.invokeWithArguments();
        Assert.assertNotEquals(nullSegment, x509ctx);
        Assert.assertEquals(Integer.valueOf(1),
                x509StoreCtxInit.invokeWithArguments(x509ctx, trustStore, cert, nullSegment));

        sslCtx = call("SSL_CTX_new", call("TLS_server_method"));
        Object ssl = call("SSL_new", sslCtx);
        Object networkBIO = call("BIO_new", call("BIO_s_mem"));

        Class<?> engineStateClass = Class.forName(ENGINE + "$EngineState");
        Constructor<?> constructor = engineStateClass.getDeclaredConstructor(memorySegmentClass,
                memorySegmentClass, int.class, boolean.class, int.class, int.class);
        constructor.setAccessible(true);
        engineState = constructor.newInstance(ssl, networkBIO, Integer.valueOf(10), Boolean.FALSE,
                Integer.valueOf(ocspTimeout), Integer.valueOf(0));

        // Equivalent of client certificate verification "required"
        Field certificateVerifyMode = engineStateClass.getDeclaredField("certificateVerifyMode");
        certificateVerifyMode.setAccessible(true);
        certificateVerifyMode.setInt(engineState, ((Integer) call("SSL_VERIFY_FAIL_IF_NO_PEER_CERT")).intValue());

        // Associate the verification context with the SSL instance
        Object idx = call("SSL_get_ex_data_X509_STORE_CTX_idx");
        Object rc = x509StoreCtxSetExData.invokeWithArguments(x509ctx, idx, ssl);
        Assert.assertEquals(Integer.valueOf(1), rc);
    }


    /*
     * Calls OpenSSLEngine.processOCSPRequest() for the client certificate.
     */
    private int processOCSPRequest(URL url) throws Exception {
        Class<?> engineStateClass = Class.forName(ENGINE + "$EngineState");
        Method processOCSPRequest = Class.forName(ENGINE).getDeclaredMethod("processOCSPRequest", engineStateClass,
                URL.class, memorySegmentClass, memorySegmentClass, memorySegmentClass, arenaClass);
        processOCSPRequest.setAccessible(true);
        Object localArena = arenaClass.getMethod("ofConfined").invoke(null);
        try {
            return ((Integer) processOCSPRequest.invoke(null, engineState, url, caCert, leafCert, x509ctx,
                    localArena)).intValue();
        } finally {
            ((AutoCloseable) localArena).close();
        }
    }


    /*
     * Verifies the client certificate with OpenSSL using the verification
     * callback of the FFM engine. This performs the OCSP checks in the same
     * way as for a TLS handshake that requires a client certificate.
     */
    private boolean verifyChain() throws Throwable {
        return verifyChain(leafCert);
    }


    private boolean verifyChain(Object cert) throws Throwable {
        createVerificationContext(cert, DEFAULT_OCSP_TIMEOUT);
        x509StoreCtxSetVerifyCb.invokeWithArguments(x509ctx, verifyCallback);
        int result = ((Integer) x509VerifyCert.invokeWithArguments(x509ctx)).intValue();
        lastVerifyError = getError();
        releaseVerificationContext();
        return result > 0;
    }


    private int getError() throws Exception {
        return ((Integer) call("X509_STORE_CTX_get_error", x509ctx)).intValue();
    }


    private static URL responderUrl(String path) throws IOException {
        return new URL("http://" + HOST + ":" + ocspResponder.getAddress().getPort() + path);
    }


    private static void handleOcspRequest(HttpExchange exchange, ResponseMode mode) throws IOException {
        switch (mode) {
            case SLOW:
                try {
                    Thread.sleep(SLOW_RESPONDER_DELAY);
                } catch (InterruptedException e) {
                    // Test is complete
                }
                respond(exchange, 500, new byte[0]);
                break;
            case TRY_LATER:
                respondOcspStatus(exchange, OCSP_RESPONSE_STATUS_TRYLATER);
                break;
            case MALFORMED_REQUEST:
                respondOcspStatus(exchange, OCSP_RESPONSE_STATUS_MALFORMEDREQUEST);
                break;
            case INTERNAL_ERROR:
                respondOcspStatus(exchange, OCSP_RESPONSE_STATUS_INTERNALERROR);
                break;
            case SIG_REQUIRED:
                respondOcspStatus(exchange, OCSP_RESPONSE_STATUS_SIGREQUIRED);
                break;
            case UNAUTHORIZED:
                respondOcspStatus(exchange, OCSP_RESPONSE_STATUS_UNAUTHORIZED);
                break;
            case HTTP_ERROR:
                respond(exchange, 500, new byte[0]);
                break;
            case TOO_LARGE:
                respond(exchange, 200, new byte[OCSP_MAX_RESPONSE_SIZE + 4096]);
                break;
            default:
                respondOcsp(exchange, mode);
        }
    }


    private static void respondOcsp(HttpExchange exchange, ResponseMode mode) throws IOException {
        // The request body stream is closed by respond()
        byte[] request = exchange.getRequestBody().readAllBytes();
        byte[] response;
        try {
            response = createOcspResponse(request, mode);
        } catch (Throwable t) {
            t.printStackTrace();
            respond(exchange, 500, new byte[0]);
            return;
        }
        respond(exchange, 200, response);
    }


    /*
     * Responds with an OCSP response that has the given (unsuccessful) response
     * status and therefore no response bytes.
     */
    private static void respondOcspStatus(HttpExchange exchange, int ocspResponseStatus) throws IOException {
        byte[] response;
        try {
            Object arena = arenaClass.getMethod("ofConfined").invoke(null);
            Object ocspResponse = nullSegment;
            try {
                ocspResponse = ocspResponseCreate.invokeWithArguments(Integer.valueOf(ocspResponseStatus),
                        nullSegment);
                response = toDer(arena, ocspResponse);
            } finally {
                if (!nullSegment.equals(ocspResponse)) {
                    call("OCSP_RESPONSE_free", ocspResponse);
                }
                ((AutoCloseable) arena).close();
            }
        } catch (Throwable t) {
            t.printStackTrace();
            respond(exchange, 500, new byte[0]);
            return;
        }
        respond(exchange, 200, response);
    }


    private static void respond(HttpExchange exchange, int status, byte[] body) throws IOException {
        try {
            try (InputStream is = exchange.getRequestBody()) {
                is.readAllBytes();
            }
            exchange.sendResponseHeaders(status, body.length == 0 ? -1 : body.length);
            if (body.length > 0) {
                try (OutputStream os = exchange.getResponseBody()) {
                    os.write(body);
                }
            }
        } catch (IOException ioe) {
            // The client may stop reading the response early
        } finally {
            exchange.close();
        }
    }


    /*
     * Creates a DER encoded OCSP response for the provided DER encoded OCSP
     * request.
     */
    private static byte[] createOcspResponse(byte[] request, ResponseMode mode) throws Throwable {
        Object arena = arenaClass.getMethod("ofConfined").invoke(null);
        Object ocspRequest = nullSegment;
        Object basicResponse = nullSegment;
        Object certId = nullSegment;
        Object ocspResponse = nullSegment;
        Object thisUpdate = nullSegment;
        Object nextUpdate = nullSegment;
        Object revocationTime = nullSegment;
        try {
            Object requestPointer = toPointer(arena, toSegment(arena, request));
            ocspRequest = d2iOcspRequest.invokeWithArguments(nullSegment, requestPointer,
                    Long.valueOf(request.length));
            Assert.assertNotEquals(nullSegment, ocspRequest);

            int certStatus = V_OCSP_CERTSTATUS_GOOD;
            Object statusCert = leafCert;
            Object signerCert = caCert;
            Object signerKey = caKey;
            boolean copyNonce = true;
            long thisUpdateOffset = -60;
            Long nextUpdateOffset = Long.valueOf(ONE_DAY);
            switch (mode) {
                case REVOKED:
                    certStatus = V_OCSP_CERTSTATUS_REVOKED;
                    break;
                case CERT_STATUS_UNKNOWN:
                    certStatus = V_OCSP_CERTSTATUS_UNKNOWN;
                    break;
                case SIGNED_BY_ROGUE_CA:
                    signerCert = rogueCaCert;
                    signerKey = rogueCaKey;
                    break;
                case SIGNED_BY_CERTIFICATE:
                    signerCert = leafCert;
                    signerKey = leafKey;
                    break;
                case NONCE_MISMATCH:
                    copyNonce = false;
                    break;
                case OTHER_CERTIFICATE:
                    statusCert = caCert;
                    break;
                case EXPIRED:
                    thisUpdateOffset = -2 * ONE_DAY;
                    nextUpdateOffset = Long.valueOf(-ONE_DAY);
                    break;
                case NOT_YET_VALID:
                    thisUpdateOffset = ONE_DAY;
                    nextUpdateOffset = Long.valueOf(2 * ONE_DAY);
                    break;
                case TOO_OLD:
                    thisUpdateOffset = -ONE_DAY;
                    nextUpdateOffset = null;
                    break;
                default:
                    break;
            }

            basicResponse = ocspBasicRespNew.invokeWithArguments();
            certId = call("OCSP_cert_to_id", nullSegment, statusCert, caCert);
            Assert.assertNotEquals(nullSegment, certId);
            thisUpdate = x509GmtimeAdj.invokeWithArguments(nullSegment, Long.valueOf(thisUpdateOffset));
            if (nextUpdateOffset != null) {
                nextUpdate = x509GmtimeAdj.invokeWithArguments(nullSegment, nextUpdateOffset);
            }
            if (certStatus == V_OCSP_CERTSTATUS_REVOKED) {
                revocationTime = x509GmtimeAdj.invokeWithArguments(nullSegment, Long.valueOf(-ONE_DAY));
            }
            Assert.assertNotEquals(nullSegment, ocspBasicAdd1Status.invokeWithArguments(basicResponse, certId,
                    Integer.valueOf(certStatus), Integer.valueOf(-1), revocationTime, thisUpdate, nextUpdate));
            if (copyNonce) {
                Assert.assertTrue(((Integer) ocspCopyNonce.invokeWithArguments(basicResponse, ocspRequest))
                        .intValue() > 0);
            } else {
                // Use a different nonce
                Assert.assertEquals(Integer.valueOf(1),
                        ocspBasicAdd1Nonce.invokeWithArguments(basicResponse, nullSegment, Integer.valueOf(-1)));
            }
            Assert.assertEquals(Integer.valueOf(1), ocspBasicSign.invokeWithArguments(basicResponse,
                    signerCert, signerKey, evpSha256.invokeWithArguments(), nullSegment, Long.valueOf(0)));

            ocspResponse = ocspResponseCreate.invokeWithArguments(Integer.valueOf(OCSP_RESPONSE_STATUS_SUCCESSFUL),
                    basicResponse);
            return toDer(arena, ocspResponse);
        } finally {
            if (!nullSegment.equals(ocspResponse)) {
                call("OCSP_RESPONSE_free", ocspResponse);
            }
            if (!nullSegment.equals(basicResponse)) {
                call("OCSP_BASICRESP_free", basicResponse);
            }
            if (!nullSegment.equals(certId)) {
                call("OCSP_CERTID_free", certId);
            }
            if (!nullSegment.equals(ocspRequest)) {
                call("OCSP_REQUEST_free", ocspRequest);
            }
            for (Object time : new Object[] { thisUpdate, nextUpdate, revocationTime }) {
                if (!nullSegment.equals(time)) {
                    asn1TimeFree.invokeWithArguments(time);
                }
            }
            ((AutoCloseable) arena).close();
        }
    }


    private static byte[] toDer(Object arena, Object ocspResponse) throws Throwable {
        Assert.assertNotEquals(nullSegment, ocspResponse);
        int length = ((Integer) i2dOcspResponse.invokeWithArguments(ocspResponse, nullSegment)).intValue();
        Assert.assertTrue(length > 0);
        Object buffer = arenaClass.getMethod("allocate", long.class).invoke(arena, Long.valueOf(length));
        Assert.assertEquals(Integer.valueOf(length),
                i2dOcspResponse.invokeWithArguments(ocspResponse, toPointer(arena, buffer)));
        return (byte[]) memorySegmentClass.getMethod("toArray",
                Class.forName("java.lang.foreign.ValueLayout$OfByte")).invoke(buffer, byteLayout);
    }


    /*
     * Creates a certificate and its EC private key. If no issuer is provided,
     * the certificate is self-signed. If an Authority Information Access value
     * is provided, it is added to the certificate.
     */
    private static Object[] createCertificate(String cn, long serial, Object issuerCert, Object issuerKey,
            String authorityInfoAccess) throws Throwable {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(256);
        KeyPair keyPair = kpg.generateKeyPair();
        byte[] keyDer = keyPair.getPrivate().getEncoded();
        Object key = d2iAutoPrivateKey.invokeWithArguments(nullSegment,
                toPointer(classArena, toSegment(classArena, keyDer)), Long.valueOf(keyDer.length));
        Assert.assertNotEquals(nullSegment, key);

        Object x509 = x509New.invokeWithArguments();
        Assert.assertNotEquals(nullSegment, x509);
        // Version 1 so that a self-signed certificate is a valid root CA without any extensions
        // Version 3 is required for certificates with extensions
        long version = authorityInfoAccess == null ? 0 : 2;
        Assert.assertEquals(Integer.valueOf(1), x509SetVersion.invokeWithArguments(x509, Long.valueOf(version)));
        Assert.assertEquals(Integer.valueOf(1), asn1IntegerSet.invokeWithArguments(
                x509GetSerialNumber.invokeWithArguments(x509), Long.valueOf(serial)));
        Assert.assertNotEquals(nullSegment, x509GmtimeAdj.invokeWithArguments(
                x509GetmNotBefore.invokeWithArguments(x509), Long.valueOf(-ONE_DAY)));
        Assert.assertNotEquals(nullSegment, x509GmtimeAdj.invokeWithArguments(
                x509GetmNotAfter.invokeWithArguments(x509), Long.valueOf(ONE_DAY)));
        Assert.assertEquals(Integer.valueOf(1), x509SetPubkey.invokeWithArguments(x509, key));
        Object subject = x509GetSubjectName.invokeWithArguments(x509);
        Object field = arenaClass.getMethod("allocateFrom", String.class).invoke(classArena, "CN");
        Object value = arenaClass.getMethod("allocateFrom", String.class).invoke(classArena, cn);
        Assert.assertEquals(Integer.valueOf(1), x509NameAddEntryByTxt.invokeWithArguments(subject, field,
                Integer.valueOf(MBSTRING_ASC), value, Integer.valueOf(-1), Integer.valueOf(-1), Integer.valueOf(0)));
        Object issuerName = issuerCert == null ? subject : x509GetSubjectName.invokeWithArguments(issuerCert);
        Assert.assertEquals(Integer.valueOf(1), x509SetIssuerName.invokeWithArguments(x509, issuerName));
        if (authorityInfoAccess != null) {
            Object aia = arenaClass.getMethod("allocateFrom", String.class).invoke(classArena, authorityInfoAccess);
            Object extension = x509V3ExtNconfNid.invokeWithArguments(nullSegment, nullSegment,
                    call("NID_info_access"), aia);
            Assert.assertNotEquals(nullSegment, extension);
            Assert.assertEquals(Integer.valueOf(1), x509AddExt.invokeWithArguments(x509, extension,
                    Integer.valueOf(-1)));
            x509ExtensionFree.invokeWithArguments(extension);
        }
        Assert.assertTrue(((Integer) x509Sign.invokeWithArguments(x509, issuerKey == null ? key : issuerKey,
                evpSha256.invokeWithArguments())).intValue() > 0);
        return new Object[] { x509, key };
    }


    private static Object toSegment(Object arena, byte[] bytes) throws Exception {
        return arenaClass.getMethod("allocateFrom", Class.forName("java.lang.foreign.ValueLayout$OfByte"),
                byte[].class).invoke(arena, byteLayout, bytes);
    }


    private static Object toPointer(Object arena, Object segment) throws Exception {
        return arenaClass.getMethod("allocateFrom", Class.forName("java.lang.foreign.AddressLayout"),
                memorySegmentClass).invoke(arena, addressLayout, segment);
    }


    private static Object call(String name, Object... args) throws Exception {
        for (Method method : opensslH.getMethods()) {
            if (method.getName().equals(name) && method.getParameterCount() == args.length) {
                return method.invoke(null, args);
            }
        }
        throw new NoSuchMethodException(name);
    }


    private static MethodHandle downcall(String symbol, Object returnLayout, Object... argumentLayouts)
            throws Exception {
        Class<?> memoryLayoutClass = Class.forName("java.lang.foreign.MemoryLayout");
        Class<?> functionDescriptorClass = Class.forName("java.lang.foreign.FunctionDescriptor");
        Class<?> linkerClass = Class.forName("java.lang.foreign.Linker");
        Class<?> linkerOptionClass = Class.forName("java.lang.foreign.Linker$Option");

        Object layouts = Array.newInstance(memoryLayoutClass, argumentLayouts.length);
        for (int i = 0; i < argumentLayouts.length; i++) {
            Array.set(layouts, i, argumentLayouts[i]);
        }
        Object descriptor;
        if (returnLayout == null) {
            descriptor = functionDescriptorClass.getMethod("ofVoid", layouts.getClass()).invoke(null, layouts);
        } else {
            descriptor = functionDescriptorClass.getMethod("of", memoryLayoutClass, layouts.getClass())
                    .invoke(null, returnLayout, layouts);
        }

        Method findOrThrow = opensslH.getDeclaredMethod("findOrThrow", String.class);
        findOrThrow.setAccessible(true);
        Object address = findOrThrow.invoke(null, symbol);

        Object linker = linkerClass.getMethod("nativeLinker").invoke(null);
        Object options = Array.newInstance(linkerOptionClass, 0);
        return (MethodHandle) linkerClass.getMethod("downcallHandle", memorySegmentClass, functionDescriptorClass,
                options.getClass()).invoke(linker, address, descriptor, options);
    }


    /*
     * The responses the test OCSP responder can return.
     */
    private enum ResponseMode {
        GOOD,
        REVOKED,
        SIGNED_BY_ROGUE_CA,
        SIGNED_BY_CERTIFICATE,
        NONCE_MISMATCH,
        OTHER_CERTIFICATE,
        EXPIRED,
        NOT_YET_VALID,
        TOO_OLD,
        SLOW,
        TRY_LATER,
        CERT_STATUS_UNKNOWN,
        MALFORMED_REQUEST,
        INTERNAL_ERROR,
        SIG_REQUIRED,
        UNAUTHORIZED,
        HTTP_ERROR,
        TOO_LARGE
    }
}
