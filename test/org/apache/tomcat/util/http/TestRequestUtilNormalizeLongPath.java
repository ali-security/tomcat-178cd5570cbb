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
package org.apache.tomcat.util.http;

import jakarta.servlet.ServletContext;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.connector.Connector;
import org.apache.catalina.connector.Request;
import org.easymock.EasyMock;

/*
 * Normalization of long paths, and the derivation of the context path for AsyncContext.dispatch() that normalizes
 * candidate paths, must take linear time rather than O(n^2). The inputs are kept out of the parameterized
 * TestRequestUtilNormalize as the test names would include them.
 */
public class TestRequestUtilNormalizeLongPath {

    private static final int COUNT = 100000;


    @Test(timeout = 30000)
    public void testManyAdjacentSlashes() {
        String input = "/a" + "/".repeat(COUNT) + "b";
        Assert.assertEquals("/a/b", RequestUtil.normalize(input));
    }


    @Test(timeout = 30000)
    public void testManyDotSegments() {
        String input = "/a" + "/.".repeat(COUNT) + "/b";
        Assert.assertEquals("/a/b", RequestUtil.normalize(input));
    }


    @Test(timeout = 30000)
    public void testManyDotDotSegments() {
        String input = "/x".repeat(COUNT) + "/..".repeat(COUNT) + "/b";
        Assert.assertEquals("/b", RequestUtil.normalize(input));
    }


    @Test(timeout = 30000)
    public void testManyDotDotSegmentsOutsideContext() {
        String input = "/x".repeat(COUNT) + "/..".repeat(COUNT + 1) + "/b";
        Assert.assertNull(RequestUtil.normalize(input));
    }


    @Test(timeout = 30000)
    public void testGetContextPathManyAdjacentSlashes() {
        String uri = "/x" + "/".repeat(20000) + "../examples/foo";
        Assert.assertEquals("/x" + "/".repeat(20000) + "../examples", getContextPath("/examples", uri));
    }


    private static String getContextPath(String canonicalContextPath, String requestUri) {
        ServletContext servletContext = EasyMock.createMock(ServletContext.class);
        EasyMock.expect(servletContext.getContextPath()).andStubReturn(canonicalContextPath);
        Context context = EasyMock.createMock(Context.class);
        EasyMock.expect(Boolean.valueOf(context.getAllowMultipleLeadingForwardSlashInPath())).andStubReturn(
                Boolean.FALSE);
        EasyMock.expect(context.getServletContext()).andStubReturn(servletContext);
        EasyMock.replay(servletContext, context);

        org.apache.coyote.Request coyoteRequest = new org.apache.coyote.Request();
        coyoteRequest.requestURI().setString(requestUri);
        Request request = new Request(new Connector(), coyoteRequest);
        request.getMappingData().context = context;
        request.getMappingData().contextSlashCount = (int) canonicalContextPath.chars().filter(c -> c == '/').count();

        return request.getContextPath();
    }
}
