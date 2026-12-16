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
package org.apache.tomcat.util.security;

import java.nio.charset.StandardCharsets;

import org.junit.Assert;
import org.junit.Test;

import org.apache.tomcat.util.buf.ByteChunk;

public class TestConstantTime {

    /*
     * String / String
     */

    @Test
    public void testStringEqual() {
        Assert.assertTrue(ConstantTime.equals("secret", new String("secret"), false));
    }


    @Test
    public void testStringSameInstance() {
        String s = "secret";
        Assert.assertTrue(ConstantTime.equals(s, s, false));
    }


    @Test
    public void testStringNotEqual() {
        Assert.assertFalse(ConstantTime.equals("secret", "secreT", false));
        Assert.assertFalse(ConstantTime.equals("secret", "Secret", false));
        Assert.assertFalse(ConstantTime.equals("secret", "abcdef", false));
    }


    @Test
    public void testStringDifferentLength() {
        Assert.assertFalse(ConstantTime.equals("secret", "secre", false));
        Assert.assertFalse(ConstantTime.equals("secre", "secret", false));
        Assert.assertFalse(ConstantTime.equals("secret", "secrets", false));
        Assert.assertFalse(ConstantTime.equals("secrets", "secret", false));
        // Longer input that repeats the first character of the shorter value
        Assert.assertFalse(ConstantTime.equals("ss", "s", false));
        Assert.assertFalse(ConstantTime.equals("s", "ss", false));
    }


    @Test
    public void testStringNull() {
        Assert.assertTrue(ConstantTime.equals((String) null, (String) null, false));
        Assert.assertFalse(ConstantTime.equals(null, "secret", false));
        Assert.assertFalse(ConstantTime.equals("secret", null, false));
    }


    @Test
    public void testStringEmpty() {
        Assert.assertTrue(ConstantTime.equals("", new String(""), false));
        Assert.assertFalse(ConstantTime.equals("", "secret", false));
        Assert.assertFalse(ConstantTime.equals("secret", "", false));
    }


    @Test
    public void testStringIgnoreCase() {
        Assert.assertTrue(ConstantTime.equals("secret", "SeCrEt", true));
        Assert.assertTrue(ConstantTime.equals("ABCDEF0123", "abcdef0123", true));
        Assert.assertFalse(ConstantTime.equals("secret", "SeCrEt", false));
        Assert.assertFalse(ConstantTime.equals("secret", "SeCrEx", true));
        Assert.assertFalse(ConstantTime.equals("secret", "SECRE", true));
    }


    /*
     * byte[] / byte[]
     */

    @Test
    public void testBytesEqual() {
        byte[] b1 = new byte[] { 1, 2, 3, (byte) 0xFF };
        byte[] b2 = new byte[] { 1, 2, 3, (byte) 0xFF };
        Assert.assertTrue(ConstantTime.equals(b1, b2));
    }


    @Test
    public void testBytesNotEqual() {
        Assert.assertFalse(ConstantTime.equals(new byte[] { 1, 2, 3, 4 }, new byte[] { 1, 2, 3, 5 }));
        Assert.assertFalse(ConstantTime.equals(new byte[] { 0, 2, 3, 4 }, new byte[] { 1, 2, 3, 4 }));
    }


    @Test
    public void testBytesDifferentLength() {
        Assert.assertFalse(ConstantTime.equals(new byte[] { 1, 2, 3 }, new byte[] { 1, 2, 3, 4 }));
        Assert.assertFalse(ConstantTime.equals(new byte[] { 1, 2, 3, 4 }, new byte[] { 1, 2, 3 }));
    }


    @Test
    public void testBytesNull() {
        Assert.assertTrue(ConstantTime.equals((byte[]) null, (byte[]) null));
        Assert.assertFalse(ConstantTime.equals(null, new byte[] { 1 }));
        Assert.assertFalse(ConstantTime.equals(new byte[] { 1 }, null));
    }


    @Test
    public void testBytesEmpty() {
        Assert.assertTrue(ConstantTime.equals(new byte[0], new byte[0]));
        Assert.assertFalse(ConstantTime.equals(new byte[0], new byte[] { 1 }));
        Assert.assertFalse(ConstantTime.equals(new byte[] { 1 }, new byte[0]));
    }


    /*
     * ByteChunk / String
     */

    @Test
    public void testByteChunkEqual() {
        Assert.assertTrue(ConstantTime.equals(createByteChunk("secret"), "secret"));
    }


    @Test
    public void testByteChunkNotEqual() {
        Assert.assertFalse(ConstantTime.equals(createByteChunk("secret"), "secreT"));
        Assert.assertFalse(ConstantTime.equals(createByteChunk("secret"), "Secret"));
        // Comparison is case sensitive
        Assert.assertFalse(ConstantTime.equals(createByteChunk("secret"), "SECRET"));
    }


    @Test
    public void testByteChunkDifferentLength() {
        Assert.assertFalse(ConstantTime.equals(createByteChunk("secret"), "secre"));
        Assert.assertFalse(ConstantTime.equals(createByteChunk("secre"), "secret"));
        Assert.assertFalse(ConstantTime.equals(createByteChunk("secret"), "secrets"));
        Assert.assertFalse(ConstantTime.equals(createByteChunk("secrets"), "secret"));
        // Longer input that repeats the first character of the shorter value
        Assert.assertFalse(ConstantTime.equals(createByteChunk("ss"), "s"));
        Assert.assertFalse(ConstantTime.equals(createByteChunk("s"), "ss"));
    }


    @Test
    public void testByteChunkNull() {
        Assert.assertTrue(ConstantTime.equals((ByteChunk) null, (String) null));
        Assert.assertFalse(ConstantTime.equals((ByteChunk) null, "secret"));
        Assert.assertFalse(ConstantTime.equals(createByteChunk("secret"), (String) null));
    }


    @Test
    public void testByteChunkEmpty() {
        Assert.assertTrue(ConstantTime.equals(createByteChunk(""), ""));
        Assert.assertFalse(ConstantTime.equals(createByteChunk(""), "secret"));
        Assert.assertFalse(ConstantTime.equals(createByteChunk("secret"), ""));
    }


    @Test
    public void testByteChunkUnset() {
        // A ByteChunk with no backing array (e.g. an AJP attribute with the "null string" length marker)
        ByteChunk bc = new ByteChunk();
        Assert.assertTrue(ConstantTime.equals(bc, ""));
        Assert.assertFalse(ConstantTime.equals(bc, "secret"));
    }


    @Test
    public void testByteChunkWithOffset() {
        // Mimics the AJP secret attribute that is located part way through the AJP message buffer
        byte[] buf = "XYZsecretABC".getBytes(StandardCharsets.ISO_8859_1);
        ByteChunk bc = new ByteChunk();
        bc.setBytes(buf, 3, 6);

        Assert.assertTrue(ConstantTime.equals(bc, "secret"));
        // Must not compare the bytes from the start of the buffer rather than from the start of the chunk
        Assert.assertFalse(ConstantTime.equals(bc, "XYZsec"));
        Assert.assertFalse(ConstantTime.equals(bc, "secreT"));
        Assert.assertFalse(ConstantTime.equals(bc, "secretA"));
        Assert.assertFalse(ConstantTime.equals(bc, "secre"));
    }


    @Test
    public void testByteChunkWithOffsetEmpty() {
        byte[] buf = "XYZsecretABC".getBytes(StandardCharsets.ISO_8859_1);
        ByteChunk bc = new ByteChunk();
        bc.setBytes(buf, 3, 0);

        Assert.assertTrue(ConstantTime.equals(bc, ""));
        Assert.assertFalse(ConstantTime.equals(bc, "s"));
        Assert.assertFalse(ConstantTime.equals(bc, "X"));
    }


    @Test
    public void testByteChunkHighBit() {
        // Bytes are treated as ISO-8859-1 so the byte 0xE9 matches the character U+00E9
        byte[] buf = new byte[] { 'X', 's', (byte) 0xE9, 'c', 'r', (byte) 0xE9, 't', 'X' };
        ByteChunk bc = new ByteChunk();
        bc.setBytes(buf, 1, 6);

        Assert.assertTrue(ConstantTime.equals(bc, createString('s', 0xE9, 'c', 'r', 0xE9, 't')));
        Assert.assertFalse(ConstantTime.equals(bc, "secret"));
        // Characters outside ISO-8859-1 must not match a byte that shares the same low eight bits
        Assert.assertFalse(ConstantTime.equals(bc, createString('s', 0x1E9, 'c', 'r', 0xE9, 't')));
        Assert.assertFalse(ConstantTime.equals(bc, createString('s', 0xFFE9, 'c', 'r', 0xE9, 't')));
    }


    @Test
    public void testByteChunkHighBitSingle() {
        ByteChunk bc = new ByteChunk();
        bc.setBytes(new byte[] { (byte) 0xFF }, 0, 1);

        Assert.assertTrue(ConstantTime.equals(bc, createString(0xFF)));
        Assert.assertFalse(ConstantTime.equals(bc, createString(0xFFFF)));
        Assert.assertFalse(ConstantTime.equals(bc, createString(0x17F)));
    }


    private static String createString(int... codePoints) {
        return new String(codePoints, 0, codePoints.length);
    }


    private static ByteChunk createByteChunk(String s) {
        byte[] bytes = s.getBytes(StandardCharsets.ISO_8859_1);
        ByteChunk bc = new ByteChunk();
        bc.setBytes(bytes, 0, bytes.length);
        return bc;
    }
}
