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
package org.apache.coyote.http2;

import java.io.EOFException;
import java.io.IOException;

import org.junit.Assert;
import org.junit.Test;

public class TestHttp2Section_3_5 extends Http2TestBase {

    @Test
    public void testNoConnectionPreface() throws Exception {
        enableHttp2();
        configureAndStartWebApplication();
        openClientConnection();
        doHttpUpgrade();

        // Server settings
        parser.readFrame();
        Assert.assertEquals("0-Settings-[3]-[200]\n" + "0-Settings-End\n", output.getTrace());
        output.clearTrace();

        // Should send client preface here. This will trigger an error.
        // Send two pings (2*(9+8)=34 bytes) as server looks for entire preface
        // of 24 bytes.
        sendPing();
        // Depending on timing, this ping may fail after the header has been
        // sent but before the ping body since:
        // 9 (ping 1 header) + 8 (ping 1 body) + 9 (ping 2 header) = 26 which
        // which is enough data for the server to determine that the preface is
        // invalid and close the connection. A subsequent attempt to send ping 2
        // body will fail.
        try {
            sendPing();
        } catch (IOException ignore) {
            // Ignore
        }

        // If the client preface had been valid, this would be an
        // acknowledgement. Of the settings. As the preface was invalid, it
        // should be a GOAWAY frame.
        try {
            parser.readFrame();
            Assert.assertTrue(output.getTrace(), output.getTrace().startsWith("0-Goaway-[1]-[1]-["));
        } catch (IOException ioe) {
            // Ignore
            // This is expected on some platforms and depends on timing. Once
            // the server closes the connection the client may see an exception
            // when trying to read the GOAWAY frame.
        }
    }


    @Test
    public void testConnectionPrefaceOversizedFrame() throws Exception {
        /*
         * The client preface must be followed by a SETTINGS frame. Use a different frame type that is also larger than
         * the maximum permitted frame size. The frame size error must be reported, as a connection error, as soon as the
         * frame header has been read. It must not be reported as an unexpected frame type (a stream error) as that
         * triggers an attempt to read a payload that is larger than the maximum frame size.
         */
        int maxFrameSize = ConnectionSettingsBase.DEFAULT_MAX_FRAME_SIZE;
        byte[] frameHeader = new byte[9];
        // Length
        ByteUtil.setThreeBytes(frameHeader, 0, maxFrameSize + 1);
        // Type
        frameHeader[3] = FrameType.DATA.getIdByte();
        // No flags
        // Stream 3
        ByteUtil.set31Bits(frameHeader, 5, 3);

        // Only the frame header is provided. The parser must not try to read the payload.
        Http2Parser prefaceParser = new Http2Parser("0", new ByteArrayInput(frameHeader), new TestOutput(false));

        try {
            prefaceParser.readFrame(true, FrameType.SETTINGS);
            Assert.fail("The oversized frame was not rejected");
        } catch (ConnectionException ce) {
            Assert.assertEquals(Http2Error.FRAME_SIZE_ERROR, ce.getError());
        }
    }


    @Test
    public void testConnectionPrefaceFrameInvalidForStream() throws Exception {
        /*
         * The client preface must be followed by a SETTINGS frame. Use a PING frame on a non-zero stream. The connection
         * error for a frame type that is not valid for the stream must take priority over the stream error for the
         * unexpected frame type.
         */
        byte[] frame = new byte[17];
        // Length
        ByteUtil.setThreeBytes(frame, 0, 8);
        // Type
        frame[3] = FrameType.PING.getIdByte();
        // No flags
        // Stream 3
        ByteUtil.set31Bits(frame, 5, 3);
        // Payload is all zeros

        Http2Parser prefaceParser = new Http2Parser("0", new ByteArrayInput(frame), new TestOutput(false));

        try {
            prefaceParser.readFrame(true, FrameType.SETTINGS);
            Assert.fail("The invalid frame was not rejected");
        } catch (ConnectionException ce) {
            Assert.assertEquals(Http2Error.PROTOCOL_ERROR, ce.getError());
        }
    }


    private static class ByteArrayInput implements Http2Parser.Input {

        private final byte[] data;
        private int pos = 0;

        ByteArrayInput(byte[] data) {
            this.data = data;
        }

        @Override
        public boolean fill(boolean block, byte[] buf, int offset, int length) throws IOException {
            if (pos + length > data.length) {
                throw new EOFException();
            }
            System.arraycopy(data, pos, buf, offset, length);
            pos += length;
            return true;
        }

        @Override
        public int getMaxFrameSize() {
            return ConnectionSettingsBase.DEFAULT_MAX_FRAME_SIZE;
        }
    }
}
