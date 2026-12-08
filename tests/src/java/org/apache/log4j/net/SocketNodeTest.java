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
package org.apache.log4j.net;

import java.io.ByteArrayOutputStream;
import java.io.ObjectOutputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import junit.framework.TestCase;

import org.apache.log4j.AppenderSkeleton;
import org.apache.log4j.Hierarchy;
import org.apache.log4j.Level;
import org.apache.log4j.Logger;
import org.apache.log4j.spi.LoggingEvent;
import org.apache.log4j.spi.RootLogger;

/**
 * Tests that a {@link SocketNode}, which serves the clients of SocketServer
 * and SimpleSocketServer, rejects logging events carrying deeply nested
 * collections (CVE-2023-26464) and still logs ordinary events.
 */
public class SocketNodeTest extends TestCase {

  /** how long to wait for the node, in milliseconds. */
  static final int TIMEOUT = 10000;

  /** Appender that records the events logged by the node. */
  static class RecordingAppender extends AppenderSkeleton {
    private final List events = new ArrayList();

    protected void append(LoggingEvent event) {
      synchronized (events) {
        events.add(event);
        events.notifyAll();
      }
    }

    int size() {
      synchronized (events) {
        return events.size();
      }
    }

    LoggingEvent get(int index) {
      synchronized (events) {
        return (LoggingEvent) events.get(index);
      }
    }

    boolean waitForEvents(int count) throws InterruptedException {
      long end = System.currentTimeMillis() + TIMEOUT;
      synchronized (events) {
        while (events.size() < count) {
          long remaining = end - System.currentTimeMillis();
          if (remaining <= 0) {
            return false;
          }
          events.wait(remaining);
        }
        return true;
      }
    }

    public void close() {
    }

    public boolean requiresLayout() {
      return false;
    }
  }

  RecordingAppender appender;
  Hierarchy hierarchy;
  ServerSocket serverSocket;
  SocketAppender socketAppender;
  Socket client;
  Thread nodeThread;

  public SocketNodeTest(String name) {
    super(name);
  }

  protected void setUp() throws Exception {
    appender = new RecordingAppender();
    hierarchy = new Hierarchy(new RootLogger(Level.DEBUG));
    hierarchy.getRootLogger().addAppender(appender);
    serverSocket = new ServerSocket(0);
  }

  protected void tearDown() throws Exception {
    if (socketAppender != null) {
      socketAppender.close();
      socketAppender = null;
    }
    if (client != null) {
      client.close();
      client = null;
    }
    serverSocket.close();
    nodeThread = null;
  }

  /**
   * CVE-2023-26464: an event whose MDC holds a deeply nested HashSet graph,
   * sent by a SocketAppender, must be rejected before hashing the graph
   * exhausts the node.
   */
  public void testRejectsDeeplyNestedCollections() throws Exception {
    connectSocketAppender();
    Map properties = new HashMap();
    properties.put("payload", NestedCollections.nestedSet(100));
    socketAppender.doAppend(newEvent("nested collections", properties));

    nodeThread.join(TIMEOUT);
    assertFalse("the node should drop the connection", nodeThread.isAlive());
    assertEquals(0, appender.size());
  }

  /**
   * The nested graph must also be rejected when it is spread over several
   * events, each one within the budget, that refer back to the collections
   * of the previous one on a stream that is never reset.
   */
  public void testRejectsNestedCollectionsSpreadOverSeveralEvents()
      throws Exception {
    Set[][] levels = NestedCollections.setLevels(41);
    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    ObjectOutputStream oos = new ObjectOutputStream(bytes);
    // each event brings 14 more levels (28 sets) on top of the previous one
    oos.writeObject(newEvent("tier 1", tier(levels[28])));
    oos.writeObject(newEvent("tier 2", tier(levels[14])));
    oos.writeObject(newEvent("tier 3", tier(levels[0])));
    oos.close();
    connectClient(bytes.toByteArray());

    nodeThread.join(TIMEOUT);
    assertFalse("the node should drop the connection", nodeThread.isAlive());
    assertEquals("only the first event is within the budget",
                 1, appender.size());
    assertEquals("tier 1", appender.get(0).getMessage());
  }

  /**
   * Every event gets its own budget: a SocketAppender sending more events
   * carrying an MDC than the collection limit stays connected.
   */
  public void testAcceptsManyEventsWithMdc() throws Exception {
    connectSocketAppender();
    // more than HardenedObjectInputStream.MAX_COLLECTION_COUNT
    int count = 40;
    for (int i = 0; i < count; i++) {
      Map properties = new HashMap();
      properties.put("user", "alice");
      properties.put("request", "request-" + i);
      socketAppender.doAppend(newEvent("message " + i, properties));
    }

    assertTrue("events not received", appender.waitForEvents(count));
    assertTrue("the node should keep the connection open",
               nodeThread.isAlive());
    LoggingEvent last = appender.get(count - 1);
    assertEquals("message " + (count - 1), last.getMessage());
    assertEquals("request-" + (count - 1), last.getMDC("request"));
  }

  /** Connects a SocketAppender, as a log4j client does, and serves it. */
  private void connectSocketAppender() throws Exception {
    socketAppender = new SocketAppender(InetAddress.getByName("localhost"),
                                        serverSocket.getLocalPort());
    startNode();
  }

  /** Connects a client that sends the given object stream, and serves it. */
  private void connectClient(byte[] stream) throws Exception {
    client = new Socket(InetAddress.getByName("localhost"),
                        serverSocket.getLocalPort());
    OutputStream out = client.getOutputStream();
    out.write(stream);
    out.flush();
    startNode();
  }

  private void startNode() throws Exception {
    Socket socket = serverSocket.accept();
    nodeThread = new Thread(new SocketNode(socket, hierarchy), "SocketNode");
    nodeThread.setDaemon(true);
    nodeThread.start();
  }

  private static Map tier(Set[] level) {
    Map properties = new HashMap();
    properties.put("a", level[0]);
    properties.put("b", level[1]);
    return properties;
  }

  private static LoggingEvent newEvent(String message, Map properties) {
    Logger logger = Logger.getLogger(SocketNodeTest.class);
    return new LoggingEvent(Logger.class.getName(), logger,
                            System.currentTimeMillis(), Level.WARN, message,
                            Thread.currentThread().getName(), null, null,
                            null, properties);
  }
}
