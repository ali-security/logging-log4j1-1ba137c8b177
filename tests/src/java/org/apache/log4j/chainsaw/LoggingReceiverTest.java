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
package org.apache.log4j.chainsaw;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.io.OutputStream;
import java.io.Serializable;
import java.lang.reflect.Field;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import junit.framework.TestCase;

import org.apache.log4j.Level;
import org.apache.log4j.LogManager;
import org.apache.log4j.Logger;
import org.apache.log4j.MDC;
import org.apache.log4j.net.NestedCollections;
import org.apache.log4j.spi.LoggingEvent;
import org.apache.log4j.xml.DOMConfigurator;

/**
 * Tests that the Chainsaw {@link LoggingReceiver} only deserializes logging
 * events from the network and refuses any other class (CVE-2022-23307) as
 * well as deeply nested collections (CVE-2023-26464).
 */
public class LoggingReceiverTest extends TestCase {

  /** how long to wait for the receiver, in milliseconds. */
  static final int TIMEOUT = 10000;

  /** port used by input/xml/socketAppenderForChainsaw.xml. */
  static final int CHAINSAW_CONFIG_PORT = 4445;

  /**
   * Serializable class standing in for a deserialization gadget: it records
   * when it gets deserialized.
   */
  public static class Gadget implements Serializable {
    private static final long serialVersionUID = 1L;

    static volatile boolean deserialized = false;

    private void readObject(ObjectInputStream in)
        throws IOException, ClassNotFoundException {
      in.defaultReadObject();
      deserialized = true;
    }
  }

  /** Model that records the events handed over by the receiver. */
  static class RecordingTableModel extends MyTableModel {
    private final List events = new ArrayList();

    public void addEvent(EventDetails aEvent) {
      synchronized (events) {
        events.add(aEvent);
        events.notifyAll();
      }
    }

    int size() {
      synchronized (events) {
        return events.size();
      }
    }

    EventDetails waitForMessage(String message) throws InterruptedException {
      long end = System.currentTimeMillis() + TIMEOUT;
      synchronized (events) {
        while (true) {
          for (int i = 0; i < events.size(); i++) {
            EventDetails details = (EventDetails) events.get(i);
            if (message.equals(details.getMessage())) {
              return details;
            }
          }
          long remaining = end - System.currentTimeMillis();
          if (remaining <= 0) {
            return null;
          }
          events.wait(remaining);
        }
      }
    }
  }

  RecordingTableModel model;
  LoggingReceiver receiver;

  public LoggingReceiverTest(String name) {
    super(name);
  }

  protected void setUp() throws Exception {
    Gadget.deserialized = false;
    model = new RecordingTableModel();
  }

  protected void tearDown() throws Exception {
    LogManager.resetConfiguration();
    if (receiver != null) {
      serverSocketOf(receiver).close();
      receiver = null;
    }
  }

  /**
   * An object of a class other than a logging event must not be deserialized.
   */
  public void testRejectsUnauthorizedClass() throws Exception {
    Socket socket = connect(startReceiver(0));
    boolean closed;
    try {
      ObjectOutputStream oos = new ObjectOutputStream(socket.getOutputStream());
      oos.writeObject(new Gadget());
      oos.flush();
      closed = waitForClose(socket);
    } finally {
      socket.close();
    }

    assertFalse("unauthorized class was deserialized", Gadget.deserialized);
    assertTrue("receiver should close the connection", closed);
    assertEquals(0, model.size());
  }

  /**
   * An unauthorized object smuggled inside a logging event (here in its MDC)
   * must not be deserialized either.
   */
  public void testRejectsUnauthorizedClassInsideLoggingEvent()
      throws Exception {
    LoggingEvent event;
    MDC.put("gadget", new Gadget());
    try {
      event = newEvent("event carrying a gadget");
      event.getMDCCopy();
    } finally {
      MDC.remove("gadget");
    }

    Socket socket = connect(startReceiver(0));
    boolean closed;
    try {
      ObjectOutputStream oos = new ObjectOutputStream(socket.getOutputStream());
      oos.writeObject(event);
      oos.flush();
      closed = waitForClose(socket);
    } finally {
      socket.close();
    }

    assertFalse("unauthorized class was deserialized", Gadget.deserialized);
    assertTrue("receiver should close the connection", closed);
    assertEquals(0, model.size());
  }

  /**
   * Logging events are still received and handed to the model.
   */
  public void testAcceptsLoggingEvents() throws Exception {
    Socket socket = connect(startReceiver(0));
    try {
      ObjectOutputStream oos = new ObjectOutputStream(socket.getOutputStream());
      oos.writeObject(newEvent("first message"));
      oos.writeObject(newEvent("second message"));
      oos.flush();

      EventDetails first = model.waitForMessage("first message");
      assertNotNull("first event not received", first);
      assertEquals(Level.WARN, first.getPriority());
      assertEquals(LoggingReceiverTest.class.getName(), first.getCategoryName());
      assertNotNull("second event not received",
                    model.waitForMessage("second message"));
    } finally {
      socket.close();
    }
  }

  /**
   * CVE-2023-26464: an event whose MDC holds a deeply nested HashSet graph
   * must be rejected before hashing the graph exhausts the receiver.
   */
  public void testRejectsDeeplyNestedCollections() throws Exception {
    Map properties = new HashMap();
    properties.put("payload", NestedCollections.nestedSet(100));
    ByteArrayOutputStream bytes = new ByteArrayOutputStream();
    ObjectOutputStream oos = new ObjectOutputStream(bytes);
    oos.writeObject(newEvent("nested collections", properties));
    oos.close();

    assertTrue("receiver should close the connection",
               sendAndWaitForClose(bytes.toByteArray()));
    assertEquals(0, model.size());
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

    assertTrue("receiver should close the connection",
               sendAndWaitForClose(bytes.toByteArray()));
    assertEquals("only the first event is within the budget",
                 1, model.size());
    assertNotNull(model.waitForMessage("tier 1"));
  }

  /**
   * Every event gets its own budget: more events carrying an MDC than the
   * collection limit are all received.
   */
  public void testAcceptsManyEventsWithMdc() throws Exception {
    int count = 40;
    Socket socket = connect(startReceiver(0));
    try {
      ObjectOutputStream oos = new ObjectOutputStream(socket.getOutputStream());
      for (int i = 0; i < count; i++) {
        Map properties = new HashMap();
        properties.put("user", "alice");
        properties.put("request", "request-" + i);
        oos.writeObject(newEvent("message " + i, properties));
        // as SocketAppender does after each event
        oos.reset();
      }
      oos.flush();

      assertNotNull("last event not received",
                    model.waitForMessage("message " + (count - 1)));
      assertEquals(count, model.size());
    } finally {
      socket.close();
    }
  }

  /**
   * Events sent by a SocketAppender configured with
   * input/xml/socketAppenderForChainsaw.xml are received.
   */
  public void testReceivesEventsFromSocketAppender() throws Exception {
    startReceiver(CHAINSAW_CONFIG_PORT);
    DOMConfigurator.configure("input/xml/socketAppenderForChainsaw.xml");

    Logger.getLogger(LoggingReceiverTest.class).info("hello chainsaw");

    EventDetails details = model.waitForMessage("hello chainsaw");
    assertNotNull("event from SocketAppender not received", details);
    assertEquals(Level.INFO, details.getPriority());
    assertFalse(Gadget.deserialized);
  }

  private int startReceiver(int port) throws Exception {
    receiver = new LoggingReceiver(model, port);
    receiver.start();
    return serverSocketOf(receiver).getLocalPort();
  }

  private static ServerSocket serverSocketOf(LoggingReceiver aReceiver)
      throws Exception {
    Field field = LoggingReceiver.class.getDeclaredField("mSvrSock");
    field.setAccessible(true);
    return (ServerSocket) field.get(aReceiver);
  }

  private static Socket connect(int port) throws IOException {
    return new Socket(InetAddress.getByName("localhost"), port);
  }

  private static LoggingEvent newEvent(String message) {
    Logger logger = Logger.getLogger(LoggingReceiverTest.class);
    return new LoggingEvent(Logger.class.getName(), logger, Level.WARN,
                            message, null);
  }

  private static LoggingEvent newEvent(String message, Map properties) {
    Logger logger = Logger.getLogger(LoggingReceiverTest.class);
    return new LoggingEvent(Logger.class.getName(), logger,
                            System.currentTimeMillis(), Level.WARN, message,
                            Thread.currentThread().getName(), null, null,
                            null, properties);
  }

  private static Map tier(Set[] level) {
    Map properties = new HashMap();
    properties.put("a", level[0]);
    properties.put("b", level[1]);
    return properties;
  }

  /**
   * Sends the given object stream to a new receiver in a single write and
   * waits for the receiver to close the connection.
   *
   * @return true if the connection was closed, false on timeout
   */
  private boolean sendAndWaitForClose(byte[] stream) throws Exception {
    Socket socket = connect(startReceiver(0));
    try {
      OutputStream out = socket.getOutputStream();
      out.write(stream);
      out.flush();
      return waitForClose(socket);
    } finally {
      socket.close();
    }
  }

  /**
   * Waits for the receiver to close the connection.
   *
   * @return true if the connection was closed, false on timeout
   */
  private static boolean waitForClose(Socket socket) throws IOException {
    socket.setSoTimeout(TIMEOUT);
    try {
      return socket.getInputStream().read() == -1;
    } catch (SocketTimeoutException e) {
      return false;
    } catch (SocketException e) {
      // connection reset by the receiver
      return true;
    }
  }
}
