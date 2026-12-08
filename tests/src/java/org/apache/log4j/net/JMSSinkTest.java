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

import junit.framework.TestCase;

import javax.jms.Topic;
import javax.jms.TopicConnection;
import javax.jms.TopicConnectionFactory;
import javax.jms.TopicSession;
import javax.jms.TopicSubscriber;
import javax.naming.Context;
import javax.naming.InitialContext;
import javax.naming.NameNotFoundException;
import javax.naming.NamingException;
import javax.naming.OperationNotSupportedException;
import javax.naming.spi.InitialContextFactory;
import java.io.IOException;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.Hashtable;
import java.util.Vector;

/**
 * Tests that {@link JMSSink} restricts its JNDI lookups to the java: namespace
 * so that attacker controlled binding names (e.g. ldap:// URLs) cannot be used
 * to trigger remote JNDI lookups and deserialization (CVE-2022-23302).
 */
public class JMSSinkTest extends TestCase {

  static final String TCF_BINDING_NAME = "java:comp/env/jms/TopicConnectionFactory";
  static final String TOPIC_BINDING_NAME = "java:comp/env/jms/Topic";

  private String previousInitialContextFactory;
  private FakeLdapServer ldapServer;

  public JMSSinkTest(String name) {
    super(name);
  }

  protected void setUp() throws Exception {
    previousInitialContextFactory = System.getProperty(Context.INITIAL_CONTEXT_FACTORY);
    System.setProperty(Context.INITIAL_CONTEXT_FACTORY,
                       MockInitialContextFactory.class.getName());
    MockInitialContextFactory.reset();
    ldapServer = new FakeLdapServer();
  }

  protected void tearDown() throws Exception {
    ldapServer.close();
    if (previousInitialContextFactory == null) {
      System.getProperties().remove(Context.INITIAL_CONTEXT_FACTORY);
    } else {
      System.setProperty(Context.INITIAL_CONTEXT_FACTORY, previousInitialContextFactory);
    }
  }

  /**
   * Binding names in the java: namespace are still looked up and the sink
   * subscribes to the topic.
   */
  public void testJavaNamespaceBindingNamesAreLookedUp() {
    JMSSink sink = new JMSSink(TCF_BINDING_NAME, TOPIC_BINDING_NAME, "user", "password");

    assertTrue(MockInitialContextFactory.lookups.contains(TCF_BINDING_NAME));
    assertTrue(MockInitialContextFactory.lookups.contains(TOPIC_BINDING_NAME));
    assertSame(sink, MockInitialContextFactory.messageListener);
  }

  /**
   * An ldap:// TopicConnectionFactoryBindingName must not reach the LDAP server.
   */
  public void testLdapTopicConnectionFactoryBindingNameIsRejected() throws Exception {
    new JMSSink(ldapServer.getURL(), TOPIC_BINDING_NAME, "user", "password");
    ldapServer.close();

    assertFalse("JMSSink performed a JNDI lookup against " + ldapServer.getURL(),
                ldapServer.wasContacted());
    assertNull(MockInitialContextFactory.messageListener);
  }

  /**
   * An ldap:// TopicBindingName must not reach the LDAP server.
   */
  public void testLdapTopicBindingNameIsRejected() throws Exception {
    new JMSSink(TCF_BINDING_NAME, ldapServer.getURL(), "user", "password");
    ldapServer.close();

    assertFalse("JMSSink performed a JNDI lookup against " + ldapServer.getURL(),
                ldapServer.wasContacted());
    assertTrue(MockInitialContextFactory.lookups.contains(TCF_BINDING_NAME));
    assertNull(MockInitialContextFactory.messageListener);
  }

  /**
   * The lookup helper only resolves names in the java: namespace.
   */
  public void testLookupHelperRejectsNonJavaNamespace() throws Exception {
    Context ctx = new InitialContext();
    assertNotNull(JMSSink.lookup(ctx, TCF_BINDING_NAME));

    try {
      JMSSink.lookup(ctx, ldapServer.getURL());
      fail("Expected a NamingException for " + ldapServer.getURL());
    } catch (NamingException e) {
      assertTrue(e.getMessage(), e.getMessage().startsWith(JNDIUtil.RESTRICTION_MSG));
    }
    ldapServer.close();

    assertFalse("JMSSink performed a JNDI lookup against " + ldapServer.getURL(),
                ldapServer.wasContacted());
  }

  /**
   * Minimal TCP endpoint standing in for an attacker controlled LDAP server.
   * It records whether any client connected to it.
   */
  static final class FakeLdapServer implements Runnable {
    private final ServerSocket serverSocket;
    private final Thread thread;
    private boolean contacted;

    FakeLdapServer() throws IOException {
      serverSocket = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"));
      thread = new Thread(this, "FakeLdapServer");
      thread.setDaemon(true);
      thread.start();
    }

    String getURL() {
      return "ldap://127.0.0.1:" + serverSocket.getLocalPort() + "/Exploit";
    }

    public void run() {
      while (true) {
        try {
          Socket socket = serverSocket.accept();
          synchronized (this) {
            contacted = true;
          }
          socket.close();
        } catch (IOException e) {
          return;
        }
      }
    }

    synchronized boolean wasContacted() {
      return contacted;
    }

    void close() throws InterruptedException {
      try {
        serverSocket.close();
      } catch (IOException e) {
        // ignore
      }
      thread.join(5000);
    }
  }

  /**
   * Initial context factory serving mock JMS objects for the java: binding names.
   */
  public static final class MockInitialContextFactory implements InitialContextFactory {
    static final Vector lookups = new Vector();
    static Object messageListener;

    static void reset() {
      lookups.clear();
      messageListener = null;
    }

    public Context getInitialContext(Hashtable environment) throws NamingException {
      return (Context) newProxy(Context.class, new ContextHandler());
    }
  }

  static Object newProxy(Class type, InvocationHandler handler) {
    return Proxy.newProxyInstance(JMSSinkTest.class.getClassLoader(),
                                  new Class[] { type }, handler);
  }

  static Object invokeObjectMethod(Object proxy, Method method, Object[] args) {
    String name = method.getName();
    if ("equals".equals(name)) {
      return (proxy == args[0]) ? Boolean.TRUE : Boolean.FALSE;
    }
    if ("hashCode".equals(name)) {
      return new Integer(System.identityHashCode(proxy));
    }
    return method.getDeclaringClass().getName() + "@" + System.identityHashCode(proxy);
  }

  static final class ContextHandler implements InvocationHandler {
    public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
      if (method.getDeclaringClass() == Object.class) {
        return invokeObjectMethod(proxy, method, args);
      }
      String name = method.getName();
      if ("lookup".equals(name)) {
        String jndiName = String.valueOf(args[0]);
        MockInitialContextFactory.lookups.addElement(jndiName);
        if (TCF_BINDING_NAME.equals(jndiName)) {
          return newProxy(TopicConnectionFactory.class, new JmsHandler());
        }
        if (TOPIC_BINDING_NAME.equals(jndiName)) {
          return newProxy(Topic.class, new JmsHandler());
        }
        throw new NameNotFoundException(jndiName);
      }
      if ("getEnvironment".equals(name)) {
        return new Hashtable();
      }
      if ("close".equals(name)) {
        return null;
      }
      throw new OperationNotSupportedException(name);
    }
  }

  static final class JmsHandler implements InvocationHandler {
    public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
      if (method.getDeclaringClass() == Object.class) {
        return invokeObjectMethod(proxy, method, args);
      }
      String name = method.getName();
      if ("createTopicConnection".equals(name)) {
        return newProxy(TopicConnection.class, new JmsHandler());
      }
      if ("createTopicSession".equals(name)) {
        return newProxy(TopicSession.class, new JmsHandler());
      }
      if ("createSubscriber".equals(name)) {
        return newProxy(TopicSubscriber.class, new JmsHandler());
      }
      if ("setMessageListener".equals(name)) {
        MockInitialContextFactory.messageListener = args[0];
      }
      return null;
    }
  }
}
