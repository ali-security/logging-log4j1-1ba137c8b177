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

package org.apache.log4j.nt;

import java.io.File;
import java.io.IOException;
import java.security.Permission;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.StringTokenizer;

import junit.framework.TestCase;
import org.apache.log4j.Logger;
import org.apache.log4j.LogManager;
import org.apache.log4j.Level;
import org.apache.log4j.BasicConfigurator;


/**
 *
 * NTEventLogAppender tests.
 *
 * @author Curt Arnold
 */
public class NTEventLogAppenderTest extends TestCase {

  /**
   * Absolute path of the native library NTEventLogAppender was initialized from.
   */
  private static String configuredLibraryPath;

  /**
   * Error thrown while initializing NTEventLogAppender, null if none.
   */
  private static Throwable initializationError;

  /**
   * Native libraries requested while NTEventLogAppender was initialized,
   * null if they could not be recorded.
   */
  private static List linkRequests;

  private static boolean initialized = false;

  private String originalDllPath;

  public void setUp() {
    if (!isWindows()) {
      initializeAppender();
    }
    originalDllPath = System.getProperty(NTEventLogAppender.DLL_PATH_PROPERTY);
    System.clearProperty(NTEventLogAppender.DLL_PATH_PROPERTY);
  }

  /**
   *   Clean up configuration after each test.
   */
  public void tearDown() {
    if (originalDllPath != null) {
      System.setProperty(NTEventLogAppender.DLL_PATH_PROPERTY, originalDllPath);
    } else {
      System.clearProperty(NTEventLogAppender.DLL_PATH_PROPERTY);
    }
    LogManager.shutdown();
  }

  /**
   * Whether the tests run on Windows, where the NTEventLogAppender DLL is available.
   */
  private static boolean isWindows() {
    String osName = System.getProperty("os.name");
    return osName != null && osName.startsWith("Windows");
  }

  /**
   * Finds the JVM's own native library, which is already mapped into this
   * process and can therefore be loaded by absolute path.
   */
  private static String findJvmLibrary() {
    String bootPath = System.getProperty("sun.boot.library.path");
    if (bootPath == null) {
      return null;
    }
    String libraryName = System.mapLibraryName("jvm");
    String[] vmDirs = new String[] { "server", "client", "" };
    StringTokenizer dirs = new StringTokenizer(bootPath, File.pathSeparator);
    while (dirs.hasMoreTokens()) {
      String dir = dirs.nextToken();
      for (int i = 0; i < vmDirs.length; i++) {
        File candidate = new File(new File(dir, vmDirs[i]), libraryName);
        if (candidate.isFile()) {
          return candidate.getAbsolutePath();
        }
      }
    }
    return null;
  }

  /**
   * Initializes NTEventLogAppender once per JVM on systems without the
   * NTEventLogAppender DLL, with the DLL path property set to an absolute
   * path, recording every native library requested while its static
   * initializer runs.
   */
  private static synchronized void initializeAppender() {
    if (initialized) {
      return;
    }
    initialized = true;
    configuredLibraryPath = findJvmLibrary();
    String previousDllPath = System.getProperty(NTEventLogAppender.DLL_PATH_PROPERTY);
    if (configuredLibraryPath != null) {
      System.setProperty(NTEventLogAppender.DLL_PATH_PROPERTY, configuredLibraryPath);
    }
    final List requests = new ArrayList();
    boolean recording = false;
    try {
      System.setSecurityManager(new SecurityManager() {
        public void checkPermission(Permission perm) {
        }

        public void checkPermission(Permission perm, Object context) {
        }

        public void checkLink(String lib) {
          synchronized (requests) {
            requests.add(lib);
          }
        }
      });
      recording = true;
    } catch (UnsupportedOperationException e) {
      // security manager not supported by this JVM
    } catch (SecurityException e) {
      // security manager may not be replaced
    }
    try {
      Class.forName("org.apache.log4j.nt.NTEventLogAppender", true,
          NTEventLogAppenderTest.class.getClassLoader());
    } catch (Throwable t) {
      initializationError = t;
    } finally {
      if (recording) {
        System.setSecurityManager(null);
        linkRequests = requests;
      }
      if (previousDllPath != null) {
        System.setProperty(NTEventLogAppender.DLL_PATH_PROPERTY, previousDllPath);
      } else {
        System.clearProperty(NTEventLogAppender.DLL_PATH_PROPERTY);
      }
    }
  }

  /**
   *   Simple test of NTEventLogAppender.
   */
  public void testSimple() {
    if (!isWindows()) {
      return;
    }
    BasicConfigurator.configure(new NTEventLogAppender());
    Logger logger = Logger.getLogger("org.apache.log4j.nt.NTEventLogAppenderTest");
    int i  = 0;
    logger.debug( "Message " + i++);
    logger.info( "Message " + i++);
    logger.warn( "Message " + i++);
    logger.error( "Message " + i++);
    logger.log(Level.FATAL, "Message " + i++);
    logger.debug("Message " + i++,  new Exception("Just testing."));
  }

  /**
   * DLL preloading (sonatype-2010-0053): when the system property names an
   * absolute path, the native library must be loaded from exactly that path
   * with System.load and never searched for with System.loadLibrary, where a
   * planted NTEventLogAppender DLL could be picked up.
   */
  public void testConfiguredDllPathLoadedWithoutLibrarySearch() {
    if (isWindows()) {
      return;
    }
    assertNotNull("no JVM native library found to configure", configuredLibraryPath);
    assertNull("NTEventLogAppender did not load the configured DLL: " + initializationError,
        initializationError);
    if (linkRequests != null) {
      assertTrue("configured DLL was not loaded: " + linkRequests,
          linkRequests.contains(configuredLibraryPath));
      Iterator iter = linkRequests.iterator();
      while (iter.hasNext()) {
        String lib = (String) iter.next();
        assertFalse("library path searched for " + lib,
            lib.startsWith("NTEventLogAppender"));
      }
    }
  }

  /**
   * When the system property is not set, resolveConfiguredDllPath should return null.
   */
  public void testResolveConfiguredDllPath_notSet() {
    System.clearProperty(NTEventLogAppender.DLL_PATH_PROPERTY);
    assertNull(NTEventLogAppender.resolveConfiguredDllPath());
  }

  /**
   * When the system property is an empty string, resolveConfiguredDllPath should return null.
   */
  public void testResolveConfiguredDllPath_emptyString() {
    System.setProperty(NTEventLogAppender.DLL_PATH_PROPERTY, "");
    assertNull(NTEventLogAppender.resolveConfiguredDllPath());
  }

  /**
   * When the system property is whitespace only, resolveConfiguredDllPath should return null.
   */
  public void testResolveConfiguredDllPath_whitespaceOnly() {
    System.setProperty(NTEventLogAppender.DLL_PATH_PROPERTY, "   ");
    assertNull(NTEventLogAppender.resolveConfiguredDllPath());
  }

  /**
   * When the system property is a relative path, resolveConfiguredDllPath should return null.
   */
  public void testResolveConfiguredDllPath_relativePath() {
    System.setProperty(NTEventLogAppender.DLL_PATH_PROPERTY, "relative/path/NTEventLogAppender.dll");
    assertNull(NTEventLogAppender.resolveConfiguredDllPath());
  }

  /**
   * When the system property is an absolute path to a file that does not exist,
   * resolveConfiguredDllPath should return null.
   */
  public void testResolveConfiguredDllPath_absoluteButMissing() {
    String missingPath = new File(System.getProperty("java.io.tmpdir"), "no_such_NTEventLogAppender.dll")
        .getAbsolutePath();
    System.setProperty(NTEventLogAppender.DLL_PATH_PROPERTY, missingPath);
    assertNull(NTEventLogAppender.resolveConfiguredDllPath());
  }

  /**
   * When the system property is an absolute path to an existing file,
   * resolveConfiguredDllPath should return that absolute path.
   */
  public void testResolveConfiguredDllPath_absoluteAndExists() throws IOException {
    File tempFile = File.createTempFile("NTEventLogAppender", ".dll");
    tempFile.deleteOnExit();
    try {
      String absolutePath = tempFile.getAbsolutePath();
      System.setProperty(NTEventLogAppender.DLL_PATH_PROPERTY, absolutePath);
      String result = NTEventLogAppender.resolveConfiguredDllPath();
      assertNotNull(result);
      assertEquals(absolutePath, result);
    } finally {
      tempFile.delete();
    }
  }
}
