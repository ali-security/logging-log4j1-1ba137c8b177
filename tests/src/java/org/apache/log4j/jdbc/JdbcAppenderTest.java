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
package org.apache.log4j.jdbc;

import junit.framework.TestCase;

import org.apache.log4j.Appender;
import org.apache.log4j.Level;
import org.apache.log4j.LogManager;
import org.apache.log4j.Logger;
import org.apache.log4j.MDC;
import org.apache.log4j.NDC;
import org.apache.log4j.PatternLayout;
import org.apache.log4j.PropertyConfigurator;
import org.apache.log4j.VectorErrorHandler;
import org.apache.log4j.spi.ErrorCode;
import org.apache.log4j.spi.LoggingEvent;
import org.apache.log4j.xml.XLevel;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Tests for {@link JDBCAppender}, including regression tests for the SQL
 * injection described in CVE-2022-23305.
 */
public class JdbcAppenderTest extends TestCase {
    private static final String SECURE_JDBC_REPLACEMENT =
            "org.apache.log4j.jdbc.JDBCAppender.secure_jdbc_replacement";

    private static final String SQL =
            "insert into logs(level,location,message,message2) values('%p','%c','%m', ' %c %p %m')";

    // Closing the last connection to "in-memory h2" removes the database
    // So we keep the connection during the test
    // The logger opens its own connection
    Connection con;

    public JdbcAppenderTest(String name) {
        super(name);
    }

    protected void setUp() throws Exception {
        // Explicitly load the H2 driver
        Class.forName("org.h2.Driver");
        con = DriverManager.getConnection("jdbc:h2:mem:test_db");
        Statement st = con.createStatement();
        try {
            st.execute("create table logs(level varchar(100),location varchar(100),message varchar(100),message2 varchar(100))");
        } finally {
            st.close();
        }
    }

    protected void tearDown() throws Exception {
        LogManager.shutdown();
        con.close();
    }

    public void testVerifyJdbcInsecure() throws SQLException {
        System.setProperty(SECURE_JDBC_REPLACEMENT, "false");
        try {
            PropertyConfigurator.configure("input/jdbc_h2_bufferSize1.properties");
            Appender jdbcAppender = LogManager.getRootLogger().getAppender("A");
            // Keep errors
            VectorErrorHandler errorHandler = new VectorErrorHandler();
            jdbcAppender.setErrorHandler(errorHandler);

            Logger logger = Logger.getLogger(JdbcAppenderTest.class);

            String oldThreadName = Thread.currentThread().getName();
            try {
                Thread.currentThread().setName("main");
                logger.debug("message with '' quote");
                assertEquals(
                        "batchSize=1, so messages should be added immediately",
                        "DEBUG; org.apache.log4j.jdbc.JdbcAppenderTest; message with ' quote;  org.apache.log4j.jdbc.JdbcAppenderTest DEBUG message with ' quote\n",
                        joinSorted(getMessages()));

                // It should fail
                logger.fatal("message with ' quote");

                assertEquals(
                        "Inserting a message with ' should cause failure in insecure mode, so only one message should be in the DB",
                        "DEBUG; org.apache.log4j.jdbc.JdbcAppenderTest; message with ' quote;  org.apache.log4j.jdbc.JdbcAppenderTest DEBUG message with ' quote\n",
                        joinSorted(getMessages()));

                StringBuffer exceptions = new StringBuffer();
                StringBuffer errorCodes = new StringBuffer();
                for (int i = 0; i < errorHandler.size(); i++) {
                    Exception ex = errorHandler.getException(i);
                    exceptions.append(ex.toString());
                    errorCodes.append(
                            ex instanceof SQLException
                                    ? ("SQLException.getErrorCode() = " + ((SQLException) ex).getErrorCode())
                                    : ("SQL Exception expected, got " + ex.getClass()));
                    exceptions.append('\n');
                    errorCodes.append('\n');
                }
                assertEquals(
                        "Logging a message with ' should trigger SQLException 'Syntax error in SQL statement...' when using insecure JDBCAppender mode, actual exceptions are\n" + exceptions,
                        "SQLException.getErrorCode() = 42001\n",
                        errorCodes.toString()
                );
            } finally {
                Thread.currentThread().setName(oldThreadName);
            }
        } finally {
            System.getProperties().remove(SECURE_JDBC_REPLACEMENT);
        }
    }

    public void testVerifyJdbcBufferSize1() throws SQLException {
        PropertyConfigurator.configure("input/jdbc_h2_bufferSize1.properties");

        Logger logger = Logger.getLogger(JdbcAppenderTest.class);

        String oldThreadName = Thread.currentThread().getName();
        try {
            Thread.currentThread().setName("main");
            logger.debug("message with ' quote");
            assertEquals(
                    "batchSize=1, so messages should be added immediately",
                    "DEBUG; org.apache.log4j.jdbc.JdbcAppenderTest; message with ' quote;  org.apache.log4j.jdbc.JdbcAppenderTest DEBUG message with ' quote\n",
                    joinSorted(getMessages()));

            logger.fatal("message with \" quote");

            assertEquals(
                    "batchSize=1, so two messages should be in DB after two logging calls",
                    "DEBUG; org.apache.log4j.jdbc.JdbcAppenderTest; message with ' quote;  org.apache.log4j.jdbc.JdbcAppenderTest DEBUG message with ' quote\n" +
                            "FATAL; org.apache.log4j.jdbc.JdbcAppenderTest; message with \" quote;  org.apache.log4j.jdbc.JdbcAppenderTest FATAL message with \" quote\n",
                    joinSorted(getMessages()));
        } finally {
            Thread.currentThread().setName(oldThreadName);
        }
    }

    public void testVerifyJdbcBufferSize2() throws SQLException {
        PropertyConfigurator.configure("input/jdbc_h2_bufferSize2.properties");

        Logger logger = Logger.getLogger(JdbcAppenderTest.class);

        String oldThreadName = Thread.currentThread().getName();
        try {
            Thread.currentThread().setName("main");
            logger.log(XLevel.TRACE, "xtrace message");
            logger.debug("message with ' quote");
            logger.info("message with \" quote");
            logger.warn("?");
            // bufferSize=2, so this messsage won't yet be stored to the db
            logger.error("m4");

            assertEquals(
                    "DEBUG; org.apache.log4j.jdbc.JdbcAppenderTest; message with ' quote;  org.apache.log4j.jdbc.JdbcAppenderTest DEBUG message with ' quote\n" +
                            "INFO; org.apache.log4j.jdbc.JdbcAppenderTest; message with \" quote;  org.apache.log4j.jdbc.JdbcAppenderTest INFO message with \" quote\n" +
                            "TRACE; org.apache.log4j.jdbc.JdbcAppenderTest; xtrace message;  org.apache.log4j.jdbc.JdbcAppenderTest TRACE xtrace message\n" +
                            "WARN; org.apache.log4j.jdbc.JdbcAppenderTest; ?;  org.apache.log4j.jdbc.JdbcAppenderTest WARN ?\n",
                    joinSorted(getMessages()));

            logger.fatal("m5");

            assertEquals(
                    "Logging m5 message should trigger buffer flush for both m4 and m5",
                    "DEBUG; org.apache.log4j.jdbc.JdbcAppenderTest; message with ' quote;  org.apache.log4j.jdbc.JdbcAppenderTest DEBUG message with ' quote\n" +
                            "ERROR; org.apache.log4j.jdbc.JdbcAppenderTest; m4;  org.apache.log4j.jdbc.JdbcAppenderTest ERROR m4\n" +
                            "FATAL; org.apache.log4j.jdbc.JdbcAppenderTest; m5;  org.apache.log4j.jdbc.JdbcAppenderTest FATAL m5\n" +
                            "INFO; org.apache.log4j.jdbc.JdbcAppenderTest; message with \" quote;  org.apache.log4j.jdbc.JdbcAppenderTest INFO message with \" quote\n" +
                            "TRACE; org.apache.log4j.jdbc.JdbcAppenderTest; xtrace message;  org.apache.log4j.jdbc.JdbcAppenderTest TRACE xtrace message\n" +
                            "WARN; org.apache.log4j.jdbc.JdbcAppenderTest; ?;  org.apache.log4j.jdbc.JdbcAppenderTest WARN ?\n",
                    joinSorted(getMessages()));
        } finally {
            Thread.currentThread().setName(oldThreadName);
        }
    }

    /**
     * CVE-2022-23305: a crafted message (%m) must be stored verbatim and must
     * not change the executed SQL.
     */
    public void testSqlInjectionThroughMessageIsPrevented() throws SQLException {
        PropertyConfigurator.configure("input/jdbc_h2_bufferSize1.properties");
        VectorErrorHandler errorHandler = new VectorErrorHandler();
        LogManager.getRootLogger().getAppender("A").setErrorHandler(errorHandler);

        Logger logger = Logger.getLogger(JdbcAppenderTest.class);
        logger.info("first");
        // Closes the literal, injects an attacker-chosen column value and
        // comments out the rest of the statement
        logger.warn("x', 'injected') --");
        // Stacked statement which would wipe the table
        logger.error("x', 'y'); delete from logs; --");

        assertEquals(
                "Crafted messages must be stored verbatim",
                "ERROR; org.apache.log4j.jdbc.JdbcAppenderTest; x', 'y'); delete from logs; --;  org.apache.log4j.jdbc.JdbcAppenderTest ERROR x', 'y'); delete from logs; --\n" +
                        "INFO; org.apache.log4j.jdbc.JdbcAppenderTest; first;  org.apache.log4j.jdbc.JdbcAppenderTest INFO first\n" +
                        "WARN; org.apache.log4j.jdbc.JdbcAppenderTest; x', 'injected') --;  org.apache.log4j.jdbc.JdbcAppenderTest WARN x', 'injected') --\n",
                joinSorted(getMessages()));
        assertEquals("No SQL error expected", 0, errorHandler.size());
    }

    /**
     * CVE-2022-23305: same as above, when the buffered events are inserted as
     * a JDBC batch.
     */
    public void testSqlInjectionThroughMessageIsPreventedInBatch() throws SQLException {
        PropertyConfigurator.configure("input/jdbc_h2_bufferSize2.properties");
        VectorErrorHandler errorHandler = new VectorErrorHandler();
        LogManager.getRootLogger().getAppender("A").setErrorHandler(errorHandler);

        Logger logger = Logger.getLogger(JdbcAppenderTest.class);
        logger.info("x', 'injected') --");
        logger.warn("x', 'y'); delete from logs; --");

        assertEquals(
                "Crafted messages must be stored verbatim",
                "INFO; org.apache.log4j.jdbc.JdbcAppenderTest; x', 'injected') --;  org.apache.log4j.jdbc.JdbcAppenderTest INFO x', 'injected') --\n" +
                        "WARN; org.apache.log4j.jdbc.JdbcAppenderTest; x', 'y'); delete from logs; --;  org.apache.log4j.jdbc.JdbcAppenderTest WARN x', 'y'); delete from logs; --\n",
                joinSorted(getMessages()));
        assertEquals("No SQL error expected", 0, errorHandler.size());
    }

    /**
     * CVE-2022-23305: crafted MDC (%X) and NDC (%x) values must be stored
     * verbatim. The SQL is configured through the layout's ConversionPattern.
     */
    public void testSqlInjectionThroughMdcAndNdcIsPrevented() throws SQLException {
        PropertyConfigurator.configure("input/jdbc_h2_mdc.properties");
        VectorErrorHandler errorHandler = new VectorErrorHandler();
        LogManager.getRootLogger().getAppender("A").setErrorHandler(errorHandler);

        Logger logger = Logger.getLogger(JdbcAppenderTest.class);
        MDC.put("user", "u', 'injected', 'injected') --");
        NDC.push("n' || (select 'leaked') || '");
        try {
            logger.info("hello");
        } finally {
            MDC.remove("user");
            NDC.remove();
        }

        assertEquals(
                "Crafted MDC and NDC values must be stored verbatim",
                "INFO; u', 'injected', 'injected') --; hello; n' || (select 'leaked') || '\n",
                joinSorted(getMessages()));
        assertEquals("No SQL error expected", 0, errorHandler.size());
    }

    /**
     * With the secure replacement disabled the legacy, string concatenating
     * behavior is used: the crafted message used by the tests above does
     * alter the executed SQL.
     */
    public void testSqlInjectionWhenSecureReplacementDisabled() throws SQLException {
        System.setProperty(SECURE_JDBC_REPLACEMENT, "false");
        try {
            PropertyConfigurator.configure("input/jdbc_h2_bufferSize1.properties");

            Logger logger = Logger.getLogger(JdbcAppenderTest.class);
            logger.warn("x', 'injected') --");

            assertEquals(
                    "Insecure mode concatenates the message into the SQL",
                    "WARN; org.apache.log4j.jdbc.JdbcAppenderTest; x; injected\n",
                    joinSorted(getMessages()));
        } finally {
            System.getProperties().remove(SECURE_JDBC_REPLACEMENT);
        }
    }

    /**
     * Only org.apache.log4j.PatternLayout can be converted to a prepared
     * statement; any other layout (including subclasses which could format
     * the event differently) is refused instead of being executed as SQL.
     */
    public void testLayoutOtherThanPatternLayoutIsRejected() throws SQLException {
        JDBCAppender appender = new JDBCAppender();
        appender.setURL("jdbc:h2:mem:test_db");
        appender.setUser("");
        appender.setPassword("");
        appender.setLayout(new PatternLayout(SQL) {
        });
        VectorErrorHandler errorHandler = new VectorErrorHandler();
        appender.setErrorHandler(errorHandler);
        try {
            Logger logger = Logger.getLogger(JdbcAppenderTest.class);
            appender.doAppend(new LoggingEvent(Logger.class.getName(), logger, Level.INFO,
                    "x', 'injected') --", null));

            assertEquals("Nothing should be inserted", "", joinSorted(getMessages()));
            assertEquals(1, errorHandler.size());
            assertEquals(ErrorCode.MISSING_LAYOUT, errorHandler.getErrorCode(0));
            assertTrue(errorHandler.getException(0) instanceof IllegalArgumentException);
        } finally {
            appender.close();
        }
    }

    private static String joinSorted(List list) {
        Collections.sort(list);
        StringBuffer sb = new StringBuffer();
        for (int i = 0; i < list.size(); i++) {
            sb.append((String) list.get(i)).append('\n');
        }
        return sb.toString();
    }

    private List getMessages() throws SQLException {
        List res = new ArrayList();
        PreparedStatement ps = con.prepareStatement("select level,location,message,message2 from logs");
        ResultSet rs = ps.executeQuery();
        try {
            while (rs.next()) {
                res.add(rs.getString(1) + "; " + rs.getString(2)
                        + "; " + rs.getString(3) + "; " + rs.getString(4));
            }
        } finally {
            rs.close();
            ps.close();
        }
        return res;
    }
}
