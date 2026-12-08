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

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InvalidObjectException;
import java.io.ObjectOutputStream;
import java.util.AbstractMap;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.Hashtable;
import java.util.List;
import java.util.Map;
import java.util.Set;

import junit.framework.TestCase;

/**
 * Tests for {@link HardenedObjectInputStream} collection count limiting
 * that mitigates CVE-2023-26464.
 *
 * CVE-2023-26464: Deeply nested hash-based collection structures cause
 * exponential hashCode() computation during deserialization, leading
 * to Denial of Service. The fix limits the total number of Map/Collection
 * instances that can be deserialized in a single object graph.
 */
public class HardenedObjectInputStreamTest extends TestCase {

    /** how long to wait for a read, in milliseconds. */
    static final int TIMEOUT = 10000;

    private byte[] serialize(Object obj) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        ObjectOutputStream oos = new ObjectOutputStream(bos);
        oos.writeObject(obj);
        oos.close();
        return bos.toByteArray();
    }

    /**
     * CVE-2023-26464: The exact attack payload from the logback advisory.
     * Deeply nested HashSet structures that cause exponential hashCode()
     * computation. The collection count limit must reject this before
     * the computation becomes dangerous.
     */
    public void testDeeplyNestedHashSetRejected() throws Exception {
        // Build the CVE-2023-26464 attack payload: deeply nested HashSets
        // that form a DAG causing O(2^N) hashCode() computation
        Set root = new HashSet();
        Set s1 = root;
        Set s2 = new HashSet();
        for (int i = 0; i < 100; i++) {
            Set t1 = new HashSet();
            Set t2 = new HashSet();
            t1.add("foo");
            s1.add(t1);
            s1.add(t2);
            s2.add(t1);
            s2.add(t2);
            s1 = t1;
            s2 = t2;
        }
        byte[] serialized = serialize(root);

        ByteArrayInputStream bis = new ByteArrayInputStream(serialized);
        String[] whitelist = new String[0];
        HardenedObjectInputStream hois = new HardenedObjectInputStream(bis, whitelist);

        try {
            hois.readObject();
            fail("Deeply nested HashSet should be rejected due to collection count limit");
        } catch (InvalidObjectException e) {
            // Our resolveObject-based collection count limit caught it (pre-JDK 9)
            assertTrue("Should mention collection limit",
                    e.getMessage().indexOf("collection") >= 0);
        } catch (java.io.InvalidClassException e) {
            // On JDK 9+, the built-in ObjectInputFilter may reject it first
            // with "filter status: REJECTED". Either way, the attack is blocked.
        } finally {
            hois.close();
        }
    }

    /**
     * A moderate number of nested collections (within the limit) should
     * still be allowed. This tests that normal LoggingEvent-like payloads
     * with a few Hashtables work fine.
     */
    public void testModerateCollectionsAllowed() throws Exception {
        // Simulate a LoggingEvent with MDC (Hashtable) containing a few entries
        Hashtable mdc = new Hashtable();
        mdc.put("user", "alice");
        mdc.put("session", "abc123");
        mdc.put("requestId", "req-456");
        byte[] serialized = serialize(mdc);

        ByteArrayInputStream bis = new ByteArrayInputStream(serialized);
        String[] whitelist = new String[0];
        HardenedObjectInputStream hois = new HardenedObjectInputStream(bis, whitelist);

        Object result = hois.readObject();
        assertTrue(result instanceof Hashtable);
        assertEquals("alice", ((Hashtable) result).get("user"));
        hois.close();
    }

    /**
     * Simple non-collection objects should work unaffected.
     */
    public void testStringAllowed() throws Exception {
        byte[] serialized = serialize("hello world");

        ByteArrayInputStream bis = new ByteArrayInputStream(serialized);
        String[] whitelist = new String[0];
        HardenedObjectInputStream hois = new HardenedObjectInputStream(bis, whitelist);

        assertEquals("hello world", hois.readObject());
        hois.close();
    }

    /**
     * CVE-2023-26464 with deeply nested Hashtables: hashing the top one as a
     * key walks 2^100 tables.
     */
    public void testDeeplyNestedHashtableRejected() throws Exception {
        assertNestedMapsRejected(true);
    }

    /**
     * CVE-2023-26464 with deeply nested HashMaps: hashing the top one as a
     * key walks 2^100 maps.
     */
    public void testDeeplyNestedHashMapRejected() throws Exception {
        assertNestedMapsRejected(false);
    }

    private void assertNestedMapsRejected(boolean hashtable) throws Exception {
        Map[][] levels = NestedCollections.mapLevels(100, hashtable);
        Hashtable outer = new Hashtable();
        outer.put(levels[0][0], "value");
        NestedCollections.link(levels);

        HardenedObjectInputStream hois = newStream(serialize(outer));
        try {
            readAdaptedObject(hois);
            fail("Deeply nested maps should be rejected due to collection count limit");
        } catch (InvalidObjectException e) {
            assertTrue("Should mention collection limit",
                    e.getMessage().indexOf("collection") >= 0);
        } finally {
            hois.close();
        }
    }

    /**
     * Map entries combine the hash codes of their key and value: a chain of
     * 100 entries, each one holding the next one as both key and value, takes
     * 2^100 steps to hash although it holds a single collection.
     */
    public void testNestedMapEntriesRejected() throws Exception {
        Object chain = "foo";
        for (int i = 0; i < 100; i++) {
            chain = new AbstractMap.SimpleEntry(chain, chain);
        }
        Map.Entry holder = new AbstractMap.SimpleEntry("payload", null);
        Set set = new HashSet();
        set.add(holder);
        // set the chain once the holder is in the set, so that only the
        // receiving side hashes it
        holder.setValue(chain);

        HardenedObjectInputStream hois = newStream(serialize(set));
        try {
            readAdaptedObject(hois);
            fail("Nested map entries should be rejected due to collection count limit");
        } catch (InvalidObjectException e) {
            assertTrue("Should mention collection limit",
                    e.getMessage().indexOf("collection") >= 0);
        } finally {
            hois.close();
        }
    }

    /**
     * Objects read from a stream that is never reset can refer back to the
     * collections of the objects read before them. Each object below brings
     * 14 more levels (28 sets) on top of the previous one: the collections it
     * refers back to belong to its graph and count against its budget, or
     * the third object would take 2^40 steps to read.
     */
    public void testCollectionsOfEarlierObjectsCounted() throws Exception {
        Set[][] levels = NestedCollections.setLevels(41);
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        ObjectOutputStream oos = new ObjectOutputStream(bos);
        oos.writeObject(new Object[] { levels[28][0], levels[28][1] });
        oos.writeObject(new Object[] { levels[14][0], levels[14][1] });
        oos.writeObject(new Object[] { levels[0][0], levels[0][1] });
        oos.close();

        HardenedObjectInputStream hois = newStream(bos.toByteArray());
        try {
            Object[] first = (Object[]) readAdaptedObject(hois);
            assertEquals(2, first.length);
            try {
                readAdaptedObject(hois);
                fail("Collections read by earlier calls should count against the limit");
            } catch (InvalidObjectException e) {
                assertTrue("Should mention collection limit",
                        e.getMessage().indexOf("collection") >= 0);
            }
        } finally {
            hois.close();
        }
    }

    /**
     * A graph of exactly MAX_COLLECTION_COUNT collections is read, one more
     * collection is rejected.
     */
    public void testCollectionCountLimit() throws Exception {
        List lists = new ArrayList();
        for (int i = 1; i < HardenedObjectInputStream.MAX_COLLECTION_COUNT; i++) {
            lists.add(new ArrayList());
        }
        HardenedObjectInputStream hois = newStream(serialize(lists));
        assertEquals(lists.size(), ((List) readAdaptedObject(hois)).size());
        hois.close();

        lists.add(new ArrayList());
        hois = newStream(serialize(lists));
        try {
            readAdaptedObject(hois);
            fail("A graph of more than MAX_COLLECTION_COUNT collections should be rejected");
        } catch (InvalidObjectException e) {
            assertTrue("Should mention collection limit",
                    e.getMessage().indexOf("collection") >= 0);
        } finally {
            hois.close();
        }
    }

    /**
     * Every readAdaptedObject call gets its own budget: a stream carrying
     * more MDC-like tables than MAX_COLLECTION_COUNT is read entirely.
     */
    public void testCollectionBudgetIsPerObject() throws Exception {
        int count = HardenedObjectInputStream.MAX_COLLECTION_COUNT + 8;
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        ObjectOutputStream oos = new ObjectOutputStream(bos);
        for (int i = 0; i < count; i++) {
            Hashtable mdc = new Hashtable();
            mdc.put("user", "alice");
            mdc.put("request", "request-" + i);
            oos.writeObject(mdc);
        }
        oos.close();

        HardenedObjectInputStream hois = newStream(bos.toByteArray());
        for (int i = 0; i < count; i++) {
            Hashtable mdc = (Hashtable) readAdaptedObject(hois);
            assertEquals("request-" + i, mdc.get("request"));
        }
        hois.close();
    }

    private static HardenedObjectInputStream newStream(byte[] serialized) throws IOException {
        return new HardenedObjectInputStream(new ByteArrayInputStream(serialized), new String[0]);
    }

    /**
     * Calls readAdaptedObject on another thread, so that a stream that is
     * still hashing a nested graph fails the test instead of hanging it.
     */
    private static Object readAdaptedObject(final HardenedObjectInputStream hois) throws Exception {
        final Object[] result = new Object[1];
        final Throwable[] failure = new Throwable[1];
        Thread reader = new Thread("HardenedObjectInputStreamTest reader") {
            public void run() {
                try {
                    result[0] = hois.readAdaptedObject();
                } catch (Throwable t) {
                    failure[0] = t;
                }
            }
        };
        reader.setDaemon(true);
        reader.start();
        reader.join(TIMEOUT);
        if (reader.isAlive()) {
            fail("deserialization did not complete within " + TIMEOUT + " ms");
        }
        if (failure[0] instanceof Exception) {
            throw (Exception) failure[0];
        }
        if (failure[0] instanceof Error) {
            throw (Error) failure[0];
        }
        return result[0];
    }
}
