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

import java.util.HashMap;
import java.util.HashSet;
import java.util.Hashtable;
import java.util.Map;
import java.util.Set;

/**
 * Builds the deeply nested collection graphs of CVE-2023-26464: computing
 * the hashCode() of such a graph takes a time exponential in its depth.
 */
public final class NestedCollections {

    private NestedCollections() {
    }

    /**
     * Builds depth + 1 levels of two sets each: at level i, a = {"foo", a', b'}
     * and b = {a', b'}, where a' and b' are the two sets of level i + 1. The
     * sets of the last level hold no other set, so the hashCode() of a set of
     * level i walks about 2^(depth - i) sets. The levels are linked top-down,
     * so that building the graph never computes the hashCode() of a populated
     * set.
     *
     * @return the levels, the two sets of level i being levels[i][0] and
     *         levels[i][1]
     */
    public static Set[][] setLevels(int depth) {
        Set[][] levels = new Set[depth + 1][];
        for (int i = 0; i <= depth; i++) {
            Set a = new HashSet();
            a.add("foo");
            levels[i] = new Set[] { a, new HashSet() };
        }
        for (int i = 0; i < depth; i++) {
            for (int j = 0; j < 2; j++) {
                levels[i][j].add(levels[i + 1][0]);
                levels[i][j].add(levels[i + 1][1]);
            }
        }
        return levels;
    }

    /**
     * Returns the top set of a graph built by {@link #setLevels(int)}: it
     * holds 1 + 2 * depth sets.
     */
    public static Set nestedSet(int depth) {
        return setLevels(depth)[0][0];
    }

    /**
     * Builds depth + 1 levels of two maps each, not linked yet: see
     * {@link #link(Map[][])}.
     *
     * @param hashtable true for Hashtable instances, false for HashMap ones
     */
    public static Map[][] mapLevels(int depth, boolean hashtable) {
        Map[][] levels = new Map[depth + 1][];
        for (int i = 0; i <= depth; i++) {
            Map a = newMap(hashtable);
            a.put("foo", "bar");
            levels[i] = new Map[] { a, newMap(hashtable) };
        }
        return levels;
    }

    /**
     * Links the maps built by {@link #mapLevels(int, boolean)}: at level i,
     * a = {foo=bar, a=a', b=b'} and b = {a=a', b=b'}, where a' and b' are the
     * two maps of level i + 1. The hashCode() of a map includes the hash codes
     * of its values, so the hashCode() of a map of level i walks about
     * 2^(depth - i) maps.
     */
    public static void link(Map[][] levels) {
        for (int i = 0; i + 1 < levels.length; i++) {
            for (int j = 0; j < 2; j++) {
                levels[i][j].put("a", levels[i + 1][0]);
                levels[i][j].put("b", levels[i + 1][1]);
            }
        }
    }

    private static Map newMap(boolean hashtable) {
        if (hashtable) {
            return new Hashtable();
        }
        return new HashMap();
    }
}
