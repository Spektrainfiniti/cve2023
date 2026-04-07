package org.jsonbug.demo;

/**
 * Точка входа приложения.
 *
 * Цепочка вызовов (Путь 1 — REACHABLE, CVE-2023-5072):
 *
 *   App.main(String[])
 *     → Bug.demonstrateBug()
 *       → Bug.parseJson(String)
 *         → JSONObject.JSONObject(String)
 *           → JSONObject.JSONObject(JSONTokener)   ← уязвимый sink
 */
public class App {

    public static void main(String[] args) {
        Bug bug = new Bug();
        bug.demonstrateBug();
    }
}
