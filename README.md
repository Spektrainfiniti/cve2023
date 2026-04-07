# CVE-2023-5072 — json-bug-demo

Тестовый проект для SCA-анализатора с анализом достижимости.

## Уязвимость

| Атрибут | Значение |
|---|---|
| CVE | CVE-2023-5072 |
| Библиотека | `org.json:json` |
| Уязвимые версии | `<= 20230618` |
| Исправлено в | `20231013` |
| CVSS | 7.5 / High |
| CWE | CWE-770 |

## Цепочка вызовов (Путь 1 — REACHABLE)

```
App.main(String[])
  → Bug.demonstrateBug()
    → Bug.parseJson(String)
      → JSONObject.JSONObject(String)        ← org.json уязвимый конструктор
        → JSONObject.JSONObject(JSONTokener) ← внутренний sink, OOM здесь
```

## Структура

```
json-bug-demo/
├── pom.xml
└── src/main/java/org/jsonbug/demo/
    ├── App.java   — main, вызывает Bug.demonstrateBug()
    └── Bug.java   — demonstrateBug() → parseJson(String) → new JSONObject(src)
```

## Запуск

```bash
mvn package
java -jar target/json-bug-demo-1.0.0.jar
# На уязвимой версии → OutOfMemoryError
```

## Зависимость

```xml
<!-- УЯЗВИМАЯ (для теста) -->
<dependency>
    <groupId>org.json</groupId>
    <artifactId>json</artifactId>
    <version>20230227</version>
</dependency>

<!-- ИСПРАВЛЕННАЯ -->
<!--
<dependency>
    <groupId>org.json</groupId>
    <artifactId>json</artifactId>
    <version>20231013</version>
</dependency>
-->
```

## Ссылки

- [GitHub Advisory GHSA-4jq9-2xhw-jpx7](https://github.com/advisories/GHSA-4jq9-2xhw-jpx7)
- [stleary/JSON-java #758](https://github.com/stleary/JSON-java/issues/758)
- [NVD CVE-2023-5072](https://nvd.nist.gov/vuln/detail/CVE-2023-5072)
