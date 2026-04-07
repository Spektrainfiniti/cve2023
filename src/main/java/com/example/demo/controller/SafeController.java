package com.example.demo.controller;

import com.example.demo.service.ConfigService;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

/**
 * UNREACHABLE — CVE-2023-5072
 *
 * Безопасный сценарий: библиотека org.json подключена как транзитивная
 * зависимость, но уязвимый метод new JSONObject(String) с пользовательским
 * вводом не вызывается нигде в коде приложения.
 *
 * SCA-инструмент без анализа достижимости (naive SCA) сообщит о CVE-2023-5072
 * как об уязвимости — библиотека есть в classpath.
 * SCA с reachability analysis должен пометить это как UNREACHABLE (false positive
 * с точки зрения эксплуатируемости).
 *
 * Сценарии, покрытые этим контроллером:
 *   1. Библиотека используется только с HARDCODED строками (не user input).
 *   2. JSONObject вообще не используется — только другие части org.json.
 *   3. Ввод пользователя обрабатывается через безопасный путь (Jackson).
 */
@RestController
@RequestMapping("/safe")
public class SafeController {

    private final ConfigService configService;

    public SafeController(ConfigService configService) {
        this.configService = configService;
    }

    /**
     * Использует org.json, но только с захардкоженной строкой — не с user input.
     * CVE-2023-5072 НЕДОСТИЖИМА: атакующий не контролирует аргумент JSONObject.
     */
    @GetMapping("/config")
    public ResponseEntity<String> getConfig() {
        // Вызов JSONObject есть, но строка захардкожена в сервисе.
        // Уязвимость недостижима — нет пути от пользователя к парсеру.
        String config = configService.getStaticConfig();
        return ResponseEntity.ok(config);
    }

    /**
     * Обрабатывает пользовательский JSON через Jackson (безопасно),
     * не используя org.json вообще.
     * CVE-2023-5072 НЕДОСТИЖИМА: JSONObject не вызывается.
     */
    @PostMapping("/echo")
    public ResponseEntity<String> echo(@RequestBody String body) {
        // Пользовательский ввод принимается, но JSONObject не используется.
        // org.json может лежать в classpath, но путь до уязвимого метода — отсутствует.
        if (body == null || body.isBlank()) {
            return ResponseEntity.badRequest().body("Empty body");
        }
        return ResponseEntity.ok("Received " + body.length() + " bytes");
    }

    /**
     * Возвращает фиксированный статус — никакой работы с JSON нет.
     * CVE-2023-5072 НЕДОСТИЖИМА: org.json не задействован.
     */
    @GetMapping("/status")
    public ResponseEntity<String> status() {
        return ResponseEntity.ok("{\"status\":\"ok\"}");
    }
}
