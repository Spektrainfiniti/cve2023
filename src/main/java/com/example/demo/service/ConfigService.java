package com.example.demo.service;

import org.json.JSONObject;
import org.springframework.stereotype.Service;

/**
 * Сервис, который использует JSONObject, но исключительно
 * с захардкоженными строками — пользовательский ввод сюда не поступает.
 *
 * С точки зрения анализа достижимости:
 *   - Вызов JSONObject(String) присутствует в байткоде → наивный SCA: VULNERABLE
 *   - Аргумент — константа, не user-controlled taint → reachability SCA: UNREACHABLE
 *
 * Это классический false positive для инструментов без taint-анализа.
 */
@Service
public class ConfigService {

    // Захардкоженный JSON — не поступает от пользователя
    private static final String STATIC_CONFIG =
            "{\"version\":\"1.0\",\"env\":\"production\",\"debug\":false}";

    /**
     * Парсит и возвращает захардкоженную конфигурацию.
     * JSONObject вызывается с константой — уязвимость недостижима.
     *
     * @return строковое представление конфига
     */
    public String getStaticConfig() {
        // Уязвимый метод есть в call graph, но аргумент — literal constant.
        // Анализатор достижимости должен учитывать taint source.
        JSONObject config = new JSONObject(STATIC_CONFIG);
        config.put("timestamp", System.currentTimeMillis());
        return config.toString();
    }
}
