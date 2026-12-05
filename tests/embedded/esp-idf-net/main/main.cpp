// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// The status page of the embedded profile on an ESP32 (#6): Wi-Fi station, then the sender program of
// http_status_bsd.hpp on lwIP's sockets, polled from the main task with a 1 ms tick.
#include <esp_event.h>
#include <esp_log.h>
#include <esp_netif.h>
#include <esp_timer.h>
#include <esp_wifi.h>
#include <freertos/FreeRTOS.h>
#include <freertos/event_groups.h>
#include <freertos/task.h>
#include <nvs_flash.h>

#include <cstring>

#include "http_status_bsd.hpp"

#ifndef WIFI_SSID
#define WIFI_SSID "ssid"
#define WIFI_PASSWORD "password"
#endif

namespace {

constexpr const char* tag = "stdnet";
EventGroupHandle_t got_ip;

void on_wifi(void*, esp_event_base_t, int32_t id, void*) {
    if (id == WIFI_EVENT_STA_START || id == WIFI_EVENT_STA_DISCONNECTED) esp_wifi_connect();
}
void on_ip(void*, esp_event_base_t, int32_t, void*) { xEventGroupSetBits(got_ip, 1); }

void wifi_up() {
    got_ip = xEventGroupCreate();
    ESP_ERROR_CHECK(nvs_flash_init());
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    esp_netif_create_default_wifi_sta();
    wifi_init_config_t init = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&init));
    ESP_ERROR_CHECK(esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, &on_wifi, nullptr));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP, &on_ip, nullptr));
    wifi_config_t config{};
    std::strncpy(reinterpret_cast<char*>(config.sta.ssid), WIFI_SSID, sizeof config.sta.ssid - 1);
    std::strncpy(reinterpret_cast<char*>(config.sta.password), WIFI_PASSWORD, sizeof config.sta.password - 1);
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &config));
    ESP_ERROR_CHECK(esp_wifi_start());
    xEventGroupWaitBits(got_ip, 1, pdFALSE, pdFALSE, portMAX_DELAY);
}

http_status_bsd::app status_page;

} // namespace

extern "C" void app_main() {
    wifi_up();
    if (!status_page.start()) {
        ESP_LOGE(tag, "cannot listen on port 80");
        return;
    }
    ESP_LOGI(tag, "status page on port 80");
    std::int64_t last = esp_timer_get_time() / 1000;
    for (;;) {
        const std::int64_t now = esp_timer_get_time() / 1000;
        for (; last < now; ++last) status_page.tick(); // one tick per millisecond
        if (status_page.poll() == 0) vTaskDelay(1);    // idle: let the idle task and its watchdog run
    }
}
