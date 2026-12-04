idf_component_register(SRCS "main.cpp"
                       INCLUDE_DIRS "${CMAKE_CURRENT_LIST_DIR}/../../../../embedded/include"
                                    "${CMAKE_CURRENT_LIST_DIR}/../../../../embedded/examples"
                       PRIV_REQUIRES esp_wifi esp_event esp_netif nvs_flash esp_timer)
target_compile_options(${COMPONENT_LIB} PRIVATE -std=gnu++23 -Wno-missing-field-initializers)
if(DEFINED WIFI_SSID)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE WIFI_SSID="${WIFI_SSID}" WIFI_PASSWORD="${WIFI_PASSWORD}")
endif()
