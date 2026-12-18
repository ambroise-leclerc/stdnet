idf_component_register(SRCS "main.cpp"
                       INCLUDE_DIRS "${CMAKE_CURRENT_LIST_DIR}/../../../../embedded/include"
                                    "${CMAKE_CURRENT_LIST_DIR}/../../../../embedded/examples"
                       PRIV_REQUIRES esp_wifi esp_event esp_netif nvs_flash esp_timer)
target_compile_options(${COMPONENT_LIB} PRIVATE -std=gnu++23 -Wno-missing-field-initializers)
if(DEFINED WIFI_SSID)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE WIFI_SSID="${WIFI_SSID}" WIFI_PASSWORD="${WIFI_PASSWORD}")
endif()
# WebFront.js, served to the page by the part: WebFront's js/core/WebFront.js, named by STDNET_WEBFRONT_JS (an
# environment variable). Without it, a script that says so.
if(DEFINED ENV{STDNET_WEBFRONT_JS} AND EXISTS "$ENV{STDNET_WEBFRONT_JS}")
    set(webfront_js "$ENV{STDNET_WEBFRONT_JS}")
else()
    set(webfront_js "${CMAKE_CURRENT_BINARY_DIR}/WebFront.js")
    file(WRITE "${webfront_js}" "document.body.textContent = 'WebFront.js was not embedded: build with STDNET_WEBFRONT_JS=path/to/WebFront.js';\n")
endif()
target_add_binary_data(${COMPONENT_TARGET} "${webfront_js}" BINARY RENAME_TO webfront_js)
