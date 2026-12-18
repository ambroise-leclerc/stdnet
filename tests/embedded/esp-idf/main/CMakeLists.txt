idf_component_register(SRCS "main.cpp"
                       INCLUDE_DIRS "." "${CMAKE_CURRENT_LIST_DIR}/../.." "${CMAKE_CURRENT_LIST_DIR}/../../../../include"
                                    "${CMAKE_CURRENT_LIST_DIR}/../../../../embedded/include"
                                    "${CMAKE_CURRENT_LIST_DIR}/../../../../embedded/examples"
                       PRIV_REQUIRES mbedtls esp_timer esp_hw_support heap esp_netif lwip freertos)
# stdnet's headers need C++23; no stdexec (the engines alone, as on Cortex-M).
target_compile_options(${COMPONENT_LIB} PRIVATE -std=gnu++23 -Wno-missing-field-initializers)
target_compile_definitions(${COMPONENT_LIB} PRIVATE STDNET_USE_STDEXEC=0)
