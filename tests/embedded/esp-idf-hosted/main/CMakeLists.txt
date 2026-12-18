# STDNET_ESP_ROUTE selects the program: hosted (main.cpp, the default), taps (main.cpp with TLS through the
# TAPS layer on ESP-IDF's mbedTLS) or kernel (kernel.cpp).
# hosted and taps: the generated configuration (STDNET_GEN: STDNET_BACKEND=poll, which defines STDNET_FORCE_POLL)
# and the pinned stdexec (STDEXEC_PATH) come from a CMake configuration of stdnet; see the CI job esp-idf-net.
if("$ENV{STDNET_ESP_ROUTE}" STREQUAL "kernel")
    idf_component_register(SRCS "kernel.cpp"
                           INCLUDE_DIRS "${CMAKE_CURRENT_LIST_DIR}/../../../../embedded/include")
    target_compile_options(${COMPONENT_LIB} PRIVATE -std=gnu++23)
else()
    idf_component_register(SRCS "main.cpp"
                           INCLUDE_DIRS "." "${CMAKE_CURRENT_LIST_DIR}/../../../../include"
                                        "$ENV{STDEXEC_PATH}/include" "$ENV{STDNET_GEN}")
    target_compile_options(${COMPONENT_LIB} PRIVATE -std=gnu++23 -Wno-missing-field-initializers)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE STDNET_USE_STDEXEC=1)
    if("$ENV{STDNET_ESP_ROUTE}" STREQUAL "taps")
        # The mbedTLS engine as the engine of the TAPS layer (overrides the generated configuration).
        target_compile_definitions(${COMPONENT_LIB} PRIVATE STDNET_ESP_TAPS_TLS=1 STDNET_TLS_ENGINE_ID=3)
    endif()
endif()
