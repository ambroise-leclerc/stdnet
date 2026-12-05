idf_component_register(SRCS "main.cpp"
                       INCLUDE_DIRS "${CMAKE_CURRENT_LIST_DIR}/../../../../include"
                                    "$ENV{STDEXEC_PATH}/include" "$ENV{STDNET_GEN}")
target_compile_options(${COMPONENT_LIB} PRIVATE -std=gnu++23 -Wno-missing-field-initializers)
target_compile_definitions(${COMPONENT_LIB} PRIVATE STDNET_USE_STDEXEC=1 STDNET_FORCE_POLL=1)
